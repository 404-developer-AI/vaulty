using System.Globalization;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Vaulty.Core;

namespace Vaulty.Vault;

internal static class Dto
{
    public static ObjectDto From(VaultObject value) =>
        new(value.Key, value.Size, Convert.ToHexStringLower(value.Sha256), value.CreatedAt, value.LockedUntil);

    public static ReleaseDto From(Release r) => new(r.Id, ReleaseKinds.Name(r.Kind), r.Tenant, r.ProtectedObject,
        r.ShortenBy is { } by ? (long)by.TotalSeconds : null, r.RequestedAt, r.EffectiveAt, r.Status.ToString().ToLowerInvariant(), r.ClosedAt);
}

/// <summary>
/// The HTTP surface of a vault. HTTPS only (TLS 1.3), a client certificate on every request, and an operation per
/// endpoint that the certificate's role must allow. A plain health check listens on 127.0.0.1 only and answers nothing else.
/// </summary>
public static class VaultServer
{
    public const string Sha256Header = "X-Vaulty-Sha256";
    public const string LockedUntilHeader = "X-Vaulty-Locked-Until";
    public const string ReplaceHeader = "X-Vaulty-Replace";
    public const int DefaultListLimit = 1000;
    public const int MaxListLimit = 10000;

    /// <param name="wall">The system clock (a fake one in tests).</param>
    /// <param name="monotonic">Elapsed time that the system clock cannot move (a fake one in tests).</param>
    public static WebApplication Build(VaultOptions options, X509Certificate2 serverCertificate, IObjectSealer sealer,
        TimeProvider? wall = null, Action<WebApplicationBuilder>? configure = null, IMonotonicClock? monotonic = null,
        ITimeServerClient? timeServers = null, IEnumerable<IAlarmChannel>? alarmChannels = null)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Host.UseSystemd();
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton(sp => new TrustedClock(wall ?? TimeProvider.System, monotonic ?? new StopwatchMonotonicClock(),
            sp.GetRequiredService<MetadataStore>()));
        // Every decision uses the trusted clock, never the system clock directly.
        builder.Services.AddSingleton<TimeProvider>(sp => sp.GetRequiredService<TrustedClock>());
        builder.Services.AddSingleton(sealer);
        builder.Services.AddSingleton(timeServers ?? new SntpClient());
        builder.Services.AddHttpClient();
        if (alarmChannels is not null)
        {
            foreach (var channel in alarmChannels) builder.Services.AddSingleton(channel);
        }
        else
        {
            if (!string.IsNullOrEmpty(options.Alarms.WebhookUrl))
            {
                builder.Services.AddSingleton<IAlarmChannel>(sp =>
                    new WebhookAlarmChannel(sp.GetRequiredService<IHttpClientFactory>().CreateClient("alarms"), options.Alarms.WebhookUrl));
            }
            if (!string.IsNullOrEmpty(options.Alarms.SmtpHost) && !string.IsNullOrEmpty(options.Alarms.MailTo))
            {
                builder.Services.AddSingleton<IAlarmChannel>(new MailAlarmChannel(options.Alarms));
            }
        }
        builder.Services.AddSingleton<AlarmService>();
        builder.Services.AddSingleton<ReleaseService>();
        builder.Services.AddSingleton<VaultMonitor>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<VaultMonitor>());
        builder.Services.AddSingleton(_ => new MetadataStore(options.MetadataPath));
        builder.Services.AddSingleton<FileObjectStore>();
        builder.Services.AddSingleton<LockService>();
        builder.Services.AddSingleton<PairingService>();
        builder.Services.AddSingleton<IPoolInspector, ZpoolInspector>();
        builder.Services.AddSingleton<IDiskSpace, DriveDiskSpace>();
        builder.Services.AddSingleton<IKeyVolumes>(
            !string.IsNullOrEmpty(options.KeyHelperUnit) ? new SystemdKeyVolumes(options.KeyHelperUnit, new ProcessCommandRunner())
            : !string.IsNullOrEmpty(options.KeyHelper) ? new HelperKeyVolumes(options.KeyHelper)
            : new NoKeyVolumes());
        builder.Services.AddSingleton<ILoginWatcher, WhoLoginWatcher>();
        builder.Services.AddSingleton<ShredService>();
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            kestrel.Limits.MaxRequestBodySize = options.MaxObjectBytes;
            kestrel.Listen(IPAddress.Parse(options.ListenAddress), options.Port, listen => listen.UseHttps(new HttpsConnectionAdapterOptions
            {
                ServerCertificate = serverCertificate,
                SslProtocols = SslProtocols.Tls13,
                ClientCertificateMode = ClientCertificateMode.RequireCertificate,
                // Self-signed client certificates are expected; whether one is trusted is decided per request against
                // the vault's own list (ClientAuthentication), not by a certificate authority.
                ClientCertificateValidation = (_, _, _) => true,
            }));
            if (options.HealthPort > 0) kestrel.Listen(IPAddress.Loopback, options.HealthPort);
        });
        configure?.Invoke(builder);

        var app = builder.Build();
        app.Use(async (context, next) =>
        {
            if (options.HealthPort > 0 && context.Connection.LocalPort == options.HealthPort)
            {
                // The health port has no client authentication, so it answers the health check and nothing else.
                if (context.Request.Path == "/healthz") await context.Response.WriteAsync("ok").ConfigureAwait(false);
                else context.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }
            await next(context).ConfigureAwait(false);
        });
        app.UseMiddleware<ClientAuthentication>();
        MapEndpoints(app, options, serverCertificate);
        return app;
    }

    private static void MapEndpoints(WebApplication app, VaultOptions options, X509Certificate2 serverCertificate)
    {
        var v1 = app.MapGroup("/v1");

        // Pairing is the one exchange before the vault knows the client: it proves itself with the code instead (PairingService).
        v1.MapGet("/pair", () => Results.Ok(new { vault = true }));
        v1.MapPost("/pair", (PairRequest request, HttpContext http, PairingService pairing) =>
        {
            var (outcome, response) = pairing.Pair(request, serverCertificate, http.Connection.RemoteIpAddress?.ToString() ?? "unknown");
            return outcome == PairOutcome.Paired ? Results.Ok(response) : Results.StatusCode(StatusCodes.Status403Forbidden);
        });

        v1.MapPut("/objects/{**key}", async (string key, HttpRequest request, FileObjectStore store, CancellationToken ct) =>
        {
            if (request.ContentLength > options.MaxObjectBytes) return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
            byte[]? expected = null;
            if (request.Headers.TryGetValue(Sha256Header, out var header))
            {
                if (!TryParseSha256(header.ToString(), out expected)) return Results.BadRequest("Invalid SHA-256 header.");
            }
            var replace = request.Headers.TryGetValue(ReplaceHeader, out var mode) && mode.ToString() == "pointer";
            var result = await store.PutAsync(key, request.Body, expected, ct, replacePointer: replace).ConfigureAwait(false);
            return result.Refusal switch
            {
                PutRefusal.None => Results.Created((string?)null, Dto.From(result.Object!)),
                PutRefusal.InvalidKey => Results.BadRequest("Invalid object key."),
                PutRefusal.AlreadyExists => Results.Conflict("The object already exists."),
                PutRefusal.TooLarge => Results.StatusCode(StatusCodes.Status413PayloadTooLarge),
                PutRefusal.HashMismatch => Results.UnprocessableEntity("The content does not match the SHA-256 header."),
                PutRefusal.NotReplaceable => Results.BadRequest("Only a pointer file of at most 256 bytes can be replaced."),
                _ => Results.StatusCode(StatusCodes.Status500InternalServerError),
            };
        }).AddEndpointFilter(new RequireOperation(VaultOperation.Put)).AddEndpointFilter(new RequireKnownTenant());

        v1.MapGet("/objects/{**key}", (string key, HttpResponse response, FileObjectStore store) =>
        {
            var info = store.Head(key);
            var stream = info is null ? null : store.Open(key);
            if (info is null || stream is null) return Results.NotFound();
            response.Headers[Sha256Header] = Convert.ToHexStringLower(info.Sha256);
            return Results.File(stream, "application/octet-stream", enableRangeProcessing: true);
        }).AddEndpointFilter(new RequireOperation(VaultOperation.Get)).AddEndpointFilter(new RequireKnownTenant());

        v1.MapMethods("/objects/{**key}", ["HEAD"], (string key, HttpResponse response, FileObjectStore store) =>
        {
            var info = store.Head(key);
            if (info is null) return Results.NotFound();
            response.Headers[Sha256Header] = Convert.ToHexStringLower(info.Sha256);
            response.Headers.LastModified = info.CreatedAt.ToString("R", CultureInfo.InvariantCulture);
            if (info.LockedUntil is { } until) response.Headers[LockedUntilHeader] = until.ToString("O", CultureInfo.InvariantCulture);
            response.ContentLength = info.Size;
            return Results.Empty;
        }).AddEndpointFilter(new RequireOperation(VaultOperation.Head)).AddEndpointFilter(new RequireKnownTenant());

        v1.MapGet("/list", (string? prefix, string? after, int? limit, FileObjectStore store) =>
        {
            prefix ??= "";
            if (!ObjectKeys.IsValidPrefix(prefix)) return Results.BadRequest("Invalid prefix.");
            var take = Math.Clamp(limit ?? DefaultListLimit, 1, MaxListLimit);
            var items = store.List(prefix, after, take + 1);
            var page = items.Take(take).Select(Dto.From).ToList();
            return Results.Ok(new ListDto(page, items.Count > take ? page[^1].Key : null));
        }).AddEndpointFilter(new RequireOperation(VaultOperation.List)).AddEndpointFilter(new RequireKnownTenant());

        v1.MapDelete("/objects/{**key}", async (string key, FileObjectStore store, AlarmService alarms, CancellationToken ct) =>
        {
            var decision = await store.DeleteAsync(key, ct).ConfigureAwait(false);
            if (decision.Outcome == DeleteOutcome.Locked)
            {
                alarms.RaiseThrottled(AlarmService.Warning, "delete-refused",
                    $"A deletion of a locked object was refused ({key}{(decision.LockedUntil is { } u ? $", locked until {u:u}" : "")}).");
            }
            return decision.Outcome switch
            {
                DeleteOutcome.Deletable => Results.NoContent(),
                DeleteOutcome.NotFound => Results.NotFound(),
                _ => Results.Conflict(new { lockedUntil = decision.LockedUntil }),
            };
        }).AddEndpointFilter(new RequireOperation(VaultOperation.Delete)).AddEndpointFilter(new RequireKnownTenant());

        v1.MapGet("/deletable", (string? prefix, string? after, int? limit, MetadataStore metadata, TimeProvider clock) =>
        {
            prefix ??= "";
            if (!ObjectKeys.IsValidPrefix(prefix)) return Results.BadRequest("Invalid prefix.");
            var take = Math.Clamp(limit ?? DefaultListLimit, 1, MaxListLimit);
            var keys = metadata.ListDeletable(prefix, after, take + 1, clock.GetUtcNow(), LockRules.UnclaimedGrace);
            var page = keys.Take(take).ToList();
            return Results.Ok(new DeletableDto(page, keys.Count > take ? page[^1] : null));
        }).AddEndpointFilter(new RequireOperation(VaultOperation.List)).AddEndpointFilter(new RequireKnownTenant());

        var claims = v1.MapGroup("/tenants/{tenant:guid}/protected-objects/{protectedObject:guid}");

        claims.MapPost("/snapshots", (Guid tenant, Guid protectedObject, CommitSnapshotRequest request, LockService locks) =>
            ClaimResult(locks.Claim(tenant, protectedObject, request.SnapshotId, request.RetainUntil, request.Keys)))
            .AddEndpointFilter(new RequireOperation(VaultOperation.CommitSnapshot)).AddEndpointFilter(new RequireKnownTenant());

        claims.MapPost("/touch", (Guid tenant, Guid protectedObject, TouchRequest request, LockService locks) =>
            ClaimResult(locks.Claim(tenant, protectedObject, null, request.RetainUntil, request.Keys)))
            .AddEndpointFilter(new RequireOperation(VaultOperation.Touch)).AddEndpointFilter(new RequireKnownTenant());

        claims.MapPost("/extend", (Guid tenant, Guid protectedObject, ExtendRequest request, LockService locks) =>
            locks.Extend(tenant, protectedObject, request.BySeconds) is { } moved
                ? Results.Ok(new ExtendResponse(moved))
                : Results.BadRequest("An end date can only move later."))
            .AddEndpointFilter(new RequireOperation(VaultOperation.Extend)).AddEndpointFilter(new RequireKnownTenant());

        v1.MapGet("/status", async (MetadataStore metadata, IObjectSealer sealer, TrustedClock clock, AlarmService alarms, IPoolInspector pools,
            IKeyVolumes keyVolumes, IDiskSpace disk, CancellationToken ct) =>
        {
            var (objects, bytes, unsealed) = metadata.Totals();
            var (free, total) = disk.Measure();
            var pool = await pools.InspectAsync(ct).ConfigureAwait(false);
            return Results.Ok(new StatusDto(ProductInfo.Version, objects, bytes, unsealed, sealer.Enabled, free, total,
                clock.GetUtcNow(), clock.SystemNow, clock.Suspicion, metadata.ListReleases(pendingOnly: true).Count,
                metadata.ListLegalHolds().Count, alarms.HasChannel, pool, (int)ReleaseService.Wait(metadata).TotalDays, keyVolumes.Enabled,
                metadata.ListTenants().Count(t => t.State == VaultTenantState.Admitted)));
        }).AddEndpointFilter(new RequireOperation(VaultOperation.Status));

        v1.MapGet("/events", (int? limit, MetadataStore metadata) =>
            Results.Ok(metadata.Events(Math.Clamp(limit ?? 50, 1, 500)).Select(e => new EventDto(e.Id, e.At, e.Severity, e.Kind, e.Message, e.Alarm, e.SentAt))))
            .AddEndpointFilter(new RequireOperation(VaultOperation.Status));

        v1.MapGet("/releases", (MetadataStore metadata) =>
            Results.Ok(metadata.ListReleases(pendingOnly: false).Select(Dto.From)))
            .AddEndpointFilter(new RequireOperation(VaultOperation.Status));

        v1.MapPost("/releases", async (ReleaseRequest request, HttpContext http, ReleaseService releases, MetadataStore metadata, CancellationToken ct) =>
        {
            if (request.TenantId != Guid.Empty && !metadata.KnowsTenant(request.TenantId)) return TenantGate.Refuse(http, request.TenantId);
            var (refusal, release, created) = await releases.RequestAsync(request, ClientName(http), ct).ConfigureAwait(false);
            return refusal switch
            {
                ReleaseRefusal.None when created => Results.Created((string?)null, Dto.From(release!)),
                ReleaseRefusal.None => Results.Ok(Dto.From(release!)),
                ReleaseRefusal.LegalHold => Results.Conflict("A legal hold covers this release."),
                _ => Results.BadRequest("Invalid release."),
            };
        }).AddEndpointFilter(new RequireOperation(VaultOperation.RequestRelease));

        v1.MapDelete("/releases/{id:long}", async (long id, HttpContext http, ReleaseService releases, CancellationToken ct) =>
            await releases.CancelAsync(id, ClientName(http), ct).ConfigureAwait(false) is { } cancelled ? Results.Ok(Dto.From(cancelled)) : Results.NotFound())
            .AddEndpointFilter(new RequireOperation(VaultOperation.CancelRelease));

        v1.MapPost("/legal-holds", async (LegalHoldRequest request, HttpContext http, ReleaseService releases, MetadataStore metadata, CancellationToken ct) =>
            request.TenantId == Guid.Empty ? Results.BadRequest("A tenant is required.")
            : !metadata.KnowsTenant(request.TenantId) ? TenantGate.Refuse(http, request.TenantId)
            : Results.Ok((await releases.PlaceHoldAsync(request, ClientName(http), ct).ConfigureAwait(false)).Select(Dto.From)))
            .AddEndpointFilter(new RequireOperation(VaultOperation.LegalHold));

        v1.MapPost("/legal-holds/lift", (LegalHoldRequest request, HttpContext http, ReleaseService releases, MetadataStore metadata) =>
            !metadata.KnowsTenant(request.TenantId) ? TenantGate.Refuse(http, request.TenantId)
            : releases.LiftHold(request, ClientName(http)) ? Results.NoContent() : Results.NotFound())
            .AddEndpointFilter(new RequireOperation(VaultOperation.LegalHold));

        // The tenants this vault holds. Asking whether it holds one is not a request for its data: no refusal, no alarm.
        v1.MapGet("/tenants", (MetadataStore metadata) =>
            Results.Ok(metadata.ListTenants().Select(t => TenantDto(t, metadata))))
            .AddEndpointFilter(new RequireOperation(VaultOperation.List));

        v1.MapGet("/tenants/{tenant:guid}", (Guid tenant, MetadataStore metadata) =>
            metadata.FindTenant(tenant) is { } known ? Results.Ok(TenantDto(known, metadata)) : Results.NotFound())
            .AddEndpointFilter(new RequireOperation(VaultOperation.List));

        // Taking on a new tenant. A tenant that left this vault stays out.
        v1.MapPost("/tenants/{tenant:guid}", (Guid tenant, HttpContext http, MetadataStore metadata, AlarmService alarms, TimeProvider clock) =>
        {
            if (tenant == MetadataStore.ProbeTenant) return Results.BadRequest("The probe tenant cannot be admitted.");
            var before = metadata.FindTenant(tenant);
            var now = metadata.AdmitTenant(tenant, clock.GetUtcNow(), ClientName(http));
            if (now.State == VaultTenantState.Left)
            {
                alarms.Raise(AlarmService.Warning, "admit-refused", $"Admitting tenant {tenant}, asked by {ClientName(http)}, was refused: it left this vault.");
                return Results.Conflict(new UnknownTenantDto("tenant-left", tenant));
            }
            if (before is null) alarms.Raise(AlarmService.Info, "tenant-admitted", $"Tenant {tenant} was admitted, asked by {ClientName(http)}.", alarm: false);
            return before is null ? Results.Created((string?)null, TenantDto(now, metadata)) : Results.Ok(TenantDto(now, metadata));
        }).AddEndpointFilter(new RequireOperation(VaultOperation.AdmitTenant));

        // Crypto-shredding of a released tenant: its key files and key volume, with the volume's snapshots.
        v1.MapPost("/tenants/{tenant:guid}/shred", async (Guid tenant, HttpContext http, ShredService shredding, MetadataStore metadata, TimeProvider clock,
            CancellationToken ct) =>
        {
            switch (metadata.FindTenant(tenant)?.State)
            {
                case VaultTenantState.Left:
                    // Shredded before: asking again changes nothing.
                    return Results.NoContent();
                case null:
                    return TenantGate.Refuse(http, tenant);
            }
            var (outcome, message) = await shredding.ShredAsync(tenant, ClientName(http), ct).ConfigureAwait(false);
            if (outcome == ShredOutcome.Shredded) metadata.CloseTenant(tenant, clock.GetUtcNow());
            return outcome switch
            {
                ShredOutcome.Shredded => Results.NoContent(),
                ShredOutcome.NotReleased => Results.Conflict(new ShredRefusalDto("not-released", message)),
                ShredOutcome.LegalHold => Results.Conflict(new ShredRefusalDto("legal-hold", message)),
                _ => Results.Conflict(new ShredRefusalDto("waiting", message)),
            };
        }).AddEndpointFilter(new RequireOperation(VaultOperation.Shred));
    }

    private static VaultTenantDto TenantDto(VaultTenant tenant, MetadataStore metadata)
    {
        var (objects, bytes) = metadata.TenantTotals(tenant.Tenant);
        return new VaultTenantDto(tenant.Tenant, tenant.State == VaultTenantState.Left ? "left" : "admitted", tenant.AdmittedAt, tenant.ClosedAt, objects, bytes);
    }

    private static string ClientName(HttpContext http) =>
        http.Items[ClientAuthentication.ClientItem] is VaultClient c ? $"{c.Name} ({c.Thumbprint[..12]})" : "unknown";

    private static IResult ClaimResult((ClaimRefusal Refusal, ClaimOutcome? Outcome) result) => result switch
    {
        (ClaimRefusal.None, { Succeeded: true } outcome) => Results.Ok(new ClaimResponse(outcome.Claimed, [])),
        (ClaimRefusal.None, { } outcome) => Results.Conflict(new ClaimResponse(0, outcome.Missing.Take(1000).ToList())),
        var (refusal, _) => Results.BadRequest(LockService.Explain(refusal)),
    };

    internal static bool TryParseSha256(string value, out byte[]? sha)
    {
        sha = null;
        if (value.Length != 64) return false;
        try
        {
            sha = Convert.FromHexString(value);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
