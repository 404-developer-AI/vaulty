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
        // The stock detection reads /proc/1/comm, which ProtectProc=invisible hides in the hardened unit: without this the
        // service never sends READY=1 and systemd stops it at the start timeout. Started by systemd, NOTIFY_SOCKET is set.
        if (!Microsoft.Extensions.Hosting.Systemd.SystemdHelpers.IsSystemdService() && !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("NOTIFY_SOCKET")))
        {
            builder.Services.AddSingleton<Microsoft.Extensions.Hosting.Systemd.ISystemdNotifier, Microsoft.Extensions.Hosting.Systemd.SystemdNotifier>();
            builder.Services.AddSingleton<IHostLifetime, Microsoft.Extensions.Hosting.Systemd.SystemdLifetime>();
        }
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
            if (options.Alarms.Microsoft365)
            {
                builder.Services.AddSingleton<IAlarmChannel>(sp => new Microsoft365AlarmChannel(
                    new Vaulty.Core.Notifications.Microsoft365MailClient(sp.GetRequiredService<IHttpClientFactory>().CreateClient("alarms")), options.Alarms));
            }
            else if (options.Alarms.Smtp)
            {
                builder.Services.AddSingleton<IAlarmChannel>(new MailAlarmChannel(options.Alarms));
            }
        }
        builder.Services.AddSingleton<AlarmService>();
        builder.Services.AddSingleton<AlarmChannelService>();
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
        builder.Services.AddSingleton(_ => PeerIdentity.LoadOrCreate(options.PeerCertificatePath, options.ServerName, TimeProvider.System));
        builder.Services.AddSingleton<MoveService>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<MoveService>());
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
            if (request.TenantId != Guid.Empty && TenantGate.Check(http, request.TenantId, request.ProtectedObjectId, null, write: true) is { } gate) return gate;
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

        v1.MapPost("/legal-holds", async (LegalHoldRequest request, HttpContext http, ReleaseService releases, CancellationToken ct) =>
            request.TenantId == Guid.Empty ? Results.BadRequest("A tenant is required.")
            : TenantGate.Check(http, request.TenantId, request.ProtectedObjectId, null, write: true) is { } gate ? gate
            : Results.Ok((await releases.PlaceHoldAsync(request, ClientName(http), ct).ConfigureAwait(false)).Select(Dto.From)))
            .AddEndpointFilter(new RequireOperation(VaultOperation.LegalHold));

        v1.MapPost("/legal-holds/lift", (LegalHoldRequest request, HttpContext http, ReleaseService releases) =>
            TenantGate.Check(http, request.TenantId, request.ProtectedObjectId, null, write: true) is { } gate ? gate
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
            if (now.State != VaultTenantState.Admitted)
            {
                // A tenant that left never comes back; one that moved away or is being received comes (back) only by a move.
                var error = now.State switch { VaultTenantState.Left => "tenant-left", VaultTenantState.Moved => TenantGate.TenantMovedError, _ => "tenant-receiving" };
                alarms.Raise(AlarmService.Warning, "admit-refused", $"Admitting tenant {tenant}, asked by {ClientName(http)}, was refused: {error}.");
                return Results.Conflict(new UnknownTenantDto(error, tenant));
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
                case null or VaultTenantState.Receiving:
                    return TenantGate.Refuse(http, tenant);
            }
            // A tenant that moved away keeps its state: its keys here go, and it may come back by a move with new key files.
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

        MapMoves(v1, serverCertificate);
        MapAlarmChannels(v1);
    }

    /// <summary>The vault's alarm channels: everyone with the status right sees them; only administration changes them.</summary>
    private static void MapAlarmChannels(RouteGroupBuilder v1)
    {
        v1.MapGet("/alarm-channels", (AlarmChannelService channels, MetadataStore metadata) =>
            Results.Ok(new AlarmChannelsDto(channels.List(), (int)ReleaseService.Wait(metadata).TotalDays)))
            .AddEndpointFilter(new RequireOperation(VaultOperation.Status));

        v1.MapPost("/alarm-channels", (AddAlarmChannelRequest request, HttpContext http, AlarmChannelService channels) =>
        {
            var (refusal, problem, added) = channels.Add(request.Name, request.Url, request.Format, ClientName(http));
            if (added is null)
            {
                return Results.Conflict(new AlarmChannelRefusalDto(refusal == AlarmChannelRefusal.TooMany ? "too-many" : "invalid", problem ?? "Invalid alarm channel."));
            }
            var dto = channels.List().Single(c => c.Id == added.Id);
            return Results.Created((string?)null, new AddedAlarmChannelDto(dto, Convert.ToBase64String(added.Secret)));
        }).AddEndpointFilter(new RequireOperation(VaultOperation.AlarmChannels));

        // Asking to remove: the channel keeps receiving alarms for the waiting period (204 when it went at once).
        v1.MapDelete("/alarm-channels/{id}", (string id, HttpContext http, AlarmChannelService channels) =>
        {
            var (refusal, channel) = channels.RequestRemoval(id, ClientName(http));
            if (refusal == AlarmChannelRefusal.NotFound) return Results.NotFound();
            return channel is null ? Results.NoContent() : Results.Ok(channels.List().Single(c => c.Id == channel.Id));
        }).AddEndpointFilter(new RequireOperation(VaultOperation.AlarmChannels));

        v1.MapPost("/alarm-channels/{id}/keep", (string id, HttpContext http, AlarmChannelService channels) =>
            channels.Keep(id, ClientName(http)) is { } kept ? Results.Ok(channels.List().Single(c => c.Id == kept.Id)) : Results.NotFound())
            .AddEndpointFilter(new RequireOperation(VaultOperation.AlarmChannels));

        v1.MapPost("/alarm-channels/test", async (HttpContext http, AlarmChannelService channels, CancellationToken ct) =>
            Results.Ok(await channels.TestAsync(ClientName(http), ct).ConfigureAwait(false)))
            .AddEndpointFilter(new RequireOperation(VaultOperation.AlarmChannels));
    }

    /// <summary>Peers and moves between vaults (see <see cref="MoveService"/>).</summary>
    private static void MapMoves(RouteGroupBuilder v1, X509Certificate2 serverCertificate)
    {
        var serverThumbprint = CertificateThumbprint.Of(serverCertificate);

        v1.MapGet("/identity", (PeerIdentity identity, VaultOptions options) => Results.Ok(identity.ToDto(options.ServerName, serverThumbprint)))
            .AddEndpointFilter(new RequireOperation(VaultOperation.Status));

        v1.MapGet("/peers", (MetadataStore metadata) => Results.Ok(metadata.ListPeers().Select(PeerDto)))
            .AddEndpointFilter(new RequireOperation(VaultOperation.Status));

        // Vaulty proposes another vault; it is trusted for nothing until an operator confirms its fingerprint on this console.
        v1.MapPost("/peers", (PeerProposalDto proposal, HttpContext http, MetadataStore metadata, PeerIdentity identity, AlarmService alarms, TimeProvider clock) =>
        {
            if (!Uri.TryCreate(proposal.Address, UriKind.Absolute, out var address) || address.Scheme != Uri.UriSchemeHttps
                || proposal.ServerThumbprint is not { Length: 64 } || !proposal.ServerThumbprint.All(Uri.IsHexDigit) || string.IsNullOrWhiteSpace(proposal.Name))
            {
                return Results.BadRequest("Invalid peer.");
            }
            byte[] der;
            string thumbprint;
            try
            {
                der = Convert.FromBase64String(proposal.PeerCertificate);
                using var certificate = X509CertificateLoader.LoadCertificate(der);
                using var key = certificate.GetECDsaPublicKey();
                if (key is null) return Results.BadRequest("The peer certificate has no ECDSA key.");
                thumbprint = CertificateThumbprint.Of(certificate);
            }
            catch (Exception ex) when (ex is FormatException or System.Security.Cryptography.CryptographicException)
            {
                return Results.BadRequest("Invalid peer certificate.");
            }
            if (thumbprint == identity.Thumbprint || metadata.FindClient(thumbprint) is not null) return Results.BadRequest("That certificate is not another vault.");
            var before = metadata.FindPeer(thumbprint);
            var peer = metadata.ProposePeer(new VaultPeer(thumbprint, proposal.Name.Trim(), address.GetLeftPart(UriPartial.Authority) + "/",
                proposal.ServerThumbprint.ToLowerInvariant(), der, PeerState.Proposed, clock.GetUtcNow(), ClientName(http), null));
            if (before?.State != PeerState.Confirmed && peer.State == PeerState.Proposed)
            {
                alarms.Raise(AlarmService.Warning, "peer-proposed",
                    $"{ClientName(http)} proposes vault {peer.Name} at {peer.Address} as a peer for moving tenants, fingerprint {peer.Fingerprint}. " +
                    $"It is trusted for nothing until you compare the fingerprint with 'vaulty-vault identity' on that vault's console and run here: vaulty-vault peers confirm {peer.Fingerprint}");
            }
            return Results.Ok(PeerDto(peer));
        }).AddEndpointFilter(new RequireOperation(VaultOperation.ProposePeer));

        v1.MapGet("/moves", (MetadataStore metadata) => Results.Ok(metadata.ListMoves().Select(m => MoveDto(m, metadata))))
            .AddEndpointFilter(new RequireOperation(VaultOperation.Status));

        v1.MapPost("/moves", (StartMoveRequest request, HttpContext http, MoveService moves, MetadataStore metadata) =>
        {
            var (refusal, move) = moves.Start(request, ClientName(http));
            return move is not null ? Results.Created((string?)null, MoveDto(move, metadata)) : Results.Conflict(new MoveRefusalDto(refusal!.Error, refusal.Message));
        }).AddEndpointFilter(new RequireOperation(VaultOperation.Move));

        v1.MapPost("/moves/incoming", async (ReceiveMoveRequest request, HttpContext http, MoveService moves, MetadataStore metadata, CancellationToken ct) =>
        {
            var (refusal, move) = await moves.ReceiveAsync(request, ClientName(http), ct).ConfigureAwait(false);
            return move is not null ? Results.Created((string?)null, MoveDto(move, metadata)) : Results.Conflict(new MoveRefusalDto(refusal!.Error, refusal.Message));
        }).AddEndpointFilter(new RequireOperation(VaultOperation.Move));

        v1.MapDelete("/moves/{id}", (string id, HttpContext http, MoveService moves, MetadataStore metadata) =>
            metadata.FindMove(id) is null ? Results.NotFound()
            : moves.Cancel(id, ClientName(http)) ? Results.Ok(MoveDto(metadata.FindMove(id)!, metadata))
            : Results.Conflict(new MoveRefusalDto("not-cancellable", "This move can no longer be cancelled here.")))
            .AddEndpointFilter(new RequireOperation(VaultOperation.Move));

        // The move itself: the portal (status), or the peer the move goes to.
        v1.MapGet("/moves/{id}", (string id, HttpContext http, MetadataStore metadata) =>
            metadata.FindMove(id) is not { } move ? Results.NotFound()
            : MoveAccess(http, move, VaultOperation.Status) ?? Results.Ok(MoveDto(move, metadata)));

        // What a move covers, for the peer it goes to only, while it is under way.
        v1.MapGet("/moves/{id}/objects", (string id, string? after, int? limit, HttpContext http, MetadataStore metadata) =>
            SourceMove(http, metadata, id, out var move) ?? Page(metadata.ScopeObjects(move!, after, Take(limit) + 1), limit, o => o.Key,
                (items, next) => new MoveObjectsPage(items, next)));

        v1.MapGet("/moves/{id}/claims", (string id, string? after, int? limit, HttpContext http, MetadataStore metadata) =>
            SourceMove(http, metadata, id, out var move) ?? Page(metadata.ScopeClaims(move!, after, Take(limit) + 1), limit, c => $"{c.Key}|{c.ProtectedObjectId:D}",
                (items, next) => new MoveClaimsPage(items, next)));

        v1.MapGet("/moves/{id}/snapshots", (string id, string? after, int? limit, HttpContext http, MetadataStore metadata) =>
            SourceMove(http, metadata, id, out var move) ?? Page(metadata.ScopeSnapshots(move!, after, Take(limit) + 1), limit, s => s.SnapshotId.ToString("D"),
                (items, next) => new MoveSnapshotsPage(items, next)));

        v1.MapGet("/moves/{id}/state", (string id, HttpContext http, MetadataStore metadata) =>
            SourceMove(http, metadata, id, out var move) ?? Results.Ok(metadata.ScopeState(move!)));

        v1.MapGet("/moves/{id}/content/{**key}", (string id, string key, HttpContext http, HttpResponse response, MetadataStore metadata, FileObjectStore store) =>
        {
            if (SourceMove(http, metadata, id, out var move) is { } refused) return refused;
            if (!metadata.InScope(move!, key)) return Results.NotFound();
            var info = store.Head(key);
            var stream = info is null ? null : store.Open(key);
            if (info is null || stream is null) return Results.NotFound();
            response.Headers[Sha256Header] = Convert.ToHexStringLower(info.Sha256);
            return Results.File(stream, "application/octet-stream");
        });

        v1.MapPost("/moves/{id}/freeze", (string id, HttpContext http, MetadataStore metadata, MoveService moves) =>
            SourceMove(http, metadata, id, out var move) ?? (moves.Freeze(move!) ? Results.NoContent()
                : Results.Conflict(new MoveRefusalDto("not-copying", "This move is not copying."))));

        // A receipt: from the peer the move goes to, or carried by Vaulty's administration certificate. Either way only its
        // signature and its content count.
        v1.MapPost("/moves/{id}/receipt", (string id, MoveReceiptDto receipt, HttpContext http, MetadataStore metadata, MoveService moves) =>
        {
            if (metadata.FindMove(id) is { } move && MoveAccess(http, move, VaultOperation.Move) is { } refused) return refused;
            var (problem, completed) = moves.AcceptReceipt(id, receipt, ClientName(http));
            return problem == ReceiptProblem.None
                ? Results.Ok(MoveDto(completed!, metadata))
                : Results.Conflict(new MoveRefusalDto(problem == ReceiptProblem.AlreadyUsed ? "already-used" : "receipt-refused", MoveReceipts.Explain(problem)));
        });

        // After a completed move: what of it garbage collection may remove here now.
        v1.MapGet("/moves/{id}/deletable", (string id, string? after, int? limit, MetadataStore metadata, TimeProvider clock) =>
        {
            if (metadata.FindMove(id) is not { } move) return Results.NotFound();
            var take = Math.Clamp(limit ?? DefaultListLimit, 1, MaxListLimit);
            if (metadata.MovedDeletable(move, after, take + 1, clock.GetUtcNow(), LockRules.UnclaimedGrace) is not { } keys) return Results.Ok(new DeletableDto([], null));
            var page = keys.Take(take).ToList();
            return Results.Ok(new DeletableDto(page, keys.Count > take ? page[^1] : null));
        }).AddEndpointFilter(new RequireOperation(VaultOperation.Delete));
    }

    private static int Take(int? limit) => Math.Clamp(limit ?? DefaultListLimit, 1, MaxListLimit);

    private static IResult Page<T, TPage>(IReadOnlyList<T> items, int? limit, Func<T, string> cursor, Func<IReadOnlyList<T>, string?, TPage> make)
    {
        var take = Take(limit);
        var page = items.Take(take).ToList();
        return Results.Ok(make(page, items.Count > take ? cursor(page[^1]) : null));
    }

    /// <summary>
    /// Allows a call about a move for a role that may do <paramref name="operation"/>, or for the peer the move goes to (or
    /// comes from); null when allowed, else 403.
    /// </summary>
    private static IResult? MoveAccess(HttpContext http, VaultMove move, VaultOperation operation)
    {
        if (http.Items[ClientAuthentication.ClientItem] is not VaultClient client) return Results.StatusCode(StatusCodes.Status403Forbidden);
        if (client.Role == VaultRole.Peer ? client.Thumbprint == move.Peer : VaultPermissions.Allows(client.Role, operation)) return null;
        http.RequestServices.GetRequiredService<ILogger<RequireOperation>>().LogWarning("Refused {Path} for {Client}", http.Request.Path, client.Name);
        return Results.StatusCode(StatusCodes.Status403Forbidden);
    }

    /// <summary>A move away from this vault that the calling peer receives and that is still under way; else the refusal.</summary>
    private static IResult? SourceMove(HttpContext http, MetadataStore metadata, string id, out VaultMove? move)
    {
        move = metadata.FindMove(id);
        if (http.Items[ClientAuthentication.ClientItem] is not VaultClient { Role: VaultRole.Peer } client
            || (move is not null && client.Thumbprint != move.Peer))
        {
            http.RequestServices.GetRequiredService<ILogger<RequireOperation>>().LogWarning("Refused {Path}: not the peer of this move", http.Request.Path);
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }
        if (move is not { Direction: MoveDirection.Out, Status: MoveStatus.Copying or MoveStatus.Frozen }) return Results.NotFound();
        return null;
    }

    private static PeerDto PeerDto(VaultPeer peer) => new(peer.Thumbprint, peer.Fingerprint, peer.Name, peer.Address,
        peer.State.ToString().ToLowerInvariant(), peer.ProposedAt, peer.ConfirmedAt);

    private static MoveDto MoveDto(VaultMove move, MetadataStore metadata) => new(move.Id, MetadataStore.Name(move.Direction), move.Tenant,
        move.ProtectedObject, move.Peer, metadata.FindPeer(move.Peer)?.Name ?? move.Peer[..12], MetadataStore.Name(move.Status), move.CreatedAt,
        move.FrozenAt, move.ClosedAt, move.Objects, move.Bytes, move.Error, move.ReceiptHash);

    private static VaultTenantDto TenantDto(VaultTenant tenant, MetadataStore metadata)
    {
        var (objects, bytes) = metadata.TenantTotals(tenant.Tenant);
        var moved = metadata.ObjectsMoved(tenant.Tenant, "out");
        return new VaultTenantDto(tenant.Tenant, MetadataStore.Name(tenant.State), tenant.AdmittedAt, tenant.ClosedAt, objects, bytes, tenant.Partial,
            tenant.Partial ? metadata.ObjectsMoved(tenant.Tenant, "in") : null, moved.Count > 0 ? moved : null);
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
