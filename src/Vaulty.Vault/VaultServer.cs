using System.Globalization;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Vaulty.Core;

namespace Vaulty.Vault;

/// <summary>One stored object as the API shows it.</summary>
/// <param name="LockedUntil">The latest end date of the claims on the object; null when nothing claims it.</param>
public sealed record ObjectDto(string Key, long Size, string Sha256, DateTimeOffset CreatedAt, DateTimeOffset? LockedUntil)
{
    public static ObjectDto From(VaultObject value) =>
        new(value.Key, value.Size, Convert.ToHexStringLower(value.Sha256), value.CreatedAt, value.LockedUntil);
}

public sealed record ListDto(IReadOnlyList<ObjectDto> Items, string? Next);

public sealed record StatusDto(string Version, long Objects, long Bytes, long Unsealed, bool Sealing, long FreeBytes, long TotalBytes);

/// <summary>
/// The HTTP surface of a vault. HTTPS only (TLS 1.3), a client certificate on every request, and an operation per
/// endpoint that the certificate's role must allow. A plain health check listens on 127.0.0.1 only and answers nothing else.
/// </summary>
public static class VaultServer
{
    public const string Sha256Header = "X-Vaulty-Sha256";
    public const string LockedUntilHeader = "X-Vaulty-Locked-Until";
    public const int DefaultListLimit = 1000;
    public const int MaxListLimit = 10000;

    public static WebApplication Build(VaultOptions options, X509Certificate2 serverCertificate, IObjectSealer sealer,
        TimeProvider? clock = null, Action<WebApplicationBuilder>? configure = null)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Host.UseSystemd();
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton(clock ?? TimeProvider.System);
        builder.Services.AddSingleton(sealer);
        builder.Services.AddSingleton(_ => new MetadataStore(options.MetadataPath));
        builder.Services.AddSingleton<FileObjectStore>();
        builder.Services.AddSingleton<LockService>();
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
        MapEndpoints(app, options);
        return app;
    }

    private static void MapEndpoints(WebApplication app, VaultOptions options)
    {
        var v1 = app.MapGroup("/v1");

        v1.MapPut("/objects/{**key}", async (string key, HttpRequest request, FileObjectStore store, CancellationToken ct) =>
        {
            if (request.ContentLength > options.MaxObjectBytes) return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
            byte[]? expected = null;
            if (request.Headers.TryGetValue(Sha256Header, out var header))
            {
                if (!TryParseSha256(header.ToString(), out expected)) return Results.BadRequest("Invalid SHA-256 header.");
            }
            var result = await store.PutAsync(key, request.Body, expected, ct).ConfigureAwait(false);
            return result.Refusal switch
            {
                PutRefusal.None => Results.Created((string?)null, ObjectDto.From(result.Object!)),
                PutRefusal.InvalidKey => Results.BadRequest("Invalid object key."),
                PutRefusal.AlreadyExists => Results.Conflict("The object already exists."),
                PutRefusal.TooLarge => Results.StatusCode(StatusCodes.Status413PayloadTooLarge),
                PutRefusal.HashMismatch => Results.UnprocessableEntity("The content does not match the SHA-256 header."),
                _ => Results.StatusCode(StatusCodes.Status500InternalServerError),
            };
        }).AddEndpointFilter(new RequireOperation(VaultOperation.Put));

        v1.MapGet("/objects/{**key}", (string key, HttpResponse response, FileObjectStore store) =>
        {
            var info = store.Head(key);
            var stream = info is null ? null : store.Open(key);
            if (info is null || stream is null) return Results.NotFound();
            response.Headers[Sha256Header] = Convert.ToHexStringLower(info.Sha256);
            return Results.File(stream, "application/octet-stream", enableRangeProcessing: true);
        }).AddEndpointFilter(new RequireOperation(VaultOperation.Get));

        v1.MapMethods("/objects/{**key}", ["HEAD"], (string key, HttpResponse response, FileObjectStore store) =>
        {
            var info = store.Head(key);
            if (info is null) return Results.NotFound();
            response.Headers[Sha256Header] = Convert.ToHexStringLower(info.Sha256);
            response.Headers.LastModified = info.CreatedAt.ToString("R", CultureInfo.InvariantCulture);
            if (info.LockedUntil is { } until) response.Headers[LockedUntilHeader] = until.ToString("O", CultureInfo.InvariantCulture);
            response.ContentLength = info.Size;
            return Results.Empty;
        }).AddEndpointFilter(new RequireOperation(VaultOperation.Head));

        v1.MapGet("/list", (string? prefix, string? after, int? limit, FileObjectStore store) =>
        {
            prefix ??= "";
            if (!ObjectKeys.IsValidPrefix(prefix)) return Results.BadRequest("Invalid prefix.");
            var take = Math.Clamp(limit ?? DefaultListLimit, 1, MaxListLimit);
            var items = store.List(prefix, after, take + 1);
            var page = items.Take(take).Select(ObjectDto.From).ToList();
            return Results.Ok(new ListDto(page, items.Count > take ? page[^1].Key : null));
        }).AddEndpointFilter(new RequireOperation(VaultOperation.List));

        v1.MapDelete("/objects/{**key}", async (string key, FileObjectStore store, CancellationToken ct) =>
        {
            var decision = await store.DeleteAsync(key, ct).ConfigureAwait(false);
            return decision.Outcome switch
            {
                DeleteOutcome.Deletable => Results.NoContent(),
                DeleteOutcome.NotFound => Results.NotFound(),
                _ => Results.Conflict(new { lockedUntil = decision.LockedUntil }),
            };
        }).AddEndpointFilter(new RequireOperation(VaultOperation.Delete));

        v1.MapGet("/deletable", (string? prefix, string? after, int? limit, MetadataStore metadata, TimeProvider clock) =>
        {
            prefix ??= "";
            if (!ObjectKeys.IsValidPrefix(prefix)) return Results.BadRequest("Invalid prefix.");
            var take = Math.Clamp(limit ?? DefaultListLimit, 1, MaxListLimit);
            var keys = metadata.ListDeletable(prefix, after, take + 1, clock.GetUtcNow(), LockRules.UnclaimedGrace);
            var page = keys.Take(take).ToList();
            return Results.Ok(new DeletableDto(page, keys.Count > take ? page[^1] : null));
        }).AddEndpointFilter(new RequireOperation(VaultOperation.List));

        var claims = v1.MapGroup("/tenants/{tenant:guid}/protected-objects/{protectedObject:guid}");

        claims.MapPost("/snapshots", (Guid tenant, Guid protectedObject, CommitSnapshotRequest request, LockService locks) =>
            ClaimResult(locks.Claim(tenant, protectedObject, request.SnapshotId, request.RetainUntil, request.Keys)))
            .AddEndpointFilter(new RequireOperation(VaultOperation.CommitSnapshot));

        claims.MapPost("/touch", (Guid tenant, Guid protectedObject, TouchRequest request, LockService locks) =>
            ClaimResult(locks.Claim(tenant, protectedObject, null, request.RetainUntil, request.Keys)))
            .AddEndpointFilter(new RequireOperation(VaultOperation.Touch));

        claims.MapPost("/extend", (Guid tenant, Guid protectedObject, ExtendRequest request, LockService locks) =>
            locks.Extend(tenant, protectedObject, request.BySeconds) is { } moved
                ? Results.Ok(new ExtendResponse(moved))
                : Results.BadRequest("An end date can only move later."))
            .AddEndpointFilter(new RequireOperation(VaultOperation.Extend));

        v1.MapGet("/status", (MetadataStore metadata, IObjectSealer sealer) =>
        {
            var (objects, bytes, unsealed) = metadata.Totals();
            var drive = new DriveInfo(Path.GetFullPath(options.DataRoot));
            return Results.Ok(new StatusDto(ProductInfo.Version, objects, bytes, unsealed, sealer.Enabled, drive.AvailableFreeSpace, drive.TotalSize));
        }).AddEndpointFilter(new RequireOperation(VaultOperation.Status));
    }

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
