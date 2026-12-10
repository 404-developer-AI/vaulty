using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Vaulty.Vault;

/// <summary>
/// A vault serves only the tenants it holds. Every request that names a tenant (in an object key, a list prefix, a claim,
/// a release, a legal hold) is refused for a tenant the vault does not know, with status 421 and a body that says so, and
/// the vault raises an alarm on its own channel. Vaulty's list of which tenant lives on which vault is a cache: if
/// someone changes it, the vault that is wrongly named refuses, and nothing is written to, read from or removed on it.
/// Moves add three answers: a tenant (or protected object) that moved away is refused with 421 and says so (Vaulty then
/// follows it); while a move waits for its receipt, writes in its scope are refused with 409 and may be tried again.
/// </summary>
public static class TenantGate
{
    /// <summary>421 Misdirected Request: this vault is not the one for the tenant.</summary>
    public const int UnknownTenantStatus = StatusCodes.Status421MisdirectedRequest;

    public const string UnknownTenantError = "unknown-tenant";

    /// <summary>The tenant moved to another vault (with a valid receipt).</summary>
    public const string TenantMovedError = "tenant-moved";

    /// <summary>The protected object moved to another vault; its tenant may still live here.</summary>
    public const string ObjectMovedError = "object-moved";

    /// <summary>A move of the tenant waits for its receipt; writes in its scope wait too (409, try again).</summary>
    public const string MovingError = "tenant-moving";

    /// <summary>The refusal, after recording it and raising a (throttled) alarm.</summary>
    public static IResult Refuse(HttpContext http, Guid tenant)
    {
        var client = ClientOf(http);
        http.RequestServices.GetRequiredService<ILogger<RequireKnownTenant>>()
            .LogWarning("Refused {Method} {Path} for tenant {Tenant}: the vault does not hold this tenant ({Client})", http.Request.Method,
                http.Request.Path, tenant, client);
        http.RequestServices.GetService<AlarmService>()?.RaiseThrottled(AlarmService.Critical, UnknownTenantError,
            $"Refused a request for tenant {tenant} from {client}: this vault does not hold that tenant. Vaulty's placement list may have been changed.",
            throttleKey: $"{UnknownTenantError}:{tenant:N}");
        return Results.Json(new UnknownTenantDto(UnknownTenantError, tenant), statusCode: UnknownTenantStatus);
    }

    /// <summary>
    /// The answer for a request about <paramref name="tenant"/> (and <paramref name="protectedObject"/>, or the object a
    /// snapshot key names), or null to let it through.
    /// </summary>
    /// <param name="write">The request adds or changes something (a write, a claim, a release, a hold).</param>
    /// <param name="cleanup">Garbage collection removing what the vault released (also allowed for a tenant that moved away).</param>
    public static IResult? Check(HttpContext http, Guid tenant, Guid? protectedObject, string? key, bool write, bool cleanup = false)
    {
        var metadata = http.RequestServices.GetRequiredService<MetadataStore>();
        if (tenant == MetadataStore.ProbeTenant) return null;
        switch (metadata.FindTenant(tenant)?.State)
        {
            case VaultTenantState.Admitted:
                break;
            case VaultTenantState.Moved when cleanup:
                return null;
            case VaultTenantState.Moved:
                return Moved(http, tenant, TenantMovedError);
            case VaultTenantState.Left when !write:
                // A tenant that left this vault was shredded here: reading it answers what is left (nothing), without an alarm.
                return null;
            default:
                return Refuse(http, tenant);
        }
        var objectId = protectedObject ?? SnapshotObjectOf(key, tenant);
        if (objectId is { } o && !metadata.HoldsObject(tenant, o))
        {
            // What a moved object left here may still be read and cleaned up until garbage collection removed it; nothing is added.
            if (!write && protectedObject is null) return null;
            return Moved(http, tenant, ObjectMovedError);
        }
        if (write && metadata.ActiveMove(tenant) is { Direction: MoveDirection.Out, Status: MoveStatus.Frozen } frozen && Covers(frozen, objectId, key, tenant))
        {
            http.Response.Headers.RetryAfter = "60";
            return Results.Json(new MoveRefusalDto(MovingError, $"A move of this tenant to another vault waits for its receipt ({frozen.Id}); try again shortly."),
                statusCode: StatusCodes.Status409Conflict);
        }
        return null;
    }

    /// <summary>
    /// Whether a frozen move covers a write: for a whole tenant every write; for a protected object its own claims and
    /// snapshots, the tenant's key files, and everything about the tenant as a whole (its releases and legal holds).
    /// </summary>
    private static bool Covers(VaultMove move, Guid? objectId, string? key, Guid tenant)
    {
        if (move.ProtectedObject is not { } moving) return true;
        if (objectId is { } o) return o == moving;
        if (key is null) return true;
        return key.StartsWith(ObjectKeys.KeyPrefix(tenant), StringComparison.Ordinal);
    }

    private static IResult Moved(HttpContext http, Guid tenant, string error)
    {
        http.RequestServices.GetRequiredService<ILogger<RequireKnownTenant>>()
            .LogWarning("Refused {Method} {Path} for tenant {Tenant}: {Error} ({Client})", http.Request.Method, http.Request.Path, tenant, error, ClientOf(http));
        http.RequestServices.GetService<AlarmService>()?.RaiseThrottled(AlarmService.Warning, error,
            $"Refused a request for tenant {tenant} from {ClientOf(http)}: it moved to another vault ({error}).", throttleKey: $"{error}:{tenant:N}");
        return Results.Json(new UnknownTenantDto(error, tenant), statusCode: UnknownTenantStatus);
    }

    /// <summary>The protected object a key under <c>tenants/{tenant}/snapshots/{object}/</c> belongs to.</summary>
    public static Guid? SnapshotObjectOf(string? key, Guid tenant)
    {
        if (key is null) return null;
        var prefix = $"{ObjectKeys.TenantPrefix(tenant)}snapshots/";
        if (!key.StartsWith(prefix, StringComparison.Ordinal)) return null;
        var rest = key.AsSpan(prefix.Length);
        var end = rest.IndexOf('/');
        return end > 0 && Guid.TryParseExact(rest[..end], "D", out var id) ? id : null;
    }

    private static string ClientOf(HttpContext http) =>
        http.Items[ClientAuthentication.ClientItem] is VaultClient c ? $"{c.Name} ({c.Thumbprint[..12]})" : "unknown";

    /// <summary>The tenant a request names in its route (<c>key</c>, <c>tenant</c>) or query (<c>prefix</c>), if any.</summary>
    public static Guid? TenantOf(HttpContext http)
    {
        if (http.Request.RouteValues.TryGetValue("tenant", out var t) && Guid.TryParse(t?.ToString(), out var tenant)) return tenant;
        if (http.Request.RouteValues.TryGetValue("key", out var key) && ObjectKeys.TenantOf(key?.ToString()) is { } fromKey) return fromKey;
        if (http.Request.Query.TryGetValue("prefix", out var prefix) && ObjectKeys.TenantOf(prefix.ToString()) is { } fromPrefix) return fromPrefix;
        return null;
    }
}

/// <summary>Refuses a request for a tenant this vault does not hold (see <see cref="TenantGate"/>). Runs after the role check.</summary>
public sealed class RequireKnownTenant : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var http = context.HttpContext;
        if (TenantGate.TenantOf(http) is { } tenant)
        {
            var key = http.Request.RouteValues.TryGetValue("key", out var k) ? k?.ToString() : null;
            Guid? protectedObject = http.Request.RouteValues.TryGetValue("protectedObject", out var p) && Guid.TryParse(p?.ToString(), out var o) ? o : null;
            var method = http.Request.Method;
            // Garbage collection removes what the vault released (also a moved tenant's copy here), and asks what may go;
            // the vault itself decides per object.
            var cleanup = HttpMethods.IsDelete(method) || http.Request.Path.StartsWithSegments("/v1/deletable");
            var write = !cleanup && (HttpMethods.IsPut(method) || HttpMethods.IsPost(method));
            if (TenantGate.Check(http, tenant, protectedObject, key, write, cleanup) is { } refusal) return refusal;
        }
        return await next(context).ConfigureAwait(false);
    }
}
