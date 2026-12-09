using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Vaulty.Vault;

/// <summary>
/// A vault serves only the tenants it holds. Every request that names a tenant (in an object key, a list prefix, a claim,
/// a release, a legal hold) is refused for a tenant the vault does not know, with status 421 and a body that says so, and
/// the vault raises an alarm on its own channel. Vaulty's list of which tenant lives on which vault is a cache: if
/// someone changes it, the vault that is wrongly named refuses, and nothing is written to, read from or removed on it.
/// </summary>
public static class TenantGate
{
    /// <summary>421 Misdirected Request: this vault is not the one for the tenant.</summary>
    public const int UnknownTenantStatus = StatusCodes.Status421MisdirectedRequest;

    public const string UnknownTenantError = "unknown-tenant";

    /// <summary>The refusal, after recording it and raising a (throttled) alarm.</summary>
    public static IResult Refuse(HttpContext http, Guid tenant)
    {
        var client = http.Items[ClientAuthentication.ClientItem] is VaultClient c ? $"{c.Name} ({c.Thumbprint[..12]})" : "unknown";
        http.RequestServices.GetRequiredService<ILogger<RequireKnownTenant>>()
            .LogWarning("Refused {Method} {Path} for tenant {Tenant}: the vault does not hold this tenant ({Client})", http.Request.Method,
                http.Request.Path, tenant, client);
        http.RequestServices.GetService<AlarmService>()?.RaiseThrottled(AlarmService.Critical, UnknownTenantError,
            $"Refused a request for tenant {tenant} from {client}: this vault does not hold that tenant. Vaulty's placement list may have been changed.",
            throttleKey: $"{UnknownTenantError}:{tenant:N}");
        return Results.Json(new UnknownTenantDto(UnknownTenantError, tenant), statusCode: UnknownTenantStatus);
    }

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
        if (TenantGate.TenantOf(http) is { } tenant && !http.RequestServices.GetRequiredService<MetadataStore>().KnowsTenant(tenant))
        {
            // A tenant that left this vault was shredded here: reading it answers what is left (nothing), without an alarm.
            // Everything else for it, and anything for a tenant the vault never held, is refused.
            var read = HttpMethods.IsGet(http.Request.Method) || HttpMethods.IsHead(http.Request.Method);
            if (!(read && http.RequestServices.GetRequiredService<MetadataStore>().FindTenant(tenant) is { State: VaultTenantState.Left }))
            {
                return TenantGate.Refuse(http, tenant);
            }
        }
        return await next(context).ConfigureAwait(false);
    }
}
