using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Vaulty.Vault;

/// <summary>
/// Every request carries a client certificate (TLS requires one). This checks that the vault trusts it: known, not
/// revoked and within its validity. Anything else is refused and logged; the request never reaches an endpoint.
/// </summary>
public sealed class ClientAuthentication(RequestDelegate next, MetadataStore metadata, TimeProvider clock, ILogger<ClientAuthentication> logger)
{
    public const string ClientItem = "vault.client";
    private static readonly PathString PairPath = "/v1/pair";

    public async Task InvokeAsync(HttpContext context)
    {
        var certificate = context.Connection.ClientCertificate;
        if (certificate is null)
        {
            logger.LogWarning("Refused a request without a client certificate from {Remote}", context.Connection.RemoteIpAddress);
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return;
        }
        if (context.Request.Path == PairPath)
        {
            // The client is not known before pairing; the pairing endpoint checks the proof of the code instead.
            await next(context).ConfigureAwait(false);
            return;
        }
        var thumbprint = CertificateThumbprint.Of(certificate);
        var client = metadata.FindClient(thumbprint);
        var now = clock.GetUtcNow();
        string? refusal = client switch
        {
            null => "unknown client certificate",
            { RevokedAt: not null } => "revoked client certificate",
            _ when now < certificate.NotBefore.ToUniversalTime() || now > certificate.NotAfter.ToUniversalTime() => "client certificate outside its validity",
            _ => null,
        };
        if (refusal is not null)
        {
            logger.LogWarning("Refused {Method} {Path}: {Reason} {Thumbprint} from {Remote}",
                context.Request.Method, context.Request.Path, refusal, thumbprint, context.Connection.RemoteIpAddress);
            context.RequestServices.GetService<AlarmService>()?.RaiseThrottled(AlarmService.Warning, "client-refused",
                $"Refused a {refusal} ({thumbprint[..12]}) from {context.Connection.RemoteIpAddress}.");
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }
        context.Items[ClientItem] = client;
        await next(context).ConfigureAwait(false);
    }
}

/// <summary>Endpoint filter: the client's role must allow the operation of the endpoint.</summary>
public sealed class RequireOperation(VaultOperation operation) : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var http = context.HttpContext;
        if (http.Items[ClientAuthentication.ClientItem] is not VaultClient client || !VaultPermissions.Allows(client.Role, operation))
        {
            var role = (http.Items[ClientAuthentication.ClientItem] as VaultClient)?.Role;
            http.RequestServices.GetRequiredService<ILogger<RequireOperation>>()
                .LogWarning("Refused {Operation} for role {Role} ({Path})", operation, role, http.Request.Path);
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }
        return await next(context).ConfigureAwait(false);
    }
}
