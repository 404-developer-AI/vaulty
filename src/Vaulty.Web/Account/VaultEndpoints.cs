using Microsoft.AspNetCore.Mvc;
using Vaulty.Core.Security;
using Vaulty.Infrastructure.Storage;
using Vaulty.Infrastructure.Web;

namespace Vaulty.Web.Account;

/// <summary>The download of the vault recovery certificate: a form post (the password never appears in a URL), after a recent "Confirm it's you".</summary>
public static class VaultEndpoints
{
    public const string RecoveryCertificatePath = "/settings/storage/recovery-certificate";

    public static void MapVaultEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapPost(RecoveryCertificatePath, async ([FromForm] string? password, HttpContext context, VaultSetup vaults, TimeProvider clock,
                ILoggerFactory logs) =>
            {
                if (!VaultyWebSetup.HasFreshStepUp(context.User, clock)) return Results.Redirect("/account/confirm?returnUrl=%2Fsettings%2Fstorage");
                try
                {
                    var pfx = await vaults.RecoveryCertificateAsync(password ?? "", context.RequestAborted);
                    logs.CreateLogger("Vaulty.Storage").LogWarning("User {User} downloaded the vault recovery certificate", VaultyWebSetup.UserId(context.User));
                    context.Response.Headers.CacheControl = "no-store";
                    return Results.File(pfx, "application/x-pkcs12", "vaulty-vault-recovery.p12");
                }
                catch (StorageSetupException ex)
                {
                    return Results.Problem(ex.Message, statusCode: StatusCodes.Status400BadRequest);
                }
            })
            .RequireAuthorization("perm:" + Permissions.StorageManage);
    }
}
