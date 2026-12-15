using System.Text.Json.Serialization;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Vaulty.Core.Abstractions;
using Vaulty.Core.Notifications;
using Vaulty.Graph.Onboarding;
using Vaulty.Infrastructure.Storage;

namespace Vaulty.Infrastructure.Platform;

/// <summary>SMTP settings without the password (that is the secret "smtp.password").</summary>
public sealed record SmtpSettings(
    [property: JsonPropertyName("host")] string Host,
    [property: JsonPropertyName("port")] int Port,
    [property: JsonPropertyName("security")] string Security,
    [property: JsonPropertyName("user_name")] string? UserName,
    [property: JsonPropertyName("from_address")] string FromAddress,
    [property: JsonPropertyName("from_name")] string FromName)
{
    public const string SettingKey = "smtp";
    public const string PasswordSecret = "smtp.password";
}

/// <summary>Which service Vaulty sends its mail through. Without this setting, SMTP (as before there was a choice).</summary>
public sealed record MailProviderSettings([property: JsonPropertyName("provider")] string Provider)
{
    public const string SettingKey = "mail";
    public const string Smtp = "smtp";
    public const string Microsoft365 = "microsoft365";
}

/// <summary>
/// Mail through Microsoft 365: an app registration in the organization's own tenant that may send as one mailbox only.
/// Its certificate (with the private key) is the secret <see cref="CertificateSecret"/>.
/// </summary>
public sealed record Microsoft365MailSettings(
    [property: JsonPropertyName("sender")] string Sender,
    [property: JsonPropertyName("tenant_id")] Guid? TenantId,
    [property: JsonPropertyName("client_id")] Guid? ClientId,
    [property: JsonPropertyName("certificate_thumbprint")] string? CertificateThumbprint,
    [property: JsonPropertyName("certificate_expires_at")] DateTimeOffset? CertificateExpiresAt)
{
    public const string SettingKey = "mail.microsoft365";
    public const string CertificateSecret = "mail.microsoft365.certificate";
    public const string AppName = "Vaulty mail";

    public bool Complete => TenantId is not null && ClientId is not null && CertificateThumbprint is not null && Sender.Length > 0;
}

/// <summary>How the web interface shows times, and the defaults for new webhooks.</summary>
public sealed record DisplaySettings(
    [property: JsonPropertyName("time_zone")] string TimeZone,
    [property: JsonPropertyName("webhook_timeout_seconds")] int WebhookTimeoutSeconds,
    [property: JsonPropertyName("webhook_events")] IReadOnlyList<string> WebhookEvents)
{
    public const string SettingKey = "display";

    public static DisplaySettings Default { get; } = new("Europe/Brussels", 10,
        ["backup.failed", "backup.partial", "tenant.consent_lost", "verification.failed", "restore.completed"]);
}

/// <summary>Time zones by IANA id on every platform (Windows hosts resolve the matching Windows zone); UTC when unknown.</summary>
public static class TimeZones
{
    public static TimeZoneInfo Resolve(string? id)
    {
        if (string.IsNullOrWhiteSpace(id)) return TimeZoneInfo.Utc;
        if (TimeZoneInfo.TryFindSystemTimeZoneById(id, out var zone)) return zone;
        return TimeZoneInfo.TryConvertIanaIdToWindowsId(id, out var windows) && TimeZoneInfo.TryFindSystemTimeZoneById(windows, out var w) ? w : TimeZoneInfo.Utc;
    }
}

public sealed record MailMessage(string To, string Subject, string Text, string? Html);

public interface IMailSender
{
    Task SendAsync(MailMessage message, CancellationToken cancellationToken = default);
}

/// <summary>Whether mail is set up, through either service.</summary>
public static class MailConfiguration
{
    public static async Task<string?> ProviderAsync(PlatformSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var provider = (await settings.GetAsync<MailProviderSettings>(MailProviderSettings.SettingKey, cancellationToken).ConfigureAwait(false))?.Provider
                       ?? MailProviderSettings.Smtp;
        if (provider == MailProviderSettings.Microsoft365)
        {
            return await settings.GetAsync<Microsoft365MailSettings>(Microsoft365MailSettings.SettingKey, cancellationToken).ConfigureAwait(false) is { Complete: true }
                ? provider
                : null;
        }
        return await settings.GetAsync<SmtpSettings>(SmtpSettings.SettingKey, cancellationToken).ConfigureAwait(false) is null ? null : MailProviderSettings.Smtp;
    }

    public static async Task<bool> IsConfiguredAsync(PlatformSettings settings, CancellationToken cancellationToken = default) =>
        await ProviderAsync(settings, cancellationToken).ConfigureAwait(false) is not null;

    /// <summary>The mail services, and an <see cref="IMailSender"/> that sends through the one chosen in the settings.</summary>
    public static IServiceCollection AddVaultyMail(this IServiceCollection services, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var endpoints = new Microsoft365MailEndpoints(
            new Uri(configuration["Vaulty:Microsoft:AuthorityHost"] ?? Microsoft365MailEndpoints.Public.AuthorityHost.ToString()),
            new Uri(configuration["Vaulty:Microsoft:GraphBaseUrl"] ?? Microsoft365MailEndpoints.Public.Graph.ToString()));
        var http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        services.AddSingleton(sp => new Microsoft365MailClient(http, endpoints, sp.GetRequiredService<TimeProvider>()));
        services.AddSingleton<SmtpMailSender>();
        services.AddSingleton<Microsoft365MailSender>();
        services.AddSingleton<IMailSender, MailRouter>();
        return services;
    }

    /// <summary>A failed delivery that is not a bug: the next attempt or the administrator can fix it.</summary>
    public static bool IsDeliveryFailure(Exception exception) => exception is MailDeliveryException or MailKit.ServiceNotConnectedException
        or MailKit.Net.Smtp.SmtpCommandException or MailKit.Net.Smtp.SmtpProtocolException or System.Net.Sockets.SocketException or IOException
        or MailKit.Security.AuthenticationException or MailKit.Security.SslHandshakeException;
}

/// <summary>Sends through the service the settings choose: Microsoft 365 or SMTP.</summary>
public sealed class MailRouter(PlatformSettings settings, SmtpMailSender smtp, Microsoft365MailSender microsoft365) : IMailSender
{
    public async Task SendAsync(MailMessage message, CancellationToken cancellationToken = default)
    {
        var provider = (await settings.GetAsync<MailProviderSettings>(MailProviderSettings.SettingKey, cancellationToken).ConfigureAwait(false))?.Provider;
        await (provider == MailProviderSettings.Microsoft365 ? microsoft365.SendAsync(message, cancellationToken) : smtp.SendAsync(message, cancellationToken))
            .ConfigureAwait(false);
    }
}

/// <summary>
/// Mail through Microsoft Graph as the "Vaulty mail" application, and its set-up: the certificate, the script that creates
/// the app registration and the Exchange Online grant for the one sender mailbox, and the ids.
/// </summary>
public sealed class Microsoft365MailSender(PlatformSettings settings, ISecretStore secrets, Microsoft365MailClient client, TimeProvider clock) : IMailSender
{
    public async Task<Microsoft365MailSettings?> GetAsync(CancellationToken cancellationToken = default) =>
        await settings.GetAsync<Microsoft365MailSettings>(Microsoft365MailSettings.SettingKey, cancellationToken).ConfigureAwait(false);

    public async Task SendAsync(MailMessage message, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        var account = await AccountAsync(cancellationToken).ConfigureAwait(false);
        using (account.Certificate)
        {
            await client.SendAsync(account, new Microsoft365MailMessage(message.To, message.Subject, message.Text, message.Html), cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>True when Entra grants Mail.Send to the application, which allows sending as every mailbox of the tenant.</summary>
    public async Task<bool> HasTenantWidePermissionAsync(CancellationToken cancellationToken = default)
    {
        var account = await AccountAsync(cancellationToken).ConfigureAwait(false);
        using (account.Certificate)
        {
            return await client.HasTenantWidePermissionAsync(account, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// A new certificate for the sender mailbox. The app registration must be made (or get the new certificate) again, so
    /// the ids are cleared until they are entered again.
    /// </summary>
    public async Task<Microsoft365MailSettings> CreateCertificateAsync(string sender, string actor, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sender);
        if (!System.Net.Mail.MailAddress.TryCreate(sender.Trim(), out _)) throw new ArgumentException("The sender must be an e-mail address.", nameof(sender));
        var certificate = TenantCertificate.Create(Microsoft365MailSettings.AppName, clock);
        await secrets.SetAsync(Microsoft365MailSettings.CertificateSecret, certificate.Pfx, actor, cancellationToken).ConfigureAwait(false);
        await secrets.PruneAsync(Microsoft365MailSettings.CertificateSecret, 1, cancellationToken).ConfigureAwait(false);
        var value = new Microsoft365MailSettings(sender.Trim(), null, null, certificate.Thumbprint, certificate.NotAfter);
        await settings.SetAsync(Microsoft365MailSettings.SettingKey, value, actor, cancellationToken).ConfigureAwait(false);
        return value;
    }

    public async Task<byte[]?> PublicCertificateAsync(CancellationToken cancellationToken = default)
    {
        using var secret = await secrets.GetAsync(Microsoft365MailSettings.CertificateSecret, cancellationToken).ConfigureAwait(false);
        return secret is null ? null : TenantCertificate.FromPfx(secret.Reveal()).PublicCertificate;
    }

    /// <summary>The set-up script for the current certificate and sender, or null before there is a certificate.</summary>
    public async Task<string?> ScriptAsync(CancellationToken cancellationToken = default)
    {
        var current = await GetAsync(cancellationToken).ConfigureAwait(false);
        var certificate = await PublicCertificateAsync(cancellationToken).ConfigureAwait(false);
        return current is null || certificate is null ? null : Microsoft365MailSetup.PowerShell(Microsoft365MailSettings.AppName, current.Sender, certificate);
    }

    public async Task<Microsoft365MailSettings> SaveIdsAsync(Guid tenantId, Guid clientId, string actor, CancellationToken cancellationToken = default)
    {
        var current = await GetAsync(cancellationToken).ConfigureAwait(false)
                      ?? throw new InvalidOperationException("Create the certificate first.");
        var value = current with { TenantId = tenantId, ClientId = clientId };
        await settings.SetAsync(Microsoft365MailSettings.SettingKey, value, actor, cancellationToken).ConfigureAwait(false);
        return value;
    }

    private async Task<Microsoft365MailAccount> AccountAsync(CancellationToken cancellationToken)
    {
        var current = await GetAsync(cancellationToken).ConfigureAwait(false);
        if (current is not { Complete: true }) throw new MailDeliveryException("Mail through Microsoft 365 is not set up completely (Settings > E-mail and display).");
        using var secret = await secrets.GetAsync(Microsoft365MailSettings.CertificateSecret, cancellationToken).ConfigureAwait(false)
                           ?? throw new MailDeliveryException("The certificate of the mail application is missing; create a new one.");
        return new Microsoft365MailAccount(current.TenantId!.Value, current.ClientId!.Value, TenantCertificate.Load(secret.Reveal()), current.Sender);
    }
}

/// <summary>Sends mail with MailKit using the SMTP settings and the password from the secrets store. Plain text is always included.</summary>
public sealed class SmtpMailSender(PlatformSettings settings, ISecretStore secrets) : IMailSender
{
    public async Task SendAsync(MailMessage message, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        var smtp = await settings.GetAsync<SmtpSettings>(SmtpSettings.SettingKey, cancellationToken).ConfigureAwait(false)
                   ?? throw new MailDeliveryException("SMTP is not configured.");
        var mime = new MimeMessage();
        mime.From.Add(new MailboxAddress(smtp.FromName, smtp.FromAddress));
        mime.To.Add(MailboxAddress.Parse(message.To));
        mime.Subject = message.Subject;
        mime.Body = new BodyBuilder { TextBody = message.Text, HtmlBody = message.Html }.ToMessageBody();

        using var client = new SmtpClient();
        var security = smtp.Security switch
        {
            "ssl" => SecureSocketOptions.SslOnConnect,
            "none" => SecureSocketOptions.None,
            _ => SecureSocketOptions.StartTls,
        };
        await client.ConnectAsync(smtp.Host, smtp.Port, security, cancellationToken).ConfigureAwait(false);
        if (!string.IsNullOrEmpty(smtp.UserName))
        {
            using var password = await secrets.GetAsync(SmtpSettings.PasswordSecret, cancellationToken).ConfigureAwait(false);
            await client.AuthenticateAsync(smtp.UserName, password?.RevealString() ?? "", cancellationToken).ConfigureAwait(false);
        }
        await client.SendAsync(mime, cancellationToken).ConfigureAwait(false);
        await client.DisconnectAsync(true, cancellationToken).ConfigureAwait(false);
    }
}
