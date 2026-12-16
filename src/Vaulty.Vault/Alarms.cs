using System.Collections.Concurrent;
using System.Net.Http.Json;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;
using Vaulty.Core.Notifications;

namespace Vaulty.Vault;

/// <summary>Where the vault sends its own alarms, independent of Vaulty (section <c>Vault:Alarms</c>).</summary>
public sealed class AlarmOptions
{
    /// <summary>An HTTPS endpoint that receives a JSON message per batch of alarms.</summary>
    public string? WebhookUrl { get; set; }

    public string? SmtpHost { get; set; }
    public int SmtpPort { get; set; } = 587;

    /// <summary>starttls (default), ssl or none.</summary>
    public string SmtpSecurity { get; set; } = "starttls";

    public string? SmtpUserName { get; set; }

    /// <summary>Read from the vault's own configuration file, which only the service can read.</summary>
    public string? SmtpPassword { get; set; }

    /// <summary>For mail through SMTP the sender address; for mail through Microsoft 365 the mailbox the mail is sent as.</summary>
    public string? MailFrom { get; set; }

    public string? MailTo { get; set; }

    /// <summary>Mail through Microsoft 365: the tenant of the vault's own app registration.</summary>
    public string? GraphTenantId { get; set; }

    /// <summary>Mail through Microsoft 365: the application (client) id of the vault's own app registration.</summary>
    public string? GraphClientId { get; set; }

    /// <summary>Mail through Microsoft 365: the app's certificate with its private key (PKCS#12, base64), only in this file.</summary>
    public string? GraphCertificate { get; set; }

    /// <summary>Mail through Microsoft 365, set up completely (the ids are entered after the script ran).</summary>
    public bool Microsoft365 => Guid.TryParse(GraphTenantId, out _) && Guid.TryParse(GraphClientId, out _) && !string.IsNullOrEmpty(GraphCertificate)
                                && !string.IsNullOrEmpty(MailFrom) && !string.IsNullOrEmpty(MailTo);

    public bool Smtp => !string.IsNullOrEmpty(SmtpHost) && !string.IsNullOrEmpty(MailTo);

    public bool AnyChannel => !string.IsNullOrEmpty(WebhookUrl) || Smtp || Microsoft365;

    /// <summary>Only for development and tests: lets alarm webhooks added from the portal reach http and private addresses.</summary>
    public bool AllowPrivateWebhooks { get; set; }
}

/// <summary>The alarm channels an <see cref="AlarmOptions"/> configures, and a test message over each.</summary>
public static class AlarmChannels
{
    public static IReadOnlyList<IAlarmChannel> From(AlarmOptions options, HttpClient http)
    {
        ArgumentNullException.ThrowIfNull(options);
        var channels = new List<IAlarmChannel>();
        if (!string.IsNullOrEmpty(options.WebhookUrl)) channels.Add(new WebhookAlarmChannel(http, options.WebhookUrl));
        if (options.Microsoft365) channels.Add(new Microsoft365AlarmChannel(new Microsoft365MailClient(http), options));
        else if (options.Smtp) channels.Add(new MailAlarmChannel(options));
        return channels;
    }

    /// <summary>
    /// Sends one test message over every channel, each within <paramref name="timeout"/>, and says per channel whether it
    /// arrived at the receiving server or why not. A channel that fails here would fail for a real alarm too.
    /// </summary>
    public static async Task<IReadOnlyList<(string Channel, string? Error)>> TestAsync(string vaultName, IReadOnlyList<IAlarmChannel> channels, DateTimeOffset now,
        TimeSpan timeout, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(channels);
        var test = new VaultEvent(0, now, AlarmService.Info, "test-alarm", "A test alarm from the vault's console: this channel works.", true, null);
        var results = new List<(string, string?)>();
        foreach (var channel in channels)
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            limit.CancelAfter(timeout);
            try
            {
                await channel.SendAsync(vaultName, [test], limit.Token).ConfigureAwait(false);
                // Sent, but an app that may send as every mailbox of the tenant is a risk of its own: report it as a failure.
                results.Add((channel.Name, channel is Microsoft365AlarmChannel m365 && await m365.HasTenantWidePermissionAsync(limit.Token).ConfigureAwait(false)
                    ? "the test alarm was sent, but Entra grants this app the Microsoft Graph permission Mail.Send, so it may send as every mailbox of the tenant. " +
                      "Remove that permission from the app registration; the Exchange Online grant for the one mailbox is all the vault needs."
                    : null));
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                var reason = ex is OperationCanceledException ? $"no answer within {timeout.TotalSeconds:F0} seconds" : ex.Message.Split('\n')[0].Trim();
                results.Add((channel.Name, reason));
            }
        }
        return results;
    }
}

/// <summary>Sends a batch of alarms; throws when it could not.</summary>
public interface IAlarmChannel
{
    string Name { get; }

    /// <summary>The stable name its delivery status is kept under.</summary>
    string Key => Name;

    Task SendAsync(string vaultName, IReadOnlyList<VaultEvent> alarms, CancellationToken cancellationToken);
}

public sealed class WebhookAlarmChannel(HttpClient http, string url) : IAlarmChannel
{
    public string Name => "webhook";

    public string Key => "console:webhook";

    public async Task SendAsync(string vaultName, IReadOnlyList<VaultEvent> alarms, CancellationToken cancellationToken)
    {
        var body = new
        {
            vault = vaultName,
            alarms = alarms.Select(a => new { at = a.At, severity = a.Severity, kind = a.Kind, message = a.Message }),
        };
        // A body with a known length: simple receivers do not read a chunked body.
        using var content = new ByteArrayContent(System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(body));
        content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        using var response = await http.PostAsync(url, content, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
    }
}

public sealed class MailAlarmChannel(AlarmOptions options) : IAlarmChannel
{
    public string Name => "mail";

    public string Key => "console:mail";

    public static string Subject(string vaultName, IReadOnlyList<VaultEvent> alarms)
    {
        ArgumentNullException.ThrowIfNull(alarms);
        var worst = alarms.Any(a => a.Severity == AlarmService.Critical) ? "CRITICAL" : alarms.Any(a => a.Severity == AlarmService.Warning) ? "Warning" : "Info";
        return alarms.Count == 1 ? $"[Vaulty Vault {vaultName}] {worst}: {alarms[0].Kind}" : $"[Vaulty Vault {vaultName}] {worst}: {alarms.Count} messages";
    }

    public static string Text(IReadOnlyList<VaultEvent> alarms) =>
        string.Join("\n\n", alarms.Select(a => $"{a.At:u}  {a.Severity.ToUpperInvariant()}  {a.Kind}\n{a.Message}"));

    public async Task SendAsync(string vaultName, IReadOnlyList<VaultEvent> alarms, CancellationToken cancellationToken)
    {
        var message = new MimeMessage();
        message.From.Add(MailboxAddress.Parse(options.MailFrom ?? options.MailTo!));
        message.To.Add(MailboxAddress.Parse(options.MailTo!));
        message.Subject = Subject(vaultName, alarms);
        message.Body = new TextPart("plain") { Text = Text(alarms) };
        using var client = new SmtpClient();
        var security = options.SmtpSecurity switch
        {
            "ssl" => SecureSocketOptions.SslOnConnect,
            "none" => SecureSocketOptions.None,
            _ => SecureSocketOptions.StartTls,
        };
        await client.ConnectAsync(options.SmtpHost!, options.SmtpPort, security, cancellationToken).ConfigureAwait(false);
        if (!string.IsNullOrEmpty(options.SmtpUserName))
        {
            await client.AuthenticateAsync(options.SmtpUserName, options.SmtpPassword ?? "", cancellationToken).ConfigureAwait(false);
        }
        await client.SendAsync(message, cancellationToken).ConfigureAwait(false);
        await client.DisconnectAsync(true, cancellationToken).ConfigureAwait(false);
    }
}

/// <summary>
/// Mail through Microsoft Graph as the vault's own app registration, which Exchange Online lets send as one mailbox only.
/// Separate from Vaulty's mail on purpose: whoever controls Vaulty cannot stop or forge the vault's alarms.
/// </summary>
public sealed class Microsoft365AlarmChannel(Microsoft365MailClient client, AlarmOptions options) : IAlarmChannel
{
    public string Name => "mail (Microsoft 365)";

    public string Key => "console:microsoft365";

    public async Task SendAsync(string vaultName, IReadOnlyList<VaultEvent> alarms, CancellationToken cancellationToken)
    {
        using var certificate = Certificate();
        await client.SendAsync(Account(certificate), new Microsoft365MailMessage(options.MailTo!, MailAlarmChannel.Subject(vaultName, alarms), MailAlarmChannel.Text(alarms)),
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>True when Entra grants the app Mail.Send, which allows sending as every mailbox of the tenant.</summary>
    public async Task<bool> HasTenantWidePermissionAsync(CancellationToken cancellationToken)
    {
        using var certificate = Certificate();
        return await client.HasTenantWidePermissionAsync(Account(certificate), cancellationToken).ConfigureAwait(false);
    }

    private Microsoft365MailAccount Account(System.Security.Cryptography.X509Certificates.X509Certificate2 certificate) =>
        new(Guid.Parse(options.GraphTenantId!), Guid.Parse(options.GraphClientId!), certificate, options.MailFrom!);

    private System.Security.Cryptography.X509Certificates.X509Certificate2 Certificate() =>
        System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(options.GraphCertificate!), null,
            System.Security.Cryptography.X509Certificates.X509KeyStorageFlags.EphemeralKeySet);
}

/// <summary>
/// The vault's own log and alarms. Every event is written to the log first (the metadata database); alarms are then sent
/// over every channel from that log: the channels set on the console and the webhooks added from the portal. An alarm
/// that no channel could take is sent again at the next attempt. Each channel's last delivery and last error are kept, so
/// a broken channel shows in the portal. Repeating alarms of one kind (refused certificates, refused deletions) are
/// limited to one per hour; the rest is still logged.
/// </summary>
public sealed class AlarmService(MetadataStore metadata, TimeProvider clock, IEnumerable<IAlarmChannel> channels, VaultOptions options,
    ILogger<AlarmService> logger)
{
    public const string Info = "info";
    public const string Warning = "warning";
    public const string Critical = "critical";

    private static readonly TimeSpan ThrottleWindow = TimeSpan.FromHours(1);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _lastByKind = new();
    private readonly IAlarmChannel[] _channels = channels.ToArray();
    private readonly Lazy<HttpClient> _portalHttp = new(() => AlarmHttp.Create(options.Alarms.AllowPrivateWebhooks));

    public bool HasChannel => _channels.Length > 0 || metadata.ListAlarmChannels().Count > 0;

    /// <summary>The channels set on the console (vault.json).</summary>
    public IReadOnlyList<IAlarmChannel> ConsoleChannels => _channels;

    /// <summary>The console's channels and the portal's webhooks, as they are now.</summary>
    public IReadOnlyList<IAlarmChannel> AllChannels() =>
        [.. _channels, .. metadata.ListAlarmChannels().Select(c => new PortalWebhookAlarmChannel(_portalHttp.Value, c, clock))];

    /// <summary>Logs an event and, when <paramref name="alarm"/>, queues it for the alarm channels.</summary>
    public void Raise(string severity, string kind, string message, bool alarm = true)
    {
        metadata.AddEvent(clock.GetUtcNow(), severity, kind, message, alarm);
        var level = severity switch { Critical => LogLevel.Critical, Warning => LogLevel.Warning, _ => LogLevel.Information };
        logger.Log(level, "Vault event {Kind}: {Message}", kind, message);
    }

    /// <summary>Like <see cref="Raise"/>, but at most one alarm per kind (or per <paramref name="throttleKey"/>) per hour.</summary>
    public void RaiseThrottled(string severity, string kind, string message, string? throttleKey = null)
    {
        var now = clock.GetUtcNow();
        var alarm = true;
        _lastByKind.AddOrUpdate(throttleKey ?? kind, now, (_, last) =>
        {
            if (now - last < ThrottleWindow)
            {
                alarm = false;
                return last;
            }
            return now;
        });
        Raise(severity, kind, message, alarm);
    }

    /// <summary>Sends queued alarms; returns how many went out. Failures are logged, kept per channel and retried at the next call.</summary>
    public async Task<int> SendPendingAsync(CancellationToken cancellationToken)
    {
        var all = AllChannels();
        if (all.Count == 0) return 0;
        var pending = metadata.Events(100, unsentAlarmsOnly: true);
        if (pending.Count == 0) return 0;
        var delivered = false;
        foreach (var channel in all)
        {
            try
            {
                await channel.SendAsync(options.ServerName, pending, cancellationToken).ConfigureAwait(false);
                metadata.RecordAlarmDelivery(channel.Key, clock.GetUtcNow(), null);
                delivered = true;
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                metadata.RecordAlarmDelivery(channel.Key, clock.GetUtcNow(), Reason(ex));
                logger.LogError(ex, "Alarm channel {Channel} failed; {Count} alarms wait for the next attempt", channel.Name, pending.Count);
            }
        }
        if (!delivered) return 0;
        metadata.MarkEventsSent(pending.Select(p => p.Id), clock.GetUtcNow());
        return pending.Count;
    }

    /// <summary>
    /// Why a secure connection failed, in words an administrator can act on. The vault never accepts a certificate it does
    /// not trust; a self-signed relay is fixed on the relay, or by using another channel.
    /// </summary>
    private static string TlsReason(SslHandshakeException error)
    {
        if (error.ServerCertificate is not { } certificate)
        {
            return "no secure connection: the server does not speak TLS on this port, or the security setting (starttls or ssl) is wrong";
        }
        using var server = new System.Security.Cryptography.X509Certificates.X509Certificate2(certificate);
        var subject = server.GetNameInfo(System.Security.Cryptography.X509Certificates.X509NameType.SimpleName, false);
        var problem = server.NotAfter.ToUniversalTime() < DateTime.UtcNow ? $"it expired on {server.NotAfter.ToUniversalTime():yyyy-MM-dd}"
            : server.Subject == server.Issuer ? "it is self-signed"
            : "it is not issued by a trusted authority, or not for this host name";
        return $"the server's certificate ({subject}) is not trusted: {problem}. Give the server a trusted certificate, or use another alarm channel";
    }

    /// <summary>The first line of an error, with what lies beneath a connection failure.</summary>
    public static string Reason(Exception error)
    {
        ArgumentNullException.ThrowIfNull(error);
        if (error is OperationCanceledException) return "no answer in time";
        if (error is SslHandshakeException tls) return TlsReason(tls);
        if (error is AuthenticationException) return "the mail server refused the user name or password";
        if (error is System.Net.Sockets.SocketException socket) return $"cannot connect: {socket.Message}";
        var message = error.Message.Split('\n')[0].Trim();
        return error.InnerException is { } inner && error is HttpRequestException ? $"{message} {inner.Message.Split('\n')[0].Trim()}" : message;
    }
}
