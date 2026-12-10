using System.Collections.Concurrent;
using System.Net.Http.Json;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;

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

    public string? MailFrom { get; set; }
    public string? MailTo { get; set; }

    public bool AnyChannel => !string.IsNullOrEmpty(WebhookUrl) || (!string.IsNullOrEmpty(SmtpHost) && !string.IsNullOrEmpty(MailTo));
}

/// <summary>The alarm channels an <see cref="AlarmOptions"/> configures, and a test message over each.</summary>
public static class AlarmChannels
{
    public static IReadOnlyList<IAlarmChannel> From(AlarmOptions options, HttpClient http)
    {
        ArgumentNullException.ThrowIfNull(options);
        var channels = new List<IAlarmChannel>();
        if (!string.IsNullOrEmpty(options.WebhookUrl)) channels.Add(new WebhookAlarmChannel(http, options.WebhookUrl));
        if (!string.IsNullOrEmpty(options.SmtpHost) && !string.IsNullOrEmpty(options.MailTo)) channels.Add(new MailAlarmChannel(options));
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
                results.Add((channel.Name, null));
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

    Task SendAsync(string vaultName, IReadOnlyList<VaultEvent> alarms, CancellationToken cancellationToken);
}

public sealed class WebhookAlarmChannel(HttpClient http, string url) : IAlarmChannel
{
    public string Name => "webhook";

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

    public async Task SendAsync(string vaultName, IReadOnlyList<VaultEvent> alarms, CancellationToken cancellationToken)
    {
        var worst = alarms.Any(a => a.Severity == AlarmService.Critical) ? "CRITICAL" : alarms.Any(a => a.Severity == AlarmService.Warning) ? "Warning" : "Info";
        var message = new MimeMessage();
        message.From.Add(MailboxAddress.Parse(options.MailFrom ?? options.MailTo!));
        message.To.Add(MailboxAddress.Parse(options.MailTo!));
        message.Subject = alarms.Count == 1
            ? $"[Vaulty Vault {vaultName}] {worst}: {alarms[0].Kind}"
            : $"[Vaulty Vault {vaultName}] {worst}: {alarms.Count} messages";
        message.Body = new TextPart("plain")
        {
            Text = string.Join("\n\n", alarms.Select(a => $"{a.At:u}  {a.Severity.ToUpperInvariant()}  {a.Kind}\n{a.Message}")),
        };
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
/// The vault's own log and alarms. Every event is written to the log first (the metadata database); alarms are then sent
/// over every configured channel from that log, so an alarm that could not be sent is sent at the next attempt.
/// Repeating alarms of one kind (refused certificates, refused deletions) are limited to one per hour; the rest is
/// still logged.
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

    public bool HasChannel => _channels.Length > 0;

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

    /// <summary>Sends queued alarms; returns how many went out. Failures are logged and retried at the next call.</summary>
    public async Task<int> SendPendingAsync(CancellationToken cancellationToken)
    {
        if (_channels.Length == 0) return 0;
        var pending = metadata.Events(100, unsentAlarmsOnly: true);
        if (pending.Count == 0) return 0;
        var delivered = false;
        foreach (var channel in _channels)
        {
            try
            {
                await channel.SendAsync(options.ServerName, pending, cancellationToken).ConfigureAwait(false);
                delivered = true;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "Alarm channel {Channel} failed; {Count} alarms wait for the next attempt", channel.Name, pending.Count);
            }
        }
        if (!delivered) return 0;
        metadata.MarkEventsSent(pending.Select(p => p.Id), clock.GetUtcNow());
        return pending.Count;
    }
}
