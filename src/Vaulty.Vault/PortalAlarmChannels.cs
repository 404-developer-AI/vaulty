using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using Vaulty.Core.Notifications;

namespace Vaulty.Vault;

/// <summary>
/// An alarm webhook added from the portal: Vaulty's signed JSON, a Slack message or a Teams message. Never to a private or
/// local address, checked again at connect time, and no redirects: the vault stands in a storage network that a webhook
/// must not be able to reach.
/// </summary>
public sealed class PortalWebhookAlarmChannel(HttpClient http, PortalAlarmChannel channel, TimeProvider clock) : IAlarmChannel
{
    public string Name => $"webhook {channel.Name}";

    public string Key => channel.ChannelKey;

    public async Task SendAsync(string vaultName, IReadOnlyList<VaultEvent> alarms, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(alarms);
        var body = channel.Format switch
        {
            WebhookFormats.Slack or WebhookFormats.Teams => ChatMessages.Body(channel.Format, Message(vaultName, alarms)),
            _ => JsonSerializer.SerializeToUtf8Bytes(new
            {
                vault = vaultName,
                alarms = alarms.Select(a => new { id = a.Id, at = a.At, severity = a.Severity, kind = a.Kind, message = a.Message }),
            }),
        };
        using var request = new HttpRequestMessage(HttpMethod.Post, channel.Url) { Content = new ByteArrayContent(body) };
        request.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        request.Headers.Add(WebhookSignature.EventHeader, "vault.alarm");
        request.Headers.Add(WebhookSignature.DeliveryHeader, Guid.NewGuid().ToString());
        request.Headers.Add(WebhookSignature.SignatureHeader, WebhookSignature.Sign(channel.Secret, clock.GetUtcNow().ToUnixTimeSeconds(), body));
        using var response = await http.SendAsync(request, cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode) throw new HttpRequestException($"The receiver answered {(int)response.StatusCode} {response.ReasonPhrase}.");
    }

    /// <summary>One chat message for a batch of alarms: the worst severity, and every alarm on a line of its own.</summary>
    public static ChatMessage Message(string vaultName, IReadOnlyList<VaultEvent> alarms)
    {
        ArgumentNullException.ThrowIfNull(alarms);
        var severity = alarms.Any(a => a.Severity == AlarmService.Critical) ? NotificationSeverity.Critical
            : alarms.Any(a => a.Severity == AlarmService.Warning) ? NotificationSeverity.Warning : NotificationSeverity.Info;
        var title = alarms.Count == 1 ? $"Vault {vaultName}: {alarms[0].Kind}" : $"Vault {vaultName}: {alarms.Count} alarms";
        var text = string.Join("\n\n", alarms.Select(a => $"{a.At.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)} UTC, {a.Severity}, {a.Kind}\n{a.Message}"));
        return new ChatMessage(severity, title, "Sent by the vault itself, not by Vaulty", text, null);
    }
}

/// <summary>The HTTP client for alarm webhooks from the portal.</summary>
public static class AlarmHttp
{
    public static HttpClient Create(bool allowPrivate)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            ConnectCallback = async (context, cancellationToken) =>
            {
                var addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, cancellationToken).ConfigureAwait(false);
                if (!allowPrivate && addresses.Any(NetworkAddresses.IsInternal))
                {
                    throw new IOException("Alarm webhooks cannot be sent to a private or local address.");
                }
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await socket.ConnectAsync(addresses, context.DnsEndPoint.Port, cancellationToken).ConfigureAwait(false);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            },
        };
        var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("Vaulty-Vault-Alarms/1");
        return client;
    }
}

public enum AlarmChannelRefusal
{
    None,
    Invalid,
    TooMany,
    NotFound,
}

/// <summary>
/// The alarm channels the portal manages, with the rules that keep the vault's alarms its own. Adding a webhook takes
/// effect at once and is announced over every channel, the new one included. Removing one waits as long as a release
/// (<see cref="ReleaseService.Wait"/>), is announced the same way and keeps sending until then; it can be withdrawn. Only a
/// webhook that has never delivered an alarm goes at once: removing it takes nothing away. Channels set on the console
/// (vault.json) are not the portal's to change.
/// </summary>
public sealed class AlarmChannelService(MetadataStore metadata, TimeProvider clock, AlarmService alarms, VaultOptions options)
{
    public const int MaxPortalChannels = 5;

    public (AlarmChannelRefusal Refusal, string? Problem, PortalAlarmChannel? Channel) Add(string? name, string? url, string? format, string addedBy)
    {
        if (AlarmChannelRules.Validate(name, url, format, options.Alarms.AllowPrivateWebhooks) is { } problem) return (AlarmChannelRefusal.Invalid, problem, null);
        if (metadata.ListAlarmChannels().Count >= MaxPortalChannels)
        {
            return (AlarmChannelRefusal.TooMany, $"A vault takes at most {MaxPortalChannels} alarm channels from the portal.", null);
        }
        var channel = new PortalAlarmChannel(Guid.NewGuid().ToString("N"), name!.Trim(), url!.Trim(), format!, RandomNumberGenerator.GetBytes(32),
            clock.GetUtcNow(), addedBy, null, null, null);
        metadata.AddAlarmChannel(channel);
        alarms.Raise(AlarmService.Warning, "alarm-channel-added",
            $"{addedBy} added the alarm channel '{channel.Name}' ({WebhookFormats.Label(channel.Format)}, {NetworkAddresses.Display(channel.Url)}). " +
            "Alarms go to it from now on. If you did not expect this, ask in Vaulty who added it.");
        return (AlarmChannelRefusal.None, null, channel);
    }

    /// <summary>Asks to remove a channel; returns it with the date its removal takes effect (null when it went at once).</summary>
    public (AlarmChannelRefusal Refusal, PortalAlarmChannel? Channel) RequestRemoval(string id, string requestedBy)
    {
        if (metadata.FindAlarmChannel(id) is not { } channel) return (AlarmChannelRefusal.NotFound, null);
        if (channel.RemovalRequestedAt is not null) return (AlarmChannelRefusal.None, channel);
        var now = clock.GetUtcNow();
        if (metadata.AlarmChannelStatusOf(channel.ChannelKey)?.LastSentAt is null)
        {
            metadata.DeleteAlarmChannel(id);
            alarms.Raise(AlarmService.Warning, "alarm-channel-removed",
                $"{requestedBy} removed the alarm channel '{channel.Name}' at once: it had never delivered an alarm.");
            return (AlarmChannelRefusal.None, null);
        }
        var effective = now + ReleaseService.Wait(metadata);
        metadata.RequestAlarmChannelRemoval(id, now, effective, requestedBy);
        alarms.Raise(AlarmService.Critical, "alarm-channel-removal-requested",
            $"{requestedBy} asked to remove the alarm channel '{channel.Name}'. It keeps receiving alarms until {effective:u}, when the removal takes effect " +
            "unless it is withdrawn in Vaulty. If you did not expect this, someone may be trying to silence this vault.");
        return (AlarmChannelRefusal.None, metadata.FindAlarmChannel(id));
    }

    public PortalAlarmChannel? Keep(string id, string keptBy)
    {
        if (!metadata.CancelAlarmChannelRemoval(id)) return null;
        var channel = metadata.FindAlarmChannel(id)!;
        alarms.Raise(AlarmService.Warning, "alarm-channel-kept", $"{keptBy} withdrew the removal of the alarm channel '{channel.Name}'. It stays.");
        return channel;
    }

    /// <summary>Removes the channels whose waiting period has ended. Never while the clock is suspicious.</summary>
    public int ApplyDue(TrustedClock trustedClock)
    {
        ArgumentNullException.ThrowIfNull(trustedClock);
        if (trustedClock.IsSuspicious) return 0;
        var now = trustedClock.GetUtcNow();
        var removed = 0;
        foreach (var channel in metadata.ListAlarmChannels().Where(c => c.RemovalEffectiveAt <= now))
        {
            if (!metadata.DeleteAlarmChannel(channel.Id)) continue;
            removed++;
            alarms.Raise(AlarmService.Critical, "alarm-channel-removed",
                $"The alarm channel '{channel.Name}' was removed, as {channel.RemovalRequestedBy} asked on {channel.RemovalRequestedAt:u}.");
        }
        return removed;
    }

    /// <summary>A daily reminder for every channel whose removal is pending.</summary>
    public IReadOnlyList<PortalAlarmChannel> Remind()
    {
        var pending = metadata.ListAlarmChannels().Where(c => c.RemovalEffectiveAt is not null).ToList();
        foreach (var channel in pending)
        {
            alarms.Raise(AlarmService.Warning, "alarm-channel-removal-pending",
                $"The alarm channel '{channel.Name}' will be removed on {channel.RemovalEffectiveAt:u}, as {channel.RemovalRequestedBy} asked. Withdraw it in Vaulty to keep it.");
        }
        return pending;
    }

    /// <summary>Every alarm channel, from the console and from the portal, with its last delivery.</summary>
    public IReadOnlyList<AlarmChannelDto> List()
    {
        var result = new List<AlarmChannelDto>();
        foreach (var channel in alarms.ConsoleChannels)
        {
            var status = metadata.AlarmChannelStatusOf(channel.Key);
            result.Add(new AlarmChannelDto(channel.Key, channel.Name, "console", null, null, null, null, null,
                status?.LastSentAt, status?.LastError, status?.LastErrorAt));
        }
        foreach (var channel in metadata.ListAlarmChannels())
        {
            var status = metadata.AlarmChannelStatusOf(channel.ChannelKey);
            result.Add(new AlarmChannelDto(channel.Id, channel.Name, "portal", channel.Format, NetworkAddresses.Display(channel.Url), channel.AddedAt,
                channel.AddedBy, channel.RemovalEffectiveAt, status?.LastSentAt, status?.LastError, status?.LastErrorAt));
        }
        return result;
    }

    /// <summary>A test alarm over every channel; each result is recorded as the channel's last delivery or error.</summary>
    public async Task<IReadOnlyList<AlarmTestResultDto>> TestAsync(string requestedBy, CancellationToken cancellationToken)
    {
        var channels = alarms.AllChannels();
        var results = await AlarmChannels.TestAsync(options.ServerName, channels, clock.GetUtcNow(), TimeSpan.FromSeconds(20), cancellationToken).ConfigureAwait(false);
        var now = clock.GetUtcNow();
        var answer = new List<AlarmTestResultDto>();
        for (var i = 0; i < channels.Count; i++)
        {
            metadata.RecordAlarmDelivery(channels[i].Key, now, results[i].Error);
            answer.Add(new AlarmTestResultDto(channels[i].Key, channels[i].Name, results[i].Error is null, results[i].Error));
        }
        metadata.AddEvent(now, AlarmService.Info, "test-alarm",
            $"{requestedBy} sent a test alarm: {string.Join("; ", answer.Select(a => a.Delivered ? $"{a.Name} delivered" : $"{a.Name} failed ({a.Error})"))}.", alarm: false);
        return answer;
    }
}
