using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Vaulty.Core.Notifications;

namespace Vaulty.Vault.Tests;

/// <summary>Alarm webhooks added from the portal: at once in, slowly out, announced on every channel, and their deliveries kept.</summary>
public sealed class PortalAlarmChannelTests : IDisposable
{
    private static readonly DateTimeOffset Start = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private readonly TempVaultDirs _dirs = new();
    private readonly ManualClock _wall = new(Start);
    private readonly FakeMonotonicClock _monotonic = new();
    private readonly RecordingAlarmChannel _console = new();
    private readonly MetadataStore _metadata;
    private readonly VaultOptions _options;
    private readonly TrustedClock _clock;
    private readonly AlarmService _alarms;
    private readonly AlarmChannelService _channels;

    public PortalAlarmChannelTests()
    {
        _options = _dirs.Options();
        _options.Alarms.AllowPrivateWebhooks = true;
        _metadata = new MetadataStore(_options.MetadataPath);
        _clock = new TrustedClock(_wall, _monotonic, _metadata);
        _alarms = new AlarmService(_metadata, _clock, [_console], _options, NullLogger<AlarmService>.Instance);
        _channels = new AlarmChannelService(_metadata, _clock, _alarms, _options);
    }

    public void Dispose() => _dirs.Dispose();

    private void Pass(TimeSpan span)
    {
        _wall.Advance(span);
        _monotonic.Elapsed += span;
    }

    private IEnumerable<string> Logged => _metadata.Events(500).Select(e => e.Kind);

    [Fact]
    public void A_channel_is_added_at_once_and_announced()
    {
        var (refusal, _, channel) = _channels.Add("Teams", "https://hooks.example.com/teams", WebhookFormats.Teams, "admin@example.com");
        Assert.Equal(AlarmChannelRefusal.None, refusal);
        Assert.Equal(32, channel!.Secret.Length);
        Assert.True(_alarms.HasChannel);
        Assert.Contains("alarm-channel-added", Logged);
        var listed = Assert.Single(_channels.List(), c => c.Source == "portal");
        // The path often holds the receiver's own token: only the host is shown.
        Assert.Equal("https://hooks.example.com/…", listed.Target);
        Assert.Equal("recording", Assert.Single(_channels.List(), c => c.Source == "console").Id);
    }

    [Theory]
    [InlineData("", "https://hooks.example.com/x", "json")]
    [InlineData("Hook", "http://hooks.example.com/x", "json")]
    [InlineData("Hook", "https://hooks.example.com/x", "xml")]
    [InlineData("Hook", "https://user:pass@hooks.example.com/x", "json")]
    public void An_invalid_channel_is_refused(string name, string url, string format)
    {
        var options = _dirs.Options();
        var strict = new AlarmChannelService(_metadata, _clock, _alarms, options);
        Assert.Equal(AlarmChannelRefusal.Invalid, strict.Add(name, url, format, "admin").Refusal);
        Assert.Equal(AlarmChannelRefusal.Invalid, strict.Add("Local", "https://10.0.0.5/x", "json", "admin").Refusal);
        Assert.Empty(_metadata.ListAlarmChannels());
    }

    [Fact]
    public void At_most_five_channels_come_from_the_portal()
    {
        for (var i = 0; i < AlarmChannelService.MaxPortalChannels; i++)
        {
            Assert.Equal(AlarmChannelRefusal.None, _channels.Add($"Hook {i}", $"https://hooks.example.com/{i}", "json", "admin").Refusal);
        }
        Assert.Equal(AlarmChannelRefusal.TooMany, _channels.Add("One more", "https://hooks.example.com/x", "json", "admin").Refusal);
    }

    [Fact]
    public void A_channel_that_never_delivered_is_removed_at_once()
    {
        var channel = _channels.Add("Typo", "https://hooks.example.com/typo", "json", "admin").Channel!;
        var (refusal, pending) = _channels.RequestRemoval(channel.Id, "admin");
        Assert.Equal(AlarmChannelRefusal.None, refusal);
        Assert.Null(pending);
        Assert.Empty(_metadata.ListAlarmChannels());
        Assert.Contains("alarm-channel-removed", Logged);
        Assert.Equal(AlarmChannelRefusal.NotFound, _channels.RequestRemoval(channel.Id, "admin").Refusal);
    }

    [Fact]
    public void Removing_a_channel_that_works_waits_as_long_as_a_release_and_can_be_withdrawn()
    {
        var channel = _channels.Add("Teams", "https://hooks.example.com/teams", "teams", "admin").Channel!;
        _metadata.RecordAlarmDelivery(channel.ChannelKey, Start, null);

        var (_, pending) = _channels.RequestRemoval(channel.Id, "intruder");
        Assert.Equal(Start + ReleaseService.Wait(_metadata), pending!.RemovalEffectiveAt);
        var announced = _metadata.Events(50).First(e => e.Kind == "alarm-channel-removal-requested");
        Assert.Equal(AlarmService.Critical, announced.Severity);
        Assert.True(announced.Alarm);
        // It still receives alarms while the removal waits, and the vault reminds every day.
        Assert.Contains(_alarms.AllChannels(), c => c.Key == channel.ChannelKey);
        Assert.Single(_channels.Remind());

        Assert.NotNull(_channels.Keep(channel.Id, "admin"));
        Assert.Contains("alarm-channel-kept", Logged);
        Pass(TimeSpan.FromDays(40));
        Assert.Equal(0, _channels.ApplyDue(_clock));
        Assert.Single(_metadata.ListAlarmChannels());
        Assert.Null(_channels.Keep(channel.Id, "admin")); // nothing to withdraw any more
    }

    [Fact]
    public void A_removal_takes_effect_after_the_wait_and_never_on_a_suspicious_clock()
    {
        var first = _channels.Add("Slack", "https://hooks.example.com/slack", "slack", "admin").Channel!;
        _metadata.RecordAlarmDelivery(first.ChannelKey, Start, null);
        _channels.RequestRemoval(first.Id, "admin");

        Pass(ReleaseService.Wait(_metadata) - TimeSpan.FromHours(1));
        Assert.Equal(0, _channels.ApplyDue(_clock));
        Pass(TimeSpan.FromHours(2));
        Assert.Equal(1, _channels.ApplyDue(_clock));
        Assert.Empty(_metadata.ListAlarmChannels());
        Assert.Null(_metadata.AlarmChannelStatusOf(first.ChannelKey));
        Assert.Equal(AlarmService.Critical, _metadata.Events(50).First(e => e.Kind == "alarm-channel-removed").Severity);

        // The system clock jumps far ahead without real time passing: the clock is suspicious, and nothing is removed.
        var second = _channels.Add("Teams", "https://hooks.example.com/teams", "teams", "admin").Channel!;
        _metadata.RecordAlarmDelivery(second.ChannelKey, _clock.GetUtcNow(), null);
        _channels.RequestRemoval(second.Id, "admin");
        _wall.Advance(TimeSpan.FromDays(400));
        _clock.Check();
        Assert.True(_clock.IsSuspicious);
        _monotonic.Elapsed += ReleaseService.Wait(_metadata) + TimeSpan.FromDays(1);
        Assert.Equal(0, _channels.ApplyDue(_clock));
        Assert.Single(_metadata.ListAlarmChannels());
    }

    [Fact]
    public async Task Each_channel_keeps_its_last_delivery_and_its_last_error()
    {
        // Nothing listens on port 9: the portal channel fails, the console channel delivers.
        var channel = _channels.Add("Down", "http://127.0.0.1:9/alarms", "json", "admin").Channel!;
        _alarms.Raise(AlarmService.Critical, "disk-failed", "A disk failed.");

        Assert.True(await _alarms.SendPendingAsync(CancellationToken.None) > 0);
        Assert.Equal(Start, _metadata.AlarmChannelStatusOf("recording")!.LastSentAt);
        var failed = _metadata.AlarmChannelStatusOf(channel.ChannelKey)!;
        Assert.Null(failed.LastSentAt);
        Assert.False(string.IsNullOrWhiteSpace(failed.LastError));
        var listed = Assert.Single(_channels.List(), c => c.Id == channel.Id);
        Assert.Equal(failed.LastError, listed.LastError);

        var results = await _channels.TestAsync("admin", CancellationToken.None);
        Assert.Equal([true, false], results.Select(r => r.Delivered).ToArray());
        Assert.Contains("test-alarm", Logged);
    }

    [Fact]
    public async Task A_portal_channel_refuses_a_name_that_resolves_to_a_local_address()
    {
        using var http = AlarmHttp.Create(allowPrivate: false);
        var channel = new PortalWebhookAlarmChannel(http, new PortalAlarmChannel("a", "Local", "https://localhost:9/x", "json", new byte[32], Start, "admin",
            null, null, null), _wall);
        var error = await Assert.ThrowsAnyAsync<HttpRequestException>(() =>
            channel.SendAsync("vault1", [new VaultEvent(1, Start, "critical", "disk-failed", "A disk failed.", true, null)], CancellationToken.None));
        Assert.Contains("private or local address", AlarmService.Reason(error), StringComparison.Ordinal);
    }

    private sealed class Capture : HttpMessageHandler
    {
        public HttpRequestMessage? Request { get; private set; }
        public byte[] Body { get; private set; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Request = request;
            Body = await request.Content!.ReadAsByteArrayAsync(cancellationToken);
            return new HttpResponseMessage(System.Net.HttpStatusCode.OK);
        }
    }

    [Theory]
    [InlineData("json")]
    [InlineData("slack")]
    [InlineData("teams")]
    public async Task A_portal_channel_sends_a_signed_message_in_its_format(string format)
    {
        var capture = new Capture();
        using var http = new HttpClient(capture);
        var secret = Encoding.UTF8.GetBytes("0123456789abcdef0123456789abcdef");
        var channel = new PortalWebhookAlarmChannel(http, new PortalAlarmChannel("a", "Hook", "https://hooks.example.com/x", format, secret, Start, "admin",
            null, null, null), _wall);
        VaultEvent[] alarms =
        [
            new(1, Start, "warning", "pool-degraded", "The pool is degraded.", true, null),
            new(2, Start, "critical", "disk-failed", "A disk failed.", true, null),
        ];
        await channel.SendAsync("vault1.example.com", alarms, CancellationToken.None);

        var signature = capture.Request!.Headers.GetValues(WebhookSignature.SignatureHeader).Single();
        Assert.True(WebhookSignature.Verify(secret, signature, capture.Body, Start));
        using var json = JsonDocument.Parse(capture.Body);
        var text = Encoding.UTF8.GetString(capture.Body);
        switch (format)
        {
            case "json":
                Assert.Equal("vault1.example.com", json.RootElement.GetProperty("vault").GetString());
                Assert.Equal(2, json.RootElement.GetProperty("alarms").GetArrayLength());
                break;
            case "slack":
                Assert.True(json.RootElement.TryGetProperty("blocks", out _));
                Assert.Contains("Vault vault1.example.com: 2 alarms", text, StringComparison.Ordinal);
                Assert.Contains("A disk failed.", text, StringComparison.Ordinal);
                break;
            default:
                Assert.Equal("message", json.RootElement.GetProperty("type").GetString());
                Assert.Contains("AdaptiveCard", text, StringComparison.Ordinal);
                Assert.Contains("not by Vaulty", text, StringComparison.Ordinal);
                break;
        }
        Assert.Equal(NotificationSeverity.Critical, PortalWebhookAlarmChannel.Message("v", alarms).Severity);
    }
}
