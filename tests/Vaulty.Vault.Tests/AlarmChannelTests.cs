using System.Text.Json;
using Vaulty.Vault;

namespace Vaulty.Vault.Tests;

public sealed class AlarmChannelTests
{
    private sealed class Capture : HttpMessageHandler
    {
        public long? Length { get; private set; }
        public bool Chunked { get; private set; }
        public string? MediaType { get; private set; }
        public byte[] Body { get; private set; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Length = request.Content!.Headers.ContentLength;
            Chunked = request.Headers.TransferEncodingChunked == true;
            MediaType = request.Content.Headers.ContentType?.MediaType;
            Body = await request.Content.ReadAsByteArrayAsync(cancellationToken);
            return new HttpResponseMessage(System.Net.HttpStatusCode.OK);
        }
    }

    [Fact]
    public async Task A_webhook_alarm_is_json_with_a_known_length_that_simple_receivers_can_read()
    {
        var capture = new Capture();
        using var http = new HttpClient(capture);
        var channel = new WebhookAlarmChannel(http, "http://127.0.0.1:9/alarms");
        var alarm = new VaultEvent(1, DateTimeOffset.UnixEpoch, "warning", "pairing-opened", "A pairing code was shown on the console.", true, null);

        await channel.SendAsync("vault-1", [alarm], CancellationToken.None);

        Assert.False(capture.Chunked);
        Assert.Equal(capture.Body.Length, capture.Length);
        Assert.Equal("application/json", capture.MediaType);
        using var json = JsonDocument.Parse(capture.Body);
        Assert.Equal("vault-1", json.RootElement.GetProperty("vault").GetString());
        Assert.Equal("pairing-opened", json.RootElement.GetProperty("alarms")[0].GetProperty("kind").GetString());
    }

    private sealed class Failing(string name, Exception error) : IAlarmChannel
    {
        public string Name => name;
        public Task SendAsync(string vaultName, IReadOnlyList<VaultEvent> alarms, CancellationToken cancellationToken) => Task.FromException(error);
    }

    private sealed class Hanging : IAlarmChannel
    {
        public string Name => "slow";
        public Task SendAsync(string vaultName, IReadOnlyList<VaultEvent> alarms, CancellationToken cancellationToken) => Task.Delay(Timeout.Infinite, cancellationToken);
    }

    [Fact]
    public async Task A_test_alarm_reports_per_channel_whether_it_went_out_and_why_not()
    {
        var capture = new Capture();
        using var http = new HttpClient(capture);
        var channels = AlarmChannels.From(new AlarmOptions { WebhookUrl = "http://127.0.0.1:9/alarms" }, http).ToList();
        Assert.Equal("webhook", Assert.Single(channels).Name);
        channels.Add(new Failing("mail", new InvalidOperationException("The remote certificate was rejected\nmore detail")));
        channels.Add(new Hanging());
        var results = await AlarmChannels.TestAsync("vault1.example.com", channels, DateTimeOffset.UtcNow, TimeSpan.FromMilliseconds(200), CancellationToken.None);
        Assert.Equal([("webhook", null), ("mail", "The remote certificate was rejected"), ("slow", "no answer within 0 seconds")],
            results.Select(r => (r.Channel, r.Error)).ToArray());
        using var body = JsonDocument.Parse(capture.Body);
        Assert.Equal("test-alarm", body.RootElement.GetProperty("alarms")[0].GetProperty("kind").GetString());
        Assert.Empty(AlarmChannels.From(new AlarmOptions(), http));
    }
}
