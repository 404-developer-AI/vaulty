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
}
