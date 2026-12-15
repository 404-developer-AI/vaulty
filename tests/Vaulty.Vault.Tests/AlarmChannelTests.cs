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

    /// <summary>The identity platform and Graph: a token (with the given roles) and 202 for sendMail.</summary>
    private sealed class Microsoft(params string[] roles) : HttpMessageHandler
    {
        public List<(Uri Uri, string Body)> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add((request.RequestUri!, request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken)));
            if (!request.RequestUri!.AbsolutePath.EndsWith("/token", StringComparison.Ordinal)) return new HttpResponseMessage(System.Net.HttpStatusCode.Accepted);
            static string B64(string s) => Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            var token = $"{B64("{}")}.{B64(JsonSerializer.Serialize(new { roles }))}.sig";
            return new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(new { access_token = token, expires_in = 3599 })) };
        }
    }

    private static AlarmOptions Microsoft365Options(bool connected) => new()
    {
        SmtpHost = "smtp.example.com",
        MailFrom = "vault1-alarms@example.com",
        MailTo = "storage-alarms@example.com",
        GraphTenantId = connected ? "11111111-2222-3333-4444-555555555555" : null,
        GraphClientId = connected ? "66666666-7777-8888-9999-000000000000" : null,
        GraphCertificate = Convert.ToBase64String(TestCertificate()),
    };

    private static byte[] TestCertificate()
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=vault alarms test", rsa,
            System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(30));
        return certificate.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pkcs12);
    }

    [Fact]
    public async Task Alarms_go_by_mail_through_Microsoft_365_once_it_is_connected_and_never_also_through_SMTP()
    {
        var microsoft = new Microsoft();
        using var http = new HttpClient(microsoft);

        // Not connected yet (no ids): SMTP keeps sending.
        Assert.Equal("mail", Assert.Single(AlarmChannels.From(Microsoft365Options(connected: false), http)).Name);

        var channel = Assert.Single(AlarmChannels.From(Microsoft365Options(connected: true), http));
        Assert.Equal("mail (Microsoft 365)", channel.Name);
        var alarm = new VaultEvent(1, DateTimeOffset.UnixEpoch, AlarmService.Critical, "seal-failed", "3 object(s) could not get the immutable flag.", true, null);
        await channel.SendAsync("vault1.example.com", [alarm], CancellationToken.None);

        var send = Assert.Single(microsoft.Requests, r => r.Uri.AbsolutePath.EndsWith("/sendMail", StringComparison.Ordinal));
        Assert.Equal("/v1.0/users/vault1-alarms%40example.com/sendMail", send.Uri.AbsolutePath);
        using var body = JsonDocument.Parse(send.Body);
        var message = body.RootElement.GetProperty("message");
        Assert.Equal("[Vaulty Vault vault1.example.com] CRITICAL: seal-failed", message.GetProperty("subject").GetString());
        Assert.Contains("could not get the immutable flag", message.GetProperty("body").GetProperty("content").GetString(), StringComparison.Ordinal);
        Assert.Equal("storage-alarms@example.com", message.GetProperty("toRecipients")[0].GetProperty("emailAddress").GetProperty("address").GetString());
    }

    [Fact]
    public async Task A_test_alarm_through_an_app_that_may_send_as_every_mailbox_is_reported_as_a_failure()
    {
        using var http = new HttpClient(new Microsoft("Mail.Send"));
        var channels = AlarmChannels.From(Microsoft365Options(connected: true), http);
        var result = Assert.Single(await AlarmChannels.TestAsync("vault1.example.com", channels, DateTimeOffset.UtcNow, TimeSpan.FromSeconds(10), CancellationToken.None));
        Assert.Contains("may send as every mailbox", result.Error, StringComparison.Ordinal);

        using var scoped = new HttpClient(new Microsoft());
        Assert.Null(Assert.Single(await AlarmChannels.TestAsync("vault1.example.com", AlarmChannels.From(Microsoft365Options(connected: true), scoped),
            DateTimeOffset.UtcNow, TimeSpan.FromSeconds(10), CancellationToken.None)).Error);
    }
}
