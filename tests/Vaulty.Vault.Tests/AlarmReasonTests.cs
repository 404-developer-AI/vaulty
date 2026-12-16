using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Vaulty.Vault.Tests;

/// <summary>Why an alarm channel fails, in words an administrator can act on.</summary>
public sealed class AlarmReasonTests
{
    [Fact]
    public async Task A_mail_server_with_a_self_signed_certificate_is_named_as_such()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=relay.example.com", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        // SslStream on Windows needs a certificate whose key it can use; a PFX round trip gives it one.
        using var certificate = X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), null);

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var server = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            await using var tls = new SslStream(client.GetStream());
            try
            {
                await tls.AuthenticateAsServerAsync(certificate);
            }
            catch (Exception ex) when (ex is IOException or System.Security.Authentication.AuthenticationException)
            {
                // The vault refuses the certificate and hangs up: expected.
            }
        });

        var channel = new MailAlarmChannel(new AlarmOptions
        {
            SmtpHost = "127.0.0.1", SmtpPort = port, SmtpSecurity = "ssl", MailTo = "alarms@example.com",
        });
        var error = await Assert.ThrowsAnyAsync<Exception>(() =>
            channel.SendAsync("vault1", [new VaultEvent(1, DateTimeOffset.UtcNow, "critical", "disk-failed", "A disk failed.", true, null)], CancellationToken.None));
        await server;
        listener.Stop();

        var reason = AlarmService.Reason(error);
        Assert.Contains("certificate (relay.example.com) is not trusted: it is self-signed", reason, StringComparison.Ordinal);
        Assert.DoesNotContain("An error occurred", reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Other_failures_keep_their_first_line()
    {
        Assert.Equal("no answer in time", AlarmService.Reason(new TaskCanceledException()));
        Assert.Equal("The receiver answered 404 Not Found.", AlarmService.Reason(new HttpRequestException("The receiver answered 404 Not Found.\ndetail")));
    }
}
