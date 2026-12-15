using System.Net;
using System.Text;
using System.Text.Json;
using Vaulty.Core.Notifications;
using Vaulty.Infrastructure.Database;
using Vaulty.Infrastructure.Platform;
using Vaulty.Infrastructure.Storage;
using Vaulty.Integration.Tests.Database;

namespace Vaulty.Integration.Tests.Notifications;

public sealed class Microsoft365MailTests(PostgresDatabase db) : IClassFixture<PostgresDatabase>
{
    /// <summary>The identity platform and Graph: a token without roles, and 202 for every sendMail.</summary>
    private sealed class Microsoft : HttpMessageHandler
    {
        public List<(Uri Uri, string Body)> Sends { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri!.AbsolutePath.EndsWith("/token", StringComparison.Ordinal))
            {
                static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(JsonSerializer.Serialize(new { access_token = $"{B64("{}")}.{B64("{}")}.sig", expires_in = 3599 })),
                };
            }
            Sends.Add((request.RequestUri, await request.Content!.ReadAsStringAsync(cancellationToken)));
            return new HttpResponseMessage(HttpStatusCode.Accepted);
        }
    }

    [PostgresFact]
    public async Task Mail_goes_through_Microsoft_365_once_the_ids_are_saved_and_SMTP_is_used_only_when_chosen()
    {
        await using var api = VaultyDataSource.Create(db.Api);
        var settings = new PlatformSettings(api);
        var secrets = new MemorySecretStore();
        var microsoft = new Microsoft();
        using var http = new HttpClient(microsoft);
        var sender = new Microsoft365MailSender(settings, secrets, new Microsoft365MailClient(http), TimeProvider.System);
        var router = new MailRouter(settings, new SmtpMailSender(settings, secrets), sender);

        Assert.False(await MailConfiguration.IsConfiguredAsync(settings));
        Assert.Null(await sender.ScriptAsync());
        await Assert.ThrowsAsync<ArgumentException>(() => sender.CreateCertificateAsync("not an address", "test"));

        var created = await sender.CreateCertificateAsync("vaulty@example.com", "test");
        Assert.NotNull(created.CertificateThumbprint);
        Assert.False(created.Complete);
        var script = await sender.ScriptAsync();
        Assert.Contains("$Sender = 'vaulty@example.com'", script, StringComparison.Ordinal);
        Assert.Contains(Convert.ToBase64String((await sender.PublicCertificateAsync())!), script, StringComparison.Ordinal);
        // The private key never leaves the secret store.
        Assert.DoesNotContain("PRIVATE KEY", script, StringComparison.Ordinal);

        await settings.SetAsync(MailProviderSettings.SettingKey, new MailProviderSettings(MailProviderSettings.Microsoft365), "test");
        Assert.False(await MailConfiguration.IsConfiguredAsync(settings));
        await Assert.ThrowsAsync<MailDeliveryException>(() => router.SendAsync(new MailMessage("admin@example.com", "s", "t", null)));

        var tenant = Guid.NewGuid();
        var client = Guid.NewGuid();
        Assert.True((await sender.SaveIdsAsync(tenant, client, "test")).Complete);
        Assert.Equal(MailProviderSettings.Microsoft365, await MailConfiguration.ProviderAsync(settings));

        await router.SendAsync(new MailMessage("admin@example.com", "Backup failed", "text", "<p>html</p>"));
        var send = Assert.Single(microsoft.Sends);
        Assert.Equal("/v1.0/users/vaulty%40example.com/sendMail", send.Uri.AbsolutePath);
        Assert.Contains("Backup failed", send.Body, StringComparison.Ordinal);
        Assert.False(await sender.HasTenantWidePermissionAsync());
        Assert.True(MailConfiguration.IsDeliveryFailure(new MailDeliveryException("x")));

        // A new certificate needs the script again: until the ids are entered again, nothing is sent.
        await sender.CreateCertificateAsync("vaulty@example.com", "test");
        Assert.False(await MailConfiguration.IsConfiguredAsync(settings));

        // SMTP chosen but not set up: not configured; set up: configured, and Microsoft 365 is no longer used.
        await settings.SetAsync(MailProviderSettings.SettingKey, new MailProviderSettings(MailProviderSettings.Smtp), "test");
        Assert.False(await MailConfiguration.IsConfiguredAsync(settings));
        await settings.SetAsync(SmtpSettings.SettingKey, new SmtpSettings("smtp.example.com", 587, "starttls", null, "vaulty@example.com", "Vaulty"), "test");
        Assert.Equal(MailProviderSettings.Smtp, await MailConfiguration.ProviderAsync(settings));
    }
}
