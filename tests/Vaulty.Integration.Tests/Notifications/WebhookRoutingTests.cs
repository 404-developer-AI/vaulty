using System.Text;
using System.Text.Json;
using Dapper;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Npgsql;
using Vaulty.Core.Notifications;
using Vaulty.Core.Security;
using Vaulty.Infrastructure.Access;
using Vaulty.Infrastructure.Database;
using Vaulty.Infrastructure.Notifications;
using Vaulty.Infrastructure.Platform;
using Vaulty.Infrastructure.Reporting;
using Vaulty.Infrastructure.Storage;
using Vaulty.Infrastructure.Web;
using Vaulty.Integration.Tests.Database;
using Vaulty.Vault;
using WireMock.RequestBuilders;
using WireMock.ResponseBuilders;
using WireMock.Server;

namespace Vaulty.Integration.Tests.Notifications;

/// <summary>Per webhook: the events, the least severity, the customers, and the format of the message.</summary>
public sealed class WebhookRoutingTests(PostgresDatabase db) : IClassFixture<PostgresDatabase>
{
    private static NotificationDispatcher Dispatcher(NpgsqlDataSource worker, TimeProvider clock, MemorySecretStore secrets) =>
        new(worker, new WebhookSender(clock, new WebhookOptions { AllowPrivateTargets = true }), new RecordingMailSender(), secrets, new PlatformSettings(worker),
            new VaultyHostOptions { PublicHost = "vaulty.example.com" }, new DashboardService(worker, clock), clock, NullLogger<NotificationDispatcher>.Instance);

    private static async Task<List<(Guid Webhook, string Kind)>> DeliveriesAsync(NpgsqlDataSource api, Guid org)
    {
        await using var session = await OrganizationSession.BeginAsync(api, org);
        return (await session.Connection.QueryAsync<(Guid, string)>(
            "SELECT d.webhook_id, e.kind FROM vaulty.webhook_deliveries d JOIN vaulty.notification_events e ON e.id = d.event_id", transaction: session.Transaction)).ToList();
    }

    [PostgresFact]
    public async Task Each_webhook_receives_only_its_severities_and_its_customers()
    {
        var seed = new NotificationSeed();
        await seed.SeedAsync(db, DateTimeOffset.UtcNow.AddDays(1));
        var otherCustomer = Guid.NewGuid();
        await using (var owner = new NpgsqlConnection(db.Migrator))
        {
            await owner.ExecuteAsync("INSERT INTO vaulty.customers (id, organization_id, code, name) VALUES (@id, @org, 'C2', 'Fabrikam')", new { id = otherCustomer, org = seed.Org });
        }
        await using var api = VaultyDataSource.Create(db.Api);
        await using var worker = VaultyDataSource.Create(db.Worker);
        var secrets = new MemorySecretStore();
        var service = new WebhookService(api, secrets, new WebhookOptions { AllowPrivateTargets = true });
        var admin = new UserAccess(seed.User, seed.Org, true, new Dictionary<string, HashSet<Guid>?> { [Permissions.SettingsManage] = null });
        string[] kinds = [NotificationKinds.BackupFailed, NotificationKinds.BackupPartial, NotificationKinds.RestoreCompleted, NotificationKinds.VaultAlarm];

        var everything = (await service.CreateAsync(admin, "All", "https://hooks.example.com/all", kinds)).Id;
        var critical = (await service.CreateAsync(admin, "Critical", "https://hooks.example.com/critical", kinds, default, WebhookFormats.Teams,
            NotificationSeverity.Critical)).Id;
        var contoso = (await service.CreateAsync(admin, "Contoso", "https://hooks.example.com/contoso", kinds, default, WebhookFormats.Slack,
            NotificationSeverity.Info, [seed.Customer])).Id;
        var fabrikam = (await service.CreateAsync(admin, "Fabrikam", "https://hooks.example.com/fabrikam", kinds, default, WebhookFormats.Json,
            NotificationSeverity.Info, [otherCustomer])).Id;

        await Assert.ThrowsAsync<InvalidOperationException>(() => service.CreateAsync(admin, "X", "https://hooks.example.com/x", kinds, default, "xml"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => service.CreateAsync(admin, "X", "https://hooks.example.com/x", kinds, default,
            WebhookFormats.Json, "loud"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => service.CreateAsync(admin, "X", "https://hooks.example.com/x", kinds, default,
            WebhookFormats.Json, NotificationSeverity.Info, [Guid.NewGuid()]));
        var listed = Assert.Single(await service.ListAsync(admin), w => w.Id == contoso);
        Assert.Equal((WebhookFormats.Slack, NotificationSeverity.Info), (listed.Format, listed.MinSeverity));
        Assert.Equal([seed.Customer], listed.CustomerIds!);

        await using (var session = await OrganizationSession.BeginAsync(worker, seed.Org))
        {
            await NotificationEvents.PublishAsync(session, NotificationKinds.BackupFailed, seed.Tenant, seed.Object, new { message = "Backup failed" });
            await NotificationEvents.PublishAsync(session, NotificationKinds.BackupPartial, seed.Tenant, seed.Object, new { message = "Backup is partial" });
            // A severity in the payload wins over the kind's own: a restore that failed is critical.
            await NotificationEvents.PublishAsync(session, NotificationKinds.RestoreCompleted, seed.Tenant, seed.Object, new { severity = "critical", state = "failed" });
            // About no customer: only for webhooks for every customer.
            await NotificationEvents.PublishAsync(session, NotificationKinds.VaultAlarm, null, null, new { severity = "critical", message = "A disk failed.", vault = "vault1" });
            await session.CommitAsync();
        }
        await Dispatcher(worker, TimeProvider.System, secrets).FanOutEventsAsync();

        var deliveries = await DeliveriesAsync(api, seed.Org);
        string[] Of(Guid hook) => deliveries.Where(d => d.Webhook == hook).Select(d => d.Kind).Order(StringComparer.Ordinal).ToArray();
        Assert.Equal(kinds.Order(StringComparer.Ordinal).ToArray(), Of(everything));
        Assert.Equal([NotificationKinds.BackupFailed, NotificationKinds.RestoreCompleted, NotificationKinds.VaultAlarm], Of(critical));
        Assert.Equal([NotificationKinds.BackupFailed, NotificationKinds.BackupPartial, NotificationKinds.RestoreCompleted], Of(contoso));
        Assert.Empty(Of(fabrikam));

        // A change takes effect for the next events; the secret stays.
        await service.UpdateAsync(admin, fabrikam, "Fabrikam", "https://hooks.example.com/fabrikam", kinds, WebhookFormats.Json, NotificationSeverity.Warning, null);
        Assert.Null(Assert.Single(await service.ListAsync(admin), w => w.Id == fabrikam).CustomerIds);
        await using var owner2 = new NpgsqlConnection(db.Migrator);
        Assert.Equal(1, await owner2.ExecuteScalarAsync<int>("SELECT count(*) FROM vaulty.audit_events WHERE organization_id = @org AND action = 'webhook.updated'",
            new { org = seed.Org }));
        await owner2.ExecuteAsync("UPDATE vaulty.webhooks SET enabled = false WHERE organization_id = @org; UPDATE vaulty.protected_objects SET state = 'paused' WHERE organization_id = @org",
            new { org = seed.Org });
    }

    [PostgresFact]
    public async Task Slack_and_teams_receive_a_readable_message_with_a_link_to_vaulty()
    {
        var seed = new NotificationSeed();
        await seed.SeedAsync(db, DateTimeOffset.UtcNow.AddDays(1));
        await using var api = VaultyDataSource.Create(db.Api);
        await using var worker = VaultyDataSource.Create(db.Worker);
        var secrets = new MemorySecretStore();
        using var server = WireMockServer.Start();
        server.Given(Request.Create().UsingPost()).RespondWith(Response.Create().WithStatusCode(200));
        var service = new WebhookService(api, secrets, new WebhookOptions { AllowPrivateTargets = true });
        var admin = new UserAccess(seed.User, seed.Org, true, new Dictionary<string, HashSet<Guid>?> { [Permissions.SettingsManage] = null });
        await service.CreateAsync(admin, "Slack", $"{server.Url}/slack", [NotificationKinds.BackupFailed], default, WebhookFormats.Slack, NotificationSeverity.Info, [seed.Customer]);
        await service.CreateAsync(admin, "Teams", $"{server.Url}/teams", [NotificationKinds.BackupFailed], default, WebhookFormats.Teams, NotificationSeverity.Info, [seed.Customer]);
        await using (var session = await OrganizationSession.BeginAsync(worker, seed.Org))
        {
            await NotificationEvents.PublishAsync(session, NotificationKinds.BackupFailed, seed.Tenant, seed.Object,
                new { message = "Backup of Finance mailbox failed: no snapshot was committed." });
            await session.CommitAsync();
        }
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var dispatcher = Dispatcher(worker, clock, secrets);
        await dispatcher.FanOutEventsAsync();
        Assert.True(await dispatcher.DeliverWebhooksAsync() >= 2);

        string BodyAt(string path) => Encoding.UTF8.GetString(server.LogEntries.Single(e => e.RequestMessage!.Path == path).RequestMessage!.BodyAsBytes!);
        var slack = BodyAt("/slack");
        using (var json = JsonDocument.Parse(slack)) Assert.True(json.RootElement.TryGetProperty("blocks", out _));
        Assert.Contains("Backup of Finance mailbox failed", slack, StringComparison.Ordinal);
        Assert.Contains("Contoso · Contoso tenant · Finance mailbox", slack, StringComparison.Ordinal);
        Assert.Contains($"https://vaulty.example.com/tenants/{seed.Tenant}", slack, StringComparison.Ordinal);
        var teams = BodyAt("/teams");
        using (var json = JsonDocument.Parse(teams)) Assert.Equal("message", json.RootElement.GetProperty("type").GetString());
        Assert.Contains("AdaptiveCard", teams, StringComparison.Ordinal);
        Assert.Contains("Backup of Finance mailbox failed", teams, StringComparison.Ordinal);
        await using var owner = new NpgsqlConnection(db.Migrator);
        await owner.ExecuteAsync("UPDATE vaulty.webhooks SET enabled = false WHERE organization_id = @org; UPDATE vaulty.protected_objects SET state = 'paused' WHERE organization_id = @org",
            new { org = seed.Org });
    }

    [Fact]
    public void A_vault_seen_for_the_first_time_has_no_news_and_later_only_new_alarms_are()
    {
        var at = DateTimeOffset.UnixEpoch;
        EventDto[] events =
        [
            new(5, at, "critical", "disk-failed", "A disk failed.", true, null),
            new(6, at, "info", "test-alarm", "Test.", false, null),
            new(7, at, "warning", "daily-attention", "Needs attention.", true, null),
        ];
        Assert.Equal((0, 7L), (VaultAlarmRelay.Fresh(null, events).Fresh.Count, VaultAlarmRelay.Fresh(null, events).Newest));
        var (fresh, newest) = VaultAlarmRelay.Fresh(5, events);
        Assert.Equal([7L], fresh.Select(e => e.Id).ToArray());
        Assert.Equal(7, newest);
        Assert.Equal(9, VaultAlarmRelay.Fresh(9, []).Newest);
        Assert.Equal(NotificationKinds.VaultDaily, VaultAlarmRelay.KindOf("daily-attention"));
        Assert.Equal(NotificationKinds.VaultAlarm, VaultAlarmRelay.KindOf("disk-failed"));
    }

    [Fact]
    public void Chat_messages_cannot_carry_links_from_event_text()
    {
        var message = WebhookChat.Message(NotificationKinds.BackupFailed, null, """{"message":"See [here](https://evil.example.com) <https://evil.example.com|x>"}""",
            "Contoso", "Contoso tenant", "Finance mailbox", "https://vaulty.example.com/tenants/1");
        Assert.Equal(NotificationSeverity.Critical, message.Severity);
        var slack = Encoding.UTF8.GetString(ChatMessages.Body(WebhookFormats.Slack, message));
        var teams = Encoding.UTF8.GetString(ChatMessages.Body(WebhookFormats.Teams, message));
        Assert.DoesNotContain("](https://evil", teams, StringComparison.Ordinal);
        // The notification text is mrkdwn and escaped; the blocks are plain text, which Slack never turns into a link.
        using var slackJson = JsonDocument.Parse(slack);
        var fallback = slackJson.RootElement.GetProperty("text").GetString()!;
        Assert.DoesNotContain("<https://evil", fallback, StringComparison.Ordinal);
        Assert.Contains("&lt;https://evil", fallback, StringComparison.Ordinal);
        Assert.All(slackJson.RootElement.GetProperty("blocks").EnumerateArray().Where(b => b.TryGetProperty("text", out _)),
            b => Assert.Equal("plain_text", b.GetProperty("text").GetProperty("type").GetString()));
        Assert.Equal("Test message from Vaulty", WebhookChat.Message("webhook.test", null, "{}", null, null, null, "https://vaulty.example.com/").Title);
    }
}
