using Dapper;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Npgsql;
using Vaulty.Infrastructure.Database;
using Vaulty.Infrastructure.Storage;
using Vaulty.Integration.Tests.Database;
using Vaulty.Integration.Tests.Notifications;

namespace Vaulty.Integration.Tests.Monitoring;

/// <summary>The daily test of the vaults: a failed check is one critical alert until a test passes, and it never touches the storage settings.</summary>
public sealed class VaultDailyTestTests(PostgresDatabase db) : IClassFixture<PostgresDatabase>
{
    private static VaultDailyTest Create(NpgsqlDataSource api, TimeProvider clock)
    {
        var settings = new PlatformSettings(api);
        var secrets = new MemorySecretStore();
        var setup = new VaultSetup(settings, secrets, new StorageClientFactory(settings, secrets, clock), clock, NullLogger<VaultSetup>.Instance);
        return new VaultDailyTest(settings, setup, api, clock, NullLogger<VaultDailyTest>.Instance);
    }

    private static async Task<List<(string Severity, string Message, bool Open)>> AlertsAsync(NpgsqlDataSource api, Guid org)
    {
        await using var session = await OrganizationSession.BeginAsync(api, org);
        return (await session.Connection.QueryAsync<(string, string, bool)>(
            "SELECT severity, message, resolved_at IS NULL FROM vaulty.alerts WHERE kind = @kind ORDER BY created_at", new { kind = VaultDailyTest.AlertKind },
            session.Transaction)).ToList();
    }

    [PostgresFact]
    public async Task A_failed_check_raises_one_critical_alert_until_a_test_passes()
    {
        await using (var owner = new NpgsqlConnection(db.Migrator)) await owner.ExecuteAsync("UPDATE vaulty.organizations SET deleted_at = now() WHERE deleted_at IS NULL");
        var seed = new NotificationSeed();
        await seed.SeedAsync(db, DateTimeOffset.UtcNow.AddDays(30));
        await using var api = VaultyDataSource.Create(db.Api);
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 15, 4, 0, 0, TimeSpan.Zero));
        var test = Create(api, clock);

        var failed = new StorageTestResult(clock.GetUtcNow(), [new StorageCheck("Worker can write", true, "OK"), new StorageCheck("Worker cannot delete", false, "The vault accepted a delete.")], 0);
        var state = await test.RecordAsync(failed);
        Assert.False(state.Passed);
        var alert = Assert.Single(await AlertsAsync(api, seed.Org));
        Assert.True(alert.Open);
        Assert.Equal("critical", alert.Severity);
        Assert.Contains("Worker cannot delete: The vault accepted a delete.", alert.Message, StringComparison.Ordinal);

        // The next day it still fails: the same alert, no second one.
        clock.Advance(TimeSpan.FromDays(1));
        await test.RecordAsync(failed with { TestedAt = clock.GetUtcNow() });
        Assert.Single(await AlertsAsync(api, seed.Org));
        // A new failure reaches the webhooks once, as a critical event; a failure that lasts is not repeated.
        await using (var session = await OrganizationSession.BeginAsync(api, seed.Org))
        {
            Assert.Equal("critical", Assert.Single(await session.Connection.QueryAsync<string>(
                "SELECT severity FROM vaulty.notification_events WHERE kind = @kind", new { kind = VaultDailyTest.AlertKind }, session.Transaction)));
        }

        clock.Advance(TimeSpan.FromDays(1));
        var passed = await test.RecordAsync(new StorageTestResult(clock.GetUtcNow(), [new StorageCheck("Worker cannot delete", true, "OK")], 0));
        Assert.True(passed.Passed);
        Assert.False(Assert.Single(await AlertsAsync(api, seed.Org)).Open);

        var kept = await new PlatformSettings(api).GetAsync<VaultDailyTestState>(VaultDailyTestState.SettingKey);
        Assert.Equal(clock.GetUtcNow(), kept!.TestedAt);
        Assert.True(kept.Passed);
    }

    [PostgresFact]
    public async Task Without_a_paired_vault_nothing_is_tested()
    {
        await using var api = VaultyDataSource.Create(db.Api);
        await using (var owner = new NpgsqlConnection(db.Migrator)) await owner.ExecuteAsync("DELETE FROM vaulty.platform_settings WHERE key = 'storage'");
        Assert.Null(await Create(api, TimeProvider.System).RunIfDueAsync());
    }
}
