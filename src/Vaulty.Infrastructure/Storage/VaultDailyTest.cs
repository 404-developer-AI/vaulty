using System.Text.Json.Serialization;
using Dapper;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;
using Vaulty.Infrastructure.Database;
using Vaulty.Infrastructure.Retention;

namespace Vaulty.Infrastructure.Storage;

/// <summary>The outcome of the last automatic test of every vault, and its checks that failed.</summary>
public sealed record VaultDailyTestState(
    [property: JsonPropertyName("tested_at")] DateTimeOffset TestedAt,
    [property: JsonPropertyName("failed")] IReadOnlyList<StorageCheck> Failed)
{
    public const string SettingKey = "storage.vault_daily_test";

    [JsonIgnore] public bool Passed => Failed.Count == 0;
}

/// <summary>
/// Tests every role on every vault once a day, as the connection test on the storage page does: a role that may do more
/// than it should (a worker that can delete) is as much a failure as one that cannot reach its vault. A failure raises one
/// critical alert per organization until a later test passes. The outcome is kept apart from the storage settings: a
/// vault that is briefly unreachable never stops the backups from being planned, it raises the alert.
/// </summary>
public sealed class VaultDailyTest(PlatformSettings settings, VaultSetup setup, NpgsqlDataSource dataSource, TimeProvider clock, ILogger<VaultDailyTest> logger)
{
    public const string AlertKind = Core.Notifications.NotificationKinds.VaultTestFailed;
    public static readonly TimeSpan Interval = TimeSpan.FromDays(1);

    /// <summary>Tests the vaults when the last test is a day old or more; returns the new outcome, or null when nothing was due.</summary>
    public async Task<VaultDailyTestState?> RunIfDueAsync(CancellationToken cancellationToken = default)
    {
        var current = await settings.GetAsync<StorageSettings>(StorageSettings.SettingKey, cancellationToken).ConfigureAwait(false);
        if (current is not { IsVault: true }) return null;
        var last = await settings.GetAsync<VaultDailyTestState>(VaultDailyTestState.SettingKey, cancellationToken).ConfigureAwait(false);
        var now = clock.GetUtcNow();
        if (last is not null && now - last.TestedAt < Interval) return null;
        return await RunAsync(current, cancellationToken).ConfigureAwait(false);
    }

    public async Task<VaultDailyTestState> RunAsync(StorageSettings current, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(current);
        IReadOnlyList<StorageCheck> failed;
        try
        {
            failed = (await setup.TestAsync(current, cancellationToken).ConfigureAwait(false)).Checks.Where(c => !c.Passed).ToList();
        }
        catch (StorageSetupException ex)
        {
            failed = [new StorageCheck("Vault test", false, ex.Message)];
        }
        return await RecordAsync(new StorageTestResult(clock.GetUtcNow(), failed, 0), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Keeps a test's outcome as the latest one and raises or settles the alert: a test started by hand counts too.</summary>
    public async Task<VaultDailyTestState> RecordAsync(StorageTestResult result, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(result);
        var failed = result.Checks.Where(c => !c.Passed).ToList();
        var state = new VaultDailyTestState(result.TestedAt, failed);
        await settings.SetAsync(VaultDailyTestState.SettingKey, state, "system:vault-test", cancellationToken).ConfigureAwait(false);
        await AlertAsync(state, cancellationToken).ConfigureAwait(false);
        if (state.Passed) logger.LogInformation("The daily vault test passed");
        else logger.LogWarning("The daily vault test failed {Count} check(s): {Checks}", failed.Count, string.Join("; ", failed.Select(c => c.Name)));
        return state;
    }

    /// <summary>The alert text of a failed test: which checks failed and why.</summary>
    public static string Message(IReadOnlyList<StorageCheck> failed)
    {
        ArgumentNullException.ThrowIfNull(failed);
        var checks = string.Join("; ", failed.Select(c => string.IsNullOrWhiteSpace(c.Detail) ? c.Name : $"{c.Name}: {c.Detail}"));
        return $"The daily test of the vaults failed {failed.Count} {(failed.Count == 1 ? "check" : "checks")}: {checks}. " +
               "Open Settings > Storage and test every vault; a role that can do more than it may is a security problem, not only an outage.";
    }

    private async Task AlertAsync(VaultDailyTestState state, CancellationToken cancellationToken)
    {
        List<Guid> organizations;
        await using (var connection = await dataSource.OpenConnectionAsync(cancellationToken).ConfigureAwait(false))
        {
            organizations = (await connection.QueryAsync<Guid>(new CommandDefinition("SELECT vaulty.active_organization_ids()", cancellationToken: cancellationToken))
                .ConfigureAwait(false)).ToList();
        }
        foreach (var organization in organizations)
        {
            await using var session = await OrganizationSession.BeginAsync(dataSource, organization, cancellationToken).ConfigureAwait(false);
            if (state.Passed)
            {
                await session.Connection.ExecuteAsync(new CommandDefinition(
                    "UPDATE vaulty.alerts SET resolved_at = @now WHERE kind = @kind AND tenant_id IS NULL AND resolved_at IS NULL",
                    new { now = state.TestedAt, kind = AlertKind }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
            }
            else
            {
                var message = Message(state.Failed);
                var details = new { failed = state.Failed.Select(c => new { name = c.Name, detail = c.Detail }) };
                // A new failure is also an event for webhooks (storage.vault_test); a failure that lasts is not repeated.
                if (!await Alerts.RaiseAsync(session, null, null, AlertKind, "critical", message, details, cancellationToken).ConfigureAwait(false))
                {
                    // Already open: the portal shows what fails today, without a new mail.
                    await session.Connection.ExecuteAsync(new CommandDefinition(
                        "UPDATE vaulty.alerts SET message = @message, details = @details::jsonb WHERE kind = @kind AND tenant_id IS NULL AND resolved_at IS NULL",
                        new { kind = AlertKind, message, details = System.Text.Json.JsonSerializer.Serialize(details) }, session.Transaction,
                        cancellationToken: cancellationToken)).ConfigureAwait(false);
                }
            }
            await session.CommitAsync(cancellationToken).ConfigureAwait(false);
        }
    }
}

/// <summary>Runs <see cref="VaultDailyTest"/> in the portal's process, which holds the certificates of every vault role already.</summary>
public sealed class VaultDailyTestService(IServiceScopeFactory scopes, ILogger<VaultDailyTestService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromMinutes(10), stoppingToken).ConfigureAwait(false);
        using var timer = new PeriodicTimer(TimeSpan.FromHours(1));
        do
        {
            try
            {
                await using var scope = scopes.CreateAsyncScope();
                await scope.ServiceProvider.GetRequiredService<VaultDailyTest>().RunIfDueAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is NpgsqlException or TimeoutException or InvalidOperationException)
            {
                logger.LogWarning("The daily vault test could not run: {Error}", ex.GetType().Name);
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }
}
