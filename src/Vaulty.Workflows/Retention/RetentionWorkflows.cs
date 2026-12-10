using Dapper;
using Microsoft.Extensions.Logging;
using Npgsql;
using Temporalio.Activities;
using Temporalio.Workflows;
using Vaulty.Infrastructure.Database;
using Vaulty.Infrastructure.Retention;

namespace Vaulty.Workflows.Retention;

public sealed record TenantTarget(Guid OrganizationId, Guid TenantId);

public sealed record VerifySummary(int Tenants, int Failures);

public sealed record GcSummary(int Tenants, int Refused, int PacksDeleted, long BytesDeleted);

/// <summary>Daily verification of every tenant with backups (verify queue), and the daily deletion reminders.</summary>
[Workflow]
public sealed class VerificationSweepWorkflow
{
    public const string Id = "verification-sweep";
    public const string Cron = "17 2 * * *";

    [WorkflowRun]
    public async Task<VerifySummary> RunAsync()
    {
        var tenants = await Workflow.ExecuteActivityAsync((VerificationActivities a) => a.TenantsAsync(), ActivityPolicies.Database());
        var failures = 0;
        foreach (var tenant in tenants)
        {
            failures += await Workflow.ExecuteActivityAsync((VerificationActivities a) => a.VerifyAsync(tenant), ActivityPolicies.External(TimeSpan.FromHours(6)));
        }
        await Workflow.ExecuteActivityAsync((VerificationActivities a) => a.RemindAsync(), ActivityPolicies.Database());
        return new VerifySummary(tenants.Count, failures);
    }
}

public sealed class VerificationActivities(NpgsqlDataSource dataSource, VerificationService verification, TenantDeletion deletion,
    ILogger<VerificationActivities> logger)
{
    [Activity("VerificationTenants")]
    public async Task<List<TenantTarget>> TenantsAsync() => await AllTenantsAsync(dataSource, "state <> 'deleted' AND EXISTS (SELECT 1 FROM vaulty.packs p WHERE p.tenant_id = t.id)");

    [Activity("VerificationRun")]
    public async Task<int> VerifyAsync(TenantTarget tenant)
    {
        ArgumentNullException.ThrowIfNull(tenant);
        var context = ActivityExecutionContext.Current;
        var result = await verification.RunAsync(tenant.OrganizationId, tenant.TenantId, () => context.Heartbeat(), context.CancellationToken);
        if (result.Failures.Count > 0) logger.LogError("Verification of tenant {TenantId} found {Failures} problems", tenant.TenantId, result.Failures.Count);
        return result.Failures.Count;
    }

    [Activity("VerificationRemind")]
    public async Task RemindAsync()
    {
        await using var connection = await dataSource.OpenConnectionAsync();
        foreach (var organization in await connection.QueryAsync<Guid>("SELECT vaulty.active_organization_ids()")) await deletion.RemindAsync(organization);
    }

    /// <summary>Every tenant of every organization matching <paramref name="condition"/> (SQL on alias t).</summary>
    internal static async Task<List<TenantTarget>> AllTenantsAsync(NpgsqlDataSource dataSource, string condition)
    {
        var result = new List<TenantTarget>();
        List<Guid> organizations;
        await using (var connection = await dataSource.OpenConnectionAsync())
        {
            organizations = (await connection.QueryAsync<Guid>("SELECT vaulty.active_organization_ids()")).ToList();
        }
        foreach (var organization in organizations)
        {
            await using var session = await OrganizationSession.BeginAsync(dataSource, organization);
            result.AddRange((await session.Connection.QueryAsync<Guid>(new CommandDefinition($"SELECT t.id FROM vaulty.tenants t WHERE {condition}",
                transaction: session.Transaction))).Select(t => new TenantTarget(organization, t)));
        }
        return result;
    }
}

/// <summary>Daily garbage collection of every tenant (gc queue, own identity): a dry run, then the real run within the same limits.</summary>
[Workflow]
public sealed class GcSweepWorkflow
{
    public const string Id = "gc-sweep";
    public const string Cron = "37 4 * * *";

    [WorkflowRun]
    public async Task<GcSummary> RunAsync()
    {
        var tenants = await Workflow.ExecuteActivityAsync((GcActivities a) => a.TenantsAsync(), ActivityPolicies.Database());
        int refused = 0, packs = 0;
        long bytes = 0;
        foreach (var tenant in tenants)
        {
            var report = await Workflow.ExecuteActivityAsync((GcActivities a) => a.CollectAsync(tenant), ActivityPolicies.External(TimeSpan.FromHours(6)));
            if (report.State == "refused") refused++;
            packs += report.PacksDeleted;
            bytes += report.BytesDeleted;
        }
        // After every tenant: look for rows nothing owns any more, then give back the space of what was purged (the sweep
        // runs at night; the reclaimer itself also keeps to its window).
        await Workflow.ExecuteActivityAsync((GcActivities a) => a.CheckOrphansAsync(), ActivityPolicies.Maintenance(TimeSpan.FromHours(1)));
        await Workflow.ExecuteActivityAsync((GcActivities a) => a.ReclaimSpaceAsync(), ActivityPolicies.Maintenance(TimeSpan.FromHours(4)));
        // After moves between vaults: remove the first vault's copy as far as that vault allows (it holds a receipt).
        if (Workflow.Patched("vault-move-cleanup"))
        {
            await Workflow.ExecuteActivityAsync((GcActivities a) => a.CleanUpMovesAsync(), ActivityPolicies.External(TimeSpan.FromHours(6)));
        }
        return new GcSummary(tenants.Count, refused, packs, bytes);
    }
}

public sealed class GcActivities(NpgsqlDataSource dataSource, GarbageCollector collector, SpaceReclaimer reclaimer, TimeProvider clock, ILogger<GcActivities> logger,
    Vaulty.Infrastructure.Storage.VaultMoves moves)
{
    /// <summary>Removes, on the vaults tenants or protected objects moved away from, what those vaults now allow.</summary>
    [Activity("GcVaultMoveCleanup")]
    public Task<int> CleanUpMovesAsync() => moves.CleanUpAsync(ActivityExecutionContext.Current.CancellationToken);

    [Activity("GcTenants")]
    public Task<List<TenantTarget>> TenantsAsync() => VerificationActivities.AllTenantsAsync(dataSource, "t.purged_at IS NULL");

    [Activity("GcCollect")]
    public async Task<GcReport> CollectAsync(TenantTarget tenant)
    {
        ArgumentNullException.ThrowIfNull(tenant);
        var context = ActivityExecutionContext.Current;
        var ct = context.CancellationToken;
        var dry = await collector.RunAsync(tenant.OrganizationId, tenant.TenantId, dryRun: true, ct, () => context.Heartbeat());
        if (dry.State != "succeeded")
        {
            logger.LogWarning("Garbage collection of tenant {TenantId} refused: {Reason}", tenant.TenantId, dry.Reason);
            return dry;
        }
        // A released tenant on a vault always gets a real run: it may still wait for the shredding of its keys. So does a
        // deleted tenant, and a tenant with database rows to purge.
        if (dry.PacksDeleted == 0 && dry.SnapshotsExpired == 0 && dry.ManifestsDeleted == 0 && dry.ObjectsDeleted == 0 && !dry.TenantReleased && !dry.PurgeDue)
        {
            return dry;
        }
        var report = await collector.RunAsync(tenant.OrganizationId, tenant.TenantId, dryRun: false, ct, () => context.Heartbeat());
        if (report.TenantPurged) logger.LogInformation("Tenant {TenantId} purged from the database: {Rows} rows", tenant.TenantId, report.RowsPurged);
        return report;
    }

    /// <summary>The orphan check over every table; raises or closes the alert per organization.</summary>
    [Activity("GcCheckOrphans")]
    public async Task<int> CheckOrphansAsync()
    {
        var context = ActivityExecutionContext.Current;
        using var heartbeat = new Timer(_ => context.Heartbeat(), null, TimeSpan.Zero, TimeSpan.FromSeconds(10));
        var orphans = await OrphanCheck.FindAsync(dataSource, context.CancellationToken);
        foreach (var orphan in orphans) logger.LogError("Orphaned rows in the database: {Orphan}", orphan);
        await OrphanCheck.AlertAsync(dataSource, orphans, clock, context.CancellationToken);
        return orphans.Count;
    }

    /// <summary>Gives back the space of purged rows, inside the reclaim window.</summary>
    [Activity("GcReclaimSpace")]
    public async Task<SpaceReclaimReport> ReclaimSpaceAsync()
    {
        var context = ActivityExecutionContext.Current;
        using var heartbeat = new Timer(_ => context.Heartbeat(), null, TimeSpan.Zero, TimeSpan.FromSeconds(10));
        var report = await reclaimer.RunAsync(() => context.Heartbeat(), context.CancellationToken);
        if (report.State == "succeeded")
        {
            logger.LogInformation("Space given back for {Tenants} tenant(s): {Before} to {After} ({Relations} tables)", report.Tenants,
                SpaceReclaimer.Format(report.BytesBefore), SpaceReclaimer.Format(report.BytesAfter), report.Relations);
        }
        return report;
    }

    /// <summary>Protected objects of the tenant whose backup data is due to be deleted and is not deleted yet.</summary>
    [Activity("GcPendingDeletions")]
    public async Task<int> PendingDeletionsAsync(TenantTarget tenant)
    {
        ArgumentNullException.ThrowIfNull(tenant);
        await using var session = await OrganizationSession.BeginAsync(dataSource, tenant.OrganizationId);
        return await session.Connection.ExecuteScalarAsync<int>(new CommandDefinition(
            """
            SELECT count(*) FROM vaulty.protected_objects
             WHERE tenant_id = @TenantId AND data_deletion_at <= now() AND data_deleted_at IS NULL AND state <> 'active' AND NOT legal_hold
            """, new { tenant.TenantId }, session.Transaction));
    }
}

/// <summary>
/// Deletes requested backup data of one tenant now, instead of at the next daily garbage collection (gc queue, own
/// identity). Garbage collection waits while a backup of the tenant runs: then this tries again every ten minutes, for at
/// most a day; the daily run is the fallback.
/// </summary>
[Workflow]
public sealed class BackupDataDeletionWorkflow
{
    public static string IdFor(Guid tenantId) => $"backup-data-deletion-{tenantId:N}";

    [WorkflowRun]
    public async Task<GcSummary> RunAsync(TenantTarget tenant)
    {
        int refused = 0, packs = 0;
        long bytes = 0;
        for (var attempt = 0; attempt < 144; attempt++)
        {
            var report = await Workflow.ExecuteActivityAsync((GcActivities a) => a.CollectAsync(tenant), ActivityPolicies.External(TimeSpan.FromHours(6)));
            packs += report.PacksDeleted;
            bytes += report.BytesDeleted;
            if (report.State == "refused")
            {
                refused++;
                await Workflow.DelayAsync(TimeSpan.FromMinutes(10));
                continue;
            }
            // A deletion asked for while this run was planning is picked up by another pass.
            if (await Workflow.ExecuteActivityAsync((GcActivities a) => a.PendingDeletionsAsync(tenant), ActivityPolicies.Database()) == 0) break;
        }
        return new GcSummary(1, refused, packs, bytes);
    }
}
