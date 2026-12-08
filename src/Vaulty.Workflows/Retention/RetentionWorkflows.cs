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
        return new GcSummary(tenants.Count, refused, packs, bytes);
    }
}

public sealed class GcActivities(NpgsqlDataSource dataSource, GarbageCollector collector, ILogger<GcActivities> logger)
{
    [Activity("GcTenants")]
    public Task<List<TenantTarget>> TenantsAsync() => VerificationActivities.AllTenantsAsync(dataSource, "true");

    [Activity("GcCollect")]
    public async Task<GcReport> CollectAsync(TenantTarget tenant)
    {
        ArgumentNullException.ThrowIfNull(tenant);
        var ct = ActivityExecutionContext.Current.CancellationToken;
        var dry = await collector.RunAsync(tenant.OrganizationId, tenant.TenantId, dryRun: true, ct);
        if (dry.State != "succeeded")
        {
            logger.LogWarning("Garbage collection of tenant {TenantId} refused: {Reason}", tenant.TenantId, dry.Reason);
            return dry;
        }
        // A released tenant on a vault always gets a real run: it may still wait for the shredding of its keys.
        if (dry.PacksDeleted == 0 && dry.SnapshotsExpired == 0 && dry.ManifestsDeleted == 0 && dry.ObjectsDeleted == 0 && !dry.TenantReleased) return dry;
        return await collector.RunAsync(tenant.OrganizationId, tenant.TenantId, dryRun: false, ct);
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
