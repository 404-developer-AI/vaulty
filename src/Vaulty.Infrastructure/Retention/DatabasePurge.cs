using System.Globalization;
using Dapper;
using Npgsql;
using Vaulty.Core.Abstractions;
using Vaulty.Infrastructure.Audit;
using Vaulty.Infrastructure.Database;
using Vaulty.Repository.Format;

namespace Vaulty.Infrastructure.Retention;

/// <summary>
/// The workflow runs a purge erases from the orchestrator: those of the tenant itself (discovery, requested deletions),
/// of its protected objects (backups with their child workflows) and of its restores.
/// </summary>
/// <param name="TenantId">The tenant's own workflows, or null to leave them.</param>
/// <param name="ClosedBefore">Only runs that closed before this moment (a protected object that is backed up again keeps its newer runs).</param>
public sealed record WorkflowScope(Guid? TenantId, IReadOnlyList<Guid> ObjectIds, IReadOnlyList<Guid> RestoreIds, DateTimeOffset? ClosedBefore = null);

/// <param name="Erased">Closed workflow runs deleted.</param>
/// <param name="StillRunning">Runs left because they still run; the orchestrator's own retention removes them after they close.</param>
public sealed record WorkflowEraseResult(int Erased, int StillRunning);

/// <summary>Erases the history of workflow runs; implemented over Temporal by the workflows project.</summary>
public interface IWorkflowHistory
{
    Task<WorkflowEraseResult> EraseAsync(WorkflowScope scope, CancellationToken cancellationToken = default);
}

/// <param name="Purged">The tenant's rows are gone now (this run finished the purge).</param>
/// <param name="Rows">Database rows removed in this run.</param>
/// <param name="Workflows">Workflow runs erased.</param>
/// <param name="Note">What still waits, if anything.</param>
public sealed record PurgeResult(bool Purged, long Rows, int Workflows, string? Note);

/// <summary>
/// Removes what the database still holds of a tenant or a protected object once its backup data is gone: every row that
/// is no longer used, and the history of its workflow runs. The audit log stays whole, and so does the tenant row, scrubbed
/// to the minimal record that the tenant existed and when and by whom it was deleted. The work is done by two database
/// functions that check the conditions themselves (deleted, keys destroyed, no legal hold), so garbage collection never
/// gets delete rights on these tables. Items and chunk index rows go in batches, each its own transaction: an interrupted
/// purge continues at the next run.
/// </summary>
public sealed class DatabasePurge(NpgsqlDataSource dataSource, IWorkflowHistory? workflows = null)
{
    /// <summary>Rows of the items and chunk index removed per transaction.</summary>
    public int BatchSize { get; init; } = 20_000;

    /// <summary>Purges a deleted tenant whose keys are destroyed. Erases its workflow history first: the ids come from rows the purge removes.</summary>
    public async Task<PurgeResult> PurgeTenantAsync(Guid organizationId, Guid tenantId, Guid runId, Action? heartbeat = null, CancellationToken cancellationToken = default)
    {
        string? note = null;
        int erased = 0, running = 0;
        if (workflows is not null)
        {
            List<Guid> objects, restores;
            await using (var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false))
            {
                objects = (await session.Connection.QueryAsync<Guid>(new CommandDefinition("SELECT id FROM vaulty.protected_objects WHERE tenant_id = @tenantId",
                    new { tenantId }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false)).ToList();
                restores = (await session.Connection.QueryAsync<Guid>(new CommandDefinition("SELECT id FROM vaulty.restores WHERE tenant_id = @tenantId",
                    new { tenantId }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false)).ToList();
            }
            try
            {
                var result = await workflows.EraseAsync(new WorkflowScope(tenantId, objects, restores), cancellationToken).ConfigureAwait(false);
                (erased, running) = (result.Erased, result.StillRunning);
                if (result.StillRunning > 0) note = $"{Core.Text.Units.Count(result.StillRunning, "workflow run")} of the tenant still {(result.StillRunning == 1 ? "runs" : "run")}; the orchestrator removes them after they close.";
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // The ids are only known while the rows exist: the rows wait until the history is erased.
                return new PurgeResult(false, 0, 0, $"The workflow history of the tenant could not be erased ({ex.Message}); its database rows follow at the next run.");
            }
        }

        long rows = 0;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            heartbeat?.Invoke();
            await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
            var (deleted, finished) = await session.Connection.QuerySingleAsync<(long, bool)>(new CommandDefinition(
                "SELECT deleted, finished FROM vaulty.purge_tenant_rows(@tenantId, @batch)", new { tenantId, batch = BatchSize }, session.Transaction,
                commandTimeout: 600, cancellationToken: cancellationToken)).ConfigureAwait(false);
            rows += deleted;
            if (finished)
            {
                await AuditLog.WriteAsync(session, "system:gc", "tenant.purged", $"tenant:{tenantId}",
                    new { run = runId, rows, workflows_erased = erased, workflows_running = running }, cancellationToken).ConfigureAwait(false);
                await session.CommitAsync(cancellationToken).ConfigureAwait(false);
                return new PurgeResult(true, rows, erased, note);
            }
            await session.CommitAsync(cancellationToken).ConfigureAwait(false);
            // Purged already by an earlier run.
            if (deleted == 0) return new PurgeResult(false, rows, erased, note);
        }
    }

    /// <summary>
    /// The protected objects of the tenant whose backup data was deleted on request and that still have rows of the deleted
    /// snapshots. Only once storage no longer holds any of their snapshot roots: a row is never removed while what it
    /// describes is still stored.
    /// </summary>
    public async Task<PurgeResult> PurgeObjectsAsync(Guid organizationId, Guid tenantId, IObjectStore readStore, Guid runId, bool dryRun,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(readStore);
        List<(Guid Id, DateTime DeletedAt, Guid[] Snapshots)> candidates;
        await using (var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false))
        {
            candidates = (await session.Connection.QueryAsync<(Guid, DateTime, Guid[])>(new CommandDefinition(
                """
                SELECT o.id, o.data_deleted_at, array_agg(s.id)
                  FROM vaulty.protected_objects o
                  JOIN vaulty.tenants t ON t.id = o.tenant_id
                  JOIN vaulty.snapshots s ON s.protected_object_id = o.id AND s.state IN ('expired', 'failed') AND s.started_at <= o.data_deleted_at
                 WHERE o.tenant_id = @tenantId AND o.data_deleted_at IS NOT NULL AND NOT o.legal_hold AND NOT t.legal_hold
                 GROUP BY o.id, o.data_deleted_at
                """, new { tenantId }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false)).ToList();
        }
        if (dryRun) return new PurgeResult(candidates.Count > 0, 0, 0, null);

        long rows = 0;
        var erased = 0;
        string? note = null;
        foreach (var (objectId, deletedAt, snapshots) in candidates)
        {
            var stored = false;
            foreach (var snapshotId in snapshots)
            {
                if (await readStore.HeadAsync(RepositoryLayout.Snapshot(tenantId, objectId, snapshotId), cancellationToken).ConfigureAwait(false) is not null)
                {
                    stored = true;
                    break;
                }
            }
            if (stored) continue;
            var closedBefore = new DateTimeOffset(DateTime.SpecifyKind(deletedAt, DateTimeKind.Utc));
            if (workflows is not null)
            {
                List<Guid> restores;
                await using (var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false))
                {
                    restores = (await session.Connection.QueryAsync<Guid>(new CommandDefinition(
                        "SELECT id FROM vaulty.restores WHERE protected_object_id = @objectId AND snapshot_id = ANY(@snapshots)",
                        new { objectId, snapshots }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false)).ToList();
                }
                try
                {
                    erased += (await workflows.EraseAsync(new WorkflowScope(null, [objectId], restores, closedBefore), cancellationToken).ConfigureAwait(false)).Erased;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    note = $"The workflow history of a protected object could not be erased ({ex.Message}); its database rows follow at the next run.";
                    continue;
                }
            }
            await using (var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false))
            {
                var removed = await session.Connection.ExecuteScalarAsync<long>(new CommandDefinition("SELECT vaulty.purge_object_rows(@objectId)",
                    new { objectId }, session.Transaction, commandTimeout: 600, cancellationToken: cancellationToken)).ConfigureAwait(false);
                await AuditLog.WriteAsync(session, "system:gc", "backup.rows_purged", $"object:{objectId}",
                    new { run = runId, tenant = tenantId, rows = removed }, cancellationToken).ConfigureAwait(false);
                await session.CommitAsync(cancellationToken).ConfigureAwait(false);
                rows += removed;
            }
        }
        return new PurgeResult(false, rows, erased, note);
    }
}

/// <param name="OrganizationId">Null when the table has no organization column.</param>
public sealed record OrphanRows(Guid? OrganizationId, string Table, string Column, long Rows)
{
    public override string ToString() =>
        $"{Table}.{Column}: {Rows} row(s){(OrganizationId is { } o ? $" of organization {o}" : "")} point at a tenant or protected object that no longer exists";
}

/// <summary>
/// The check for orphans: rows in any table with a tenant or protected object column that point at a tenant that no
/// longer exists or was purged, or at a protected object that no longer exists. Used by <c>vaulty doctor</c> and by the
/// daily garbage collection, which raises an alert per organization while orphans exist and closes it once they are gone.
/// </summary>
public static class OrphanCheck
{
    public const string AlertKind = "database.orphans";

    public static async Task<IReadOnlyList<OrphanRows>> FindAsync(NpgsqlDataSource dataSource, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(dataSource);
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        return (await connection.QueryAsync<OrphanRows>(new CommandDefinition(
            "SELECT organization_id AS organizationid, table_name AS \"table\", column_name AS \"column\", orphan_rows AS rows FROM vaulty.find_orphans()",
            commandTimeout: 1800, cancellationToken: cancellationToken)).ConfigureAwait(false)).ToList();
    }

    /// <summary>Raises the alert in every organization with orphans and closes it in the others. Returns the organizations alerted.</summary>
    public static async Task<int> AlertAsync(NpgsqlDataSource dataSource, IReadOnlyList<OrphanRows> orphans, TimeProvider clock, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(dataSource);
        ArgumentNullException.ThrowIfNull(orphans);
        ArgumentNullException.ThrowIfNull(clock);
        List<Guid> organizations;
        await using (var connection = await dataSource.OpenConnectionAsync(cancellationToken).ConfigureAwait(false))
        {
            organizations = (await connection.QueryAsync<Guid>(new CommandDefinition("SELECT vaulty.active_organization_ids()", cancellationToken: cancellationToken))
                .ConfigureAwait(false)).ToList();
        }
        var alerted = 0;
        foreach (var organization in organizations)
        {
            var own = orphans.Where(o => o.OrganizationId == organization).ToList();
            await using var session = await OrganizationSession.BeginAsync(dataSource, organization, cancellationToken).ConfigureAwait(false);
            if (own.Count == 0)
            {
                await session.Connection.ExecuteAsync(new CommandDefinition(
                    "UPDATE vaulty.alerts SET resolved_at = @now WHERE kind = @kind AND tenant_id IS NULL AND resolved_at IS NULL",
                    new { now = clock.GetUtcNow(), kind = AlertKind }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
            }
            else
            {
                var tables = own.Select(o => $"{o.Table}.{o.Column}").Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
                await Alerts.RaiseAsync(session, null, null, AlertKind, "critical",
                    $"The database holds {Core.Text.Units.Count(own.Sum(o => o.Rows), "row")} of a tenant or protected object that no longer exists ({string.Join(", ", tables)}). " +
                    "Run vaulty doctor on the Vaulty host and report it.",
                    new { tables = own.Select(o => new { table = o.Table, column = o.Column, rows = o.Rows }) }, cancellationToken).ConfigureAwait(false);
                alerted++;
            }
            await session.CommitAsync(cancellationToken).ConfigureAwait(false);
        }
        return alerted;
    }
}

public sealed record ReclaimOptions
{
    /// <summary>
    /// Space is only given back between these hours (local time of the host), outside busy hours. The same start and end
    /// mean any time.
    /// </summary>
    public TimeOnly WindowStart { get; init; } = new(0, 0);

    public TimeOnly WindowEnd { get; init; } = new(6, 0);

    /// <summary>The time zone of the window; null means the host's.</summary>
    public TimeZoneInfo? TimeZone { get; init; }
}

/// <param name="State">succeeded, skipped (outside the window) or idle (nothing to give back).</param>
/// <param name="BytesBefore">Size of the tables worked on, before.</param>
/// <param name="DatabaseBefore">Size of the whole database, before.</param>
public sealed record SpaceReclaimReport(string State, int Tenants, long BytesBefore, long BytesAfter, long DatabaseBefore, long DatabaseAfter, int Relations);

/// <summary>
/// Gives the space of purged rows back. Deleting rows frees nothing on disk by itself. Items and chunk index are hash
/// partitioned over all tenants, so a partition never empties because one tenant leaves and cannot be detached; instead
/// the partitions a purged tenant used are vacuumed (which also returns trailing empty pages to the file system) and their
/// indexes rebuilt without blocking writes, and the other tables a purge touches are vacuumed. Only inside the window,
/// outside busy hours. Sizes before and after are measured and written to the audit log of every tenant concerned.
/// </summary>
public sealed class SpaceReclaimer(NpgsqlDataSource dataSource, TimeProvider clock, ReclaimOptions? options = null)
{
    private readonly ReclaimOptions _options = options ?? new ReclaimOptions();

    private static readonly string[] Tables =
    [
        "snapshots", "packs", "jobs", "alerts", "restores", "restore_items", "exports", "folder_checkpoints", "pending_removals", "item_failures",
        "notification_events", "webhook_deliveries", "verification_runs", "gc_runs", "graph_usage_hourly", "policies", "protected_objects", "tenant_keys",
        "key_tombstones", "secrets",
    ];

    public bool InWindow()
    {
        if (_options.WindowStart == _options.WindowEnd) return true;
        var local = TimeOnly.FromDateTime(TimeZoneInfo.ConvertTime(clock.GetUtcNow(), _options.TimeZone ?? clock.LocalTimeZone).DateTime);
        return _options.WindowStart <= _options.WindowEnd
            ? local >= _options.WindowStart && local < _options.WindowEnd
            : local >= _options.WindowStart || local < _options.WindowEnd;
    }

    public async Task<SpaceReclaimReport> RunAsync(Action? heartbeat = null, CancellationToken cancellationToken = default)
    {
        if (!InWindow()) return new SpaceReclaimReport("skipped", 0, 0, 0, 0, 0, 0);
        var pending = new List<(Guid Organization, Guid Tenant, DateTime RequestedAt)>();
        await using (var connection = await dataSource.OpenConnectionAsync(cancellationToken).ConfigureAwait(false))
        {
            foreach (var organization in (await connection.QueryAsync<Guid>(new CommandDefinition("SELECT vaulty.active_organization_ids()",
                         cancellationToken: cancellationToken)).ConfigureAwait(false)).ToList())
            {
                await using var session = await OrganizationSession.BeginAsync(dataSource, organization, cancellationToken).ConfigureAwait(false);
                pending.AddRange((await session.Connection.QueryAsync<(Guid, DateTime)>(new CommandDefinition(
                    "SELECT id, space_reclaim_requested_at FROM vaulty.tenants WHERE space_reclaim_requested_at IS NOT NULL",
                    transaction: session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false)).Select(r => (organization, r.Item1, r.Item2)));
            }
        }
        if (pending.Count == 0) return new SpaceReclaimReport("idle", 0, 0, 0, 0, 0, 0);

        await using var maintenance = await dataSource.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        var partitions = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var parent in new[] { "vaulty.items", "vaulty.chunk_index" })
        {
            foreach (var (_, tenant, _) in pending)
            {
                foreach (var partition in await maintenance.QueryAsync<string>(new CommandDefinition(
                             """
                             SELECT c.oid::regclass::text FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
                              WHERE i.inhparent = @parent::regclass
                                AND satisfies_hash_partition(@parent::regclass,
                                        substring(pg_get_expr(c.relpartbound, c.oid) FROM 'modulus (\d+)')::int,
                                        substring(pg_get_expr(c.relpartbound, c.oid) FROM 'remainder (\d+)')::int, @tenant::uuid)
                             """, new { parent, tenant }, cancellationToken: cancellationToken)).ConfigureAwait(false))
                {
                    partitions.Add(partition);
                }
            }
        }
        var relations = Tables.Select(t => $"vaulty.{t}").Concat(partitions).ToList();
        var (before, databaseBefore) = await SizesAsync(maintenance, relations, cancellationToken).ConfigureAwait(false);
        foreach (var relation in relations)
        {
            heartbeat?.Invoke();
            // Names come from the catalog or the fixed list above, never from input.
            await maintenance.ExecuteAsync(new CommandDefinition($"VACUUM (ANALYZE) {relation}", commandTimeout: 3600, cancellationToken: cancellationToken))
                .ConfigureAwait(false);
        }
        foreach (var partition in partitions)
        {
            heartbeat?.Invoke();
            await maintenance.ExecuteAsync(new CommandDefinition($"REINDEX TABLE CONCURRENTLY {partition}", commandTimeout: 3600, cancellationToken: cancellationToken))
                .ConfigureAwait(false);
        }
        var (after, databaseAfter) = await SizesAsync(maintenance, relations, cancellationToken).ConfigureAwait(false);

        foreach (var group in pending.GroupBy(p => p.Organization))
        {
            await using var session = await OrganizationSession.BeginAsync(dataSource, group.Key, cancellationToken).ConfigureAwait(false);
            foreach (var (_, tenant, requestedAt) in group)
            {
                // A purge that asked again while this ran keeps its request for the next run.
                await session.Connection.ExecuteAsync(new CommandDefinition(
                    "UPDATE vaulty.tenants SET space_reclaim_requested_at = NULL WHERE id = @tenant AND space_reclaim_requested_at <= @requestedAt",
                    new { tenant, requestedAt }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
                await AuditLog.WriteAsync(session, "system:gc", "database.space_reclaimed", $"tenant:{tenant}",
                    new { bytes_before = before, bytes_after = after, database_before = databaseBefore, database_after = databaseAfter, relations = relations.Count },
                    cancellationToken).ConfigureAwait(false);
            }
            await session.CommitAsync(cancellationToken).ConfigureAwait(false);
        }
        return new SpaceReclaimReport("succeeded", pending.Count, before, after, databaseBefore, databaseAfter, relations.Count);
    }

    private static async Task<(long Relations, long Database)> SizesAsync(NpgsqlConnection connection, IReadOnlyList<string> relations, CancellationToken cancellationToken) =>
        await connection.QuerySingleAsync<(long, long)>(new CommandDefinition(
            "SELECT coalesce(sum(pg_total_relation_size(r::regclass)), 0)::bigint, pg_database_size(current_database()) FROM unnest(@relations) r",
            new { relations = relations.ToArray() }, cancellationToken: cancellationToken)).ConfigureAwait(false);

    public static string Format(long bytes) => bytes >= 1L << 30
        ? (bytes / (double)(1L << 30)).ToString("0.00 GiB", CultureInfo.InvariantCulture)
        : (bytes / (double)(1L << 20)).ToString("0.0 MiB", CultureInfo.InvariantCulture);
}
