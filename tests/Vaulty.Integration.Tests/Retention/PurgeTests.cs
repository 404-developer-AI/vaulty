using System.Security.Cryptography;
using Dapper;
using Npgsql;
using Vaulty.Core.Security;
using Vaulty.Infrastructure.Access;
using Vaulty.Infrastructure.Audit;
using Vaulty.Infrastructure.Database;
using Vaulty.Infrastructure.Retention;
using Vaulty.Integration.Tests.Database;
using Xunit.Abstractions;

namespace Vaulty.Integration.Tests.Retention;

/// <summary>Records what a purge asks to erase from the orchestrator.</summary>
internal sealed class RecordingWorkflowHistory : IWorkflowHistory
{
    public List<WorkflowScope> Scopes { get; } = [];

    public Task<WorkflowEraseResult> EraseAsync(WorkflowScope scope, CancellationToken cancellationToken = default)
    {
        Scopes.Add(scope);
        return Task.FromResult(new WorkflowEraseResult(scope.ObjectIds.Count + scope.RestoreIds.Count, 0));
    }
}

public sealed class PurgeTests(PostgresDatabase db, ITestOutputHelper output) : IClassFixture<PostgresDatabase>
{
    private static UserAccess Admin(Guid organization) =>
        new(Guid.NewGuid(), organization, true, Permissions.All.ToDictionary(p => p.Key, _ => (HashSet<Guid>?)null));

    private static GarbageCollector Collector(History history, IWorkflowHistory? workflows = null) =>
        new(history.Gc, history.Storage, history.Keys(history.Gc), history.Clock,
            new GcOptions { ReferenceClock = _ => Task.FromResult(history.Clock.GetUtcNow()) }, null, workflows);

    /// <summary>Every table with a tenant or protected object column, and how many of its rows point at these ids.</summary>
    private static async Task<Dictionary<string, long>> RowsOfAsync(NpgsqlConnection owner, Guid tenant, Guid[] objects)
    {
        var result = new Dictionary<string, long>(StringComparer.Ordinal);
        var tables = (await owner.QueryAsync<(string Table, string Column)>(
            """
            SELECT c.relname, a.attname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
              JOIN pg_attribute a ON a.attrelid = c.oid AND NOT a.attisdropped
             WHERE n.nspname = 'vaulty' AND c.relkind IN ('r', 'p') AND NOT c.relispartition
               AND a.attname IN ('tenant_id', 'protected_object_id')
               AND NOT (c.relname = 'tenants' AND a.attname = 'tenant_id') AND NOT (c.relname = 'protected_objects' AND a.attname = 'protected_object_id')
            """)).ToList();
        foreach (var (table, column) in tables)
        {
            result[$"{table}.{column}"] = await owner.ExecuteScalarAsync<long>(
                $"SELECT count(*) FROM vaulty.{table} WHERE {column} = ANY(@ids)", new { ids = column == "tenant_id" ? new[] { tenant } : objects }, commandTimeout: 600);
        }
        return result;
    }

    /// <summary>Rows in the tables a backup does not fill itself: restores, exports, alerts, events, deliveries, usage, runs, failures, a certificate.</summary>
    private static async Task SeedTouchedTablesAsync(NpgsqlConnection owner, History history, Guid objectId, Guid snapshotId)
    {
        var secret = $"tenant.{history.Tenant:N}.certificate";
        await owner.ExecuteAsync(
            """
            INSERT INTO vaulty.jobs (id, organization_id, tenant_id, protected_object_id, kind, state) VALUES (@job, @org, @t, @o, 'export', 'succeeded');
            INSERT INTO vaulty.restores (id, organization_id, tenant_id, protected_object_id, snapshot_id, job_id, kind, target_mode, selection, state, requested_by)
                VALUES (@restore, @org, @t, @o, @s, @job, 'export', 'export', '{}', 'succeeded', @user);
            INSERT INTO vaulty.restore_items (organization_id, restore_id, item_id, source_id, kind, state) VALUES (@org, @restore, @item, 'item-1', 'mail', 'restored');
            INSERT INTO vaulty.exports (id, organization_id, restore_id, object_key, size, sha256, created_by, expires_at)
                VALUES (@export, @org, @restore, 'exports/example.zip', 1, '\x00', @user, now());
            INSERT INTO vaulty.alerts (id, organization_id, tenant_id, protected_object_id, kind, severity, message)
                VALUES (@alert, @org, @t, @o, 'backup.failed', 'warning', 'A backup failed.');
            INSERT INTO vaulty.notification_events (id, organization_id, kind, tenant_id, protected_object_id, dispatched_at) VALUES (@event, @org, 'backup.failed', @t, @o, now());
            INSERT INTO vaulty.webhooks (id, organization_id, name, url, events) VALUES (@hook, @org, 'Hook', 'https://example.com/hook', '{backup.failed}');
            INSERT INTO vaulty.webhook_deliveries (id, organization_id, webhook_id, event_id, state) VALUES (@delivery, @org, @hook, @event, 'delivered');
            INSERT INTO vaulty.graph_usage_hourly (organization_id, tenant_id, hour, requests) VALUES (@org, @t, date_trunc('hour', now()), 10);
            INSERT INTO vaulty.verification_runs (id, organization_id, tenant_id) VALUES (@verification, @org, @t);
            INSERT INTO vaulty.item_failures (organization_id, tenant_id, protected_object_id, source_id, error_code) VALUES (@org, @t, @o, 'broken', 'E1');
            INSERT INTO vaulty.secrets (name, version, nonce, ciphertext, tag, created_by) VALUES (@secret, 1, @nonce, '\x01', @tag, 'test');
            UPDATE vaulty.tenants SET certificate_secret_name = @secret, certificate_thumbprint = 'AB12', granted_permissions = '["Mail.Read"]' WHERE id = @t;
            """,
            new
            {
                job = Guid.NewGuid(), org = history.Org, t = history.Tenant, o = objectId, restore = Guid.NewGuid(), s = snapshotId, user = Guid.NewGuid(),
                item = Guid.NewGuid(), export = Guid.NewGuid(), alert = Guid.NewGuid(), @event = Guid.NewGuid(), hook = Guid.NewGuid(), delivery = Guid.NewGuid(),
                verification = Guid.NewGuid(), secret, nonce = new byte[12], tag = new byte[16],
            });
    }

    private async Task DeleteTenantAsync(History history)
    {
        await using var api = VaultyDataSource.Create(db.Api);
        var deletion = new TenantDeletion(api, history.Clock);
        await deletion.RequestAsync(Admin(history.Org), true, history.Tenant);
        history.Clock.Advance(TimeSpan.FromDays(30.1));
        await deletion.ConfirmAsync(Admin(history.Org), true, history.Tenant);
    }

    [PostgresFact]
    public async Task Purging_a_deleted_tenant_with_a_million_items_leaves_no_orphans_keeps_its_audit_log_and_gives_the_space_back()
    {
        await using var history = new History(db, new DateTimeOffset(2025, 1, 1, 6, 0, 0, TimeSpan.Zero));
        var random = new Random(61);
        await history.SeedAsync(objects: 2, random);
        var snapshots = new List<Guid>();
        for (var round = 0; round < 3; round++)
        {
            foreach (var (objectId, retention) in history.Objects) snapshots.Add(await history.BackupAsync(objectId, retention, round, random));
            history.Clock.Advance(TimeSpan.FromDays(1));
        }
        var objects = history.Objects.Select(o => o.Id).ToArray();
        await using var owner = new NpgsqlConnection(db.Migrator);
        await SeedTouchedTablesAsync(owner, history, objects[0], snapshots[0]);

        // One million items and a quarter million chunk index rows, as a large mailbox leaves them.
        var pack = await owner.ExecuteScalarAsync<Guid>("SELECT id FROM vaulty.packs WHERE tenant_id = @t LIMIT 1", new { t = history.Tenant });
        await owner.ExecuteAsync(
            """
            INSERT INTO vaulty.items (organization_id, tenant_id, id, protected_object_id, first_snapshot_id, state, source_id, kind, size, first_sequence)
            SELECT @org, @t, gen_random_uuid(), @o, @s, 'committed', 'large-' || g, 'mail', 1000, 1 FROM generate_series(1, 1000000) g;
            INSERT INTO vaulty.chunk_index (organization_id, tenant_id, chunk_hash, pack_id, "offset", length, plaintext_length)
            SELECT @org, @t, sha256(convert_to(@t::text || '/' || g, 'UTF8')), gen_random_uuid(), g * 100, 100, 100 FROM generate_series(1, 250000) g;
            """, new { org = history.Org, t = history.Tenant, o = objects[1], s = snapshots[1], pack }, commandTimeout: 600);
        var before = await RowsOfAsync(owner, history.Tenant, objects);
        Assert.True(before["items.tenant_id"] > 1_000_000);
        Assert.True(before["restores.tenant_id"] > 0 && before["alerts.tenant_id"] > 0 && before["graph_usage_hourly.tenant_id"] > 0);

        await DeleteTenantAsync(history);
        var auditBefore = (await owner.QueryAsync<(long Seq, byte[] Hash)>(
            "SELECT seq, hash FROM vaulty.audit_events WHERE organization_id = @org ORDER BY seq", new { org = history.Org })).ToList();
        Assert.Contains(await owner.QueryAsync<string>("SELECT action FROM vaulty.audit_events WHERE target = @target", new { target = $"tenant:{history.Tenant}" }),
            a => a == "tenant.deleted");

        // While storage still holds locked data of the tenant, every row stays.
        var workflows = new RecordingWorkflowHistory();
        var early = await Collector(history, workflows).RunAsync(history.Org, history.Tenant, dryRun: false);
        Assert.False(early.TenantPurged);
        Assert.Equal(before["items.tenant_id"], await owner.ExecuteScalarAsync<long>("SELECT count(*) FROM vaulty.items WHERE tenant_id = @t", new { t = history.Tenant }));

        // Once retention and lock have ended the data goes, then the keys, then every row.
        history.Clock.Advance(TimeSpan.FromDays(400));
        var dry = await Collector(history, workflows).RunAsync(history.Org, history.Tenant, dryRun: true);
        Assert.True(dry.PurgeDue);
        GcReport? purged = null;
        for (var run = 0; run < 3 && purged is null; run++)
        {
            var watch = System.Diagnostics.Stopwatch.StartNew();
            var report = await Collector(history, workflows).RunAsync(history.Org, history.Tenant, dryRun: false);
            output.WriteLine($"run {run}: packs {report.PacksDeleted}, shredded {report.KeysShredded}, rows {report.RowsPurged}, purged {report.TenantPurged} " +
                             $"in {watch.Elapsed.TotalSeconds:F1} s {report.Note}");
            if (report.TenantPurged) purged = report;
        }
        Assert.NotNull(purged);
        Assert.True(purged.RowsPurged > 1_250_000);

        // Nothing of the tenant is left in any table, and the orphan check over the whole database finds nothing of it.
        var after = await RowsOfAsync(owner, history.Tenant, objects);
        Assert.All(after, table => Assert.True(table.Value == 0, $"{table.Key} still holds {table.Value} row(s)"));
        Assert.DoesNotContain(await OrphanCheck.FindAsync(history.Gc), o => o.OrganizationId == history.Org);
        Assert.Equal(0, await owner.ExecuteScalarAsync<int>("SELECT count(*) FROM vaulty.secrets WHERE name LIKE @name", new { name = $"tenant.{history.Tenant:N}.%" }));
        Assert.Equal(0, await owner.ExecuteScalarAsync<int>("SELECT count(*) FROM vaulty.webhook_deliveries WHERE organization_id = @org", new { org = history.Org }));

        // The minimal record: who it was, when and by whom it was deleted; nothing to connect or decrypt with.
        var record = await owner.QuerySingleAsync<(string State, string DisplayName, Guid? RequestedBy, Guid? ConfirmedBy, DateTime? Purged, Guid? ClientId, string? Secret, string Permissions)>(
            """
            SELECT state, display_name, deletion_requested_by, deletion_confirmed_by, purged_at, client_id, certificate_secret_name, granted_permissions::text
              FROM vaulty.tenants WHERE id = @t
            """, new { t = history.Tenant });
        Assert.Equal(("deleted", "T"), (record.State, record.DisplayName));
        Assert.NotNull(record.RequestedBy);
        Assert.NotNull(record.ConfirmedBy);
        Assert.NotNull(record.Purged);
        Assert.Null(record.ClientId);
        Assert.Null(record.Secret);
        Assert.Equal("[]", record.Permissions);

        // The workflow history of the tenant, its protected objects and its restore was erased.
        var scope = Assert.Single(workflows.Scopes, s => s.TenantId == history.Tenant);
        Assert.Equal(objects.Order(), scope.ObjectIds.Order());
        Assert.Single(scope.RestoreIds);

        // The audit log is whole: every event from before is unchanged, the chain holds, and the purge itself is recorded.
        var auditAfter = (await owner.QueryAsync<(long Seq, byte[] Hash)>(
            "SELECT seq, hash FROM vaulty.audit_events WHERE organization_id = @org ORDER BY seq", new { org = history.Org })).ToList();
        Assert.Equal(auditBefore.Select(a => (a.Seq, Convert.ToHexString(a.Hash))), auditAfter.Take(auditBefore.Count).Select(a => (a.Seq, Convert.ToHexString(a.Hash))));
        await using (var session = await OrganizationSession.BeginAsync(history.Gc, history.Org))
        {
            Assert.True((await AuditChainVerifier.VerifyAsync(session)).Valid);
        }
        var actions = (await owner.QueryAsync<string>("SELECT action FROM vaulty.audit_events WHERE target = @target ORDER BY seq",
            new { target = $"tenant:{history.Tenant}" })).ToList();
        Assert.Equal(["tenant.deletion_requested", "tenant.deleted"], actions.Take(2));
        Assert.Contains("tenant.keys_shredded", actions);
        Assert.Equal("tenant.purged", actions.Last());

        // The space comes back, measured: the tables and partitions the purge emptied shrink.
        var reclaimWatch = System.Diagnostics.Stopwatch.StartNew();
        var reclaim = await new SpaceReclaimer(history.Gc, history.Clock, new ReclaimOptions { WindowStart = new(0, 0), WindowEnd = new(0, 0) }).RunAsync();
        output.WriteLine($"space: {SpaceReclaimer.Format(reclaim.BytesBefore)} -> {SpaceReclaimer.Format(reclaim.BytesAfter)} over {reclaim.Relations} tables; " +
                         $"database {SpaceReclaimer.Format(reclaim.DatabaseBefore)} -> {SpaceReclaimer.Format(reclaim.DatabaseAfter)} in {reclaimWatch.Elapsed.TotalSeconds:F1} s");
        Assert.Equal("succeeded", reclaim.State);
        Assert.True(reclaim.BytesAfter < reclaim.BytesBefore / 2, $"{reclaim.BytesBefore} -> {reclaim.BytesAfter}");
        Assert.True(reclaim.DatabaseAfter < reclaim.DatabaseBefore);
        Assert.Equal("database.space_reclaimed", (await owner.QueryAsync<string>("SELECT action FROM vaulty.audit_events WHERE target = @target ORDER BY seq",
            new { target = $"tenant:{history.Tenant}" })).Last());
        Assert.Null(await owner.ExecuteScalarAsync<DateTime?>("SELECT space_reclaim_requested_at FROM vaulty.tenants WHERE id = @t", new { t = history.Tenant }));
        Assert.Equal("idle", (await new SpaceReclaimer(history.Gc, history.Clock, new ReclaimOptions { WindowStart = new(0, 0), WindowEnd = new(0, 0) }).RunAsync()).State);

        // A purged tenant is never touched again.
        var again = await Collector(history, workflows).RunAsync(history.Org, history.Tenant, dryRun: false);
        Assert.False(again.TenantPurged);
        Assert.Equal(0, await owner.ExecuteScalarAsync<int>("SELECT count(*) FROM vaulty.gc_runs WHERE tenant_id = @t", new { t = history.Tenant }));
    }

    [PostgresFact]
    public async Task A_row_left_behind_is_found_by_the_orphan_check_and_raises_an_alert_until_it_is_gone()
    {
        await using var history = new History(db, DateTimeOffset.UtcNow);
        await history.SeedAsync(objects: 1, new Random(62));
        await using var api = VaultyDataSource.Create(db.Api);
        // A tenant that never stored anything is removed at once and purged by the next garbage collection.
        await new TenantDeletion(api, history.Clock).RemoveUnusedAsync(Admin(history.Org), true, history.Tenant);
        var report = await Collector(history).RunAsync(history.Org, history.Tenant, dryRun: false);
        Assert.True(report.TenantPurged, report.Note);
        Assert.DoesNotContain(await OrphanCheck.FindAsync(history.Gc), o => o.OrganizationId == history.Org);

        // On purpose: a usage row of the purged tenant and a job of a protected object that does not exist.
        await using var owner = new NpgsqlConnection(db.Migrator);
        var ghost = Guid.NewGuid();
        await owner.ExecuteAsync(
            """
            INSERT INTO vaulty.graph_usage_hourly (organization_id, tenant_id, hour, requests) VALUES (@org, @t, date_trunc('hour', now()), 1);
            INSERT INTO vaulty.jobs (id, organization_id, protected_object_id, kind, state) VALUES (@job, @org, @ghost, 'backup', 'succeeded');
            """, new { org = history.Org, t = history.Tenant, job = Guid.NewGuid(), ghost });
        var found = (await OrphanCheck.FindAsync(history.Gc)).Where(o => o.OrganizationId == history.Org).ToList();
        Assert.Contains(found, o => o is { Table: "graph_usage_hourly", Column: "tenant_id", Rows: 1 });
        Assert.Contains(found, o => o is { Table: "jobs", Column: "protected_object_id", Rows: 1 });
        Assert.Contains("graph_usage_hourly.tenant_id: 1 row(s)", found.Single(o => o.Table == "graph_usage_hourly").ToString(), StringComparison.Ordinal);

        // The api role, as vaulty doctor uses it, sees the same.
        await using (var doctor = VaultyDataSource.Create(db.Api))
        {
            Assert.Equal(2, (await OrphanCheck.FindAsync(doctor)).Count(o => o.OrganizationId == history.Org));
        }

        await OrphanCheck.AlertAsync(history.Gc, found, history.Clock);
        const string Open = "SELECT count(*) FROM vaulty.alerts WHERE organization_id = @org AND kind = 'database.orphans' AND resolved_at IS NULL";
        Assert.Equal(1, await owner.ExecuteScalarAsync<int>(Open, new { org = history.Org }));
        Assert.Equal("critical", await owner.ExecuteScalarAsync<string>(
            "SELECT severity FROM vaulty.alerts WHERE organization_id = @org AND kind = 'database.orphans'", new { org = history.Org }));
        // Raised once while it lasts.
        await OrphanCheck.AlertAsync(history.Gc, found, history.Clock);
        Assert.Equal(1, await owner.ExecuteScalarAsync<int>(Open, new { org = history.Org }));

        await owner.ExecuteAsync("DELETE FROM vaulty.graph_usage_hourly WHERE tenant_id = @t; DELETE FROM vaulty.jobs WHERE protected_object_id = @ghost",
            new { t = history.Tenant, ghost });
        var clean = await OrphanCheck.FindAsync(history.Gc);
        Assert.DoesNotContain(clean, o => o.OrganizationId == history.Org);
        await OrphanCheck.AlertAsync(history.Gc, clean, history.Clock);
        Assert.Equal(0, await owner.ExecuteScalarAsync<int>(Open, new { org = history.Org }));
    }

    [PostgresFact]
    public async Task Rows_are_never_purged_for_a_tenant_that_is_not_deleted_on_legal_hold_or_with_its_keys_intact()
    {
        await using var history = new History(db, DateTimeOffset.UtcNow);
        var random = new Random(63);
        await history.SeedAsync(objects: 1, random);
        var (objectId, retention) = history.Objects[0];
        await history.BackupAsync(objectId, retention, 0, random);
        await using var owner = new NpgsqlConnection(db.Migrator);

        async Task<PostgresException> RefusedAsync(string sql, object args)
        {
            await using var session = await OrganizationSession.BeginAsync(history.Gc, history.Org);
            return await Assert.ThrowsAsync<PostgresException>(() => session.Connection.ExecuteAsync(sql, args, session.Transaction));
        }

        // An active tenant, and a deleted one whose keys are intact: refused by the database itself.
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege,
            (await RefusedAsync("SELECT * FROM vaulty.purge_tenant_rows(@t, 10)", new { t = history.Tenant })).SqlState);
        await DeleteTenantAsync(history);
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege,
            (await RefusedAsync("SELECT * FROM vaulty.purge_tenant_rows(@t, 10)", new { t = history.Tenant })).SqlState);
        // The keys cannot be destroyed while a snapshot can still be read.
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege,
            (await RefusedAsync("SELECT vaulty.shred_tenant_keys(@t)", new { t = history.Tenant })).SqlState);
        // Nor rows of an object whose data was not deleted.
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege,
            (await RefusedAsync("SELECT vaulty.purge_object_rows(@o)", new { o = objectId })).SqlState);

        // A legal hold placed after the deletion: the data ends with its lock, but keys and rows stay.
        await owner.ExecuteAsync("UPDATE vaulty.protected_objects SET legal_hold = true WHERE id = @o", new { o = objectId });
        history.Clock.Advance(TimeSpan.FromDays(400));
        for (var run = 0; run < 2; run++) Assert.False((await Collector(history).RunAsync(history.Org, history.Tenant, dryRun: false)).TenantPurged);
        Assert.Null(await owner.ExecuteScalarAsync<DateTime?>("SELECT keys_shredded_at FROM vaulty.tenants WHERE id = @t", new { t = history.Tenant }));
        Assert.True(await owner.ExecuteScalarAsync<long>("SELECT count(*) FROM vaulty.snapshots WHERE tenant_id = @t", new { t = history.Tenant }) > 0);

        // Another organization can never purge it, whatever it knows.
        await using (var other = await OrganizationSession.BeginAsync(history.Gc, Guid.NewGuid()))
        {
            var foreign = await Assert.ThrowsAsync<PostgresException>(() =>
                other.Connection.ExecuteAsync("SELECT * FROM vaulty.purge_tenant_rows(@t, 10)", new { t = history.Tenant }, other.Transaction));
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, foreign.SqlState);
        }

        // Lifted: the next runs destroy the keys and purge.
        await owner.ExecuteAsync("UPDATE vaulty.protected_objects SET legal_hold = false WHERE id = @o", new { o = objectId });
        var purged = false;
        for (var run = 0; run < 3 && !purged; run++) purged = (await Collector(history).RunAsync(history.Org, history.Tenant, dryRun: false)).TenantPurged;
        Assert.True(purged);
    }

    [PostgresFact]
    public async Task Deleting_the_backup_data_of_an_object_removes_the_rows_of_its_snapshots_and_restores_but_keeps_the_object()
    {
        await using var history = new History(db, DateTimeOffset.UtcNow);
        history.Store.ObjectLock = false;
        var random = new Random(64);
        await history.SeedAsync(objects: 2, random);
        var (a, retentionA) = history.Objects[0];
        var (b, retentionB) = history.Objects[1];
        var first = await history.BackupAsync(a, retentionA, 0, random);
        await history.BackupAsync(a, retentionA, 1, random);
        await history.BackupAsync(b, retentionB, 0, random);
        await using var owner = new NpgsqlConnection(db.Migrator);
        await SeedTouchedTablesAsync(owner, history, a, first);
        await using var api = VaultyDataSource.Create(db.Api);
        await new Vaulty.Infrastructure.Storage.PlatformSettings(api).SetAsync(Vaulty.Infrastructure.Storage.StorageSettings.SettingKey,
            new Vaulty.Infrastructure.Storage.StorageSettings("wasabi", "eu-central-2", "https://s3.example.com", "v-backup", "v-export", "manual",
                new Dictionary<Vaulty.Infrastructure.Storage.StorageRole, Vaulty.Infrastructure.Storage.StorageIdentity>(), null) { ObjectLock = false }, "test");
        await owner.ExecuteAsync("UPDATE vaulty.protected_objects SET state = 'excluded', next_run_at = NULL WHERE id = @a", new { a });
        // Later than the rows above were written with the database clock.
        history.Clock.Advance(TimeSpan.FromHours(1));
        Assert.True(await new BackupDataService(api, new Vaulty.Infrastructure.Storage.PlatformSettings(api), history.Clock)
            .RequestDeletionAsync(Admin(history.Org), true, history.Tenant, [a], null));
        // The alert of the object is settled; an open one would stay.
        await owner.ExecuteAsync("UPDATE vaulty.alerts SET resolved_at = now() WHERE protected_object_id = @a", new { a });

        var workflows = new RecordingWorkflowHistory();
        var report = await Collector(history, workflows).RunAsync(history.Org, history.Tenant, dryRun: false);
        Assert.Equal(1, report.ObjectsDeleted);
        Assert.True(report.RowsPurged > 0);

        foreach (var table in new[] { "snapshots", "restores", "jobs", "alerts", "notification_events", "item_failures", "items" })
        {
            Assert.Equal(0, await owner.ExecuteScalarAsync<long>($"SELECT count(*) FROM vaulty.{table} WHERE protected_object_id = @a", new { a }));
        }
        // The object stays (excluded), the other object and the tenant keep everything.
        Assert.Equal("excluded", await owner.ExecuteScalarAsync<string>("SELECT state FROM vaulty.protected_objects WHERE id = @a", new { a }));
        Assert.Equal(1, await owner.ExecuteScalarAsync<long>("SELECT count(*) FROM vaulty.snapshots WHERE protected_object_id = @b", new { b }));
        Assert.True(await owner.ExecuteScalarAsync<long>("SELECT count(*) FROM vaulty.items WHERE protected_object_id = @b", new { b }) > 0);
        Assert.Equal(1, await owner.ExecuteScalarAsync<long>("SELECT count(*) FROM vaulty.graph_usage_hourly WHERE tenant_id = @t", new { t = history.Tenant }));
        Assert.NotNull(await owner.ExecuteScalarAsync<DateTime?>("SELECT space_reclaim_requested_at FROM vaulty.tenants WHERE id = @t", new { t = history.Tenant }));
        var scope = Assert.Single(workflows.Scopes);
        Assert.Null(scope.TenantId);
        Assert.Equal([a], scope.ObjectIds);
        Assert.NotNull(scope.ClosedBefore);
        Assert.Contains("backup.rows_purged", await owner.QueryAsync<string>("SELECT action FROM vaulty.audit_events WHERE target = @target", new { target = $"object:{a}" }));
        Assert.DoesNotContain(await OrphanCheck.FindAsync(history.Gc), o => o.OrganizationId == history.Org);
    }

    [Fact]
    public void Space_is_given_back_only_inside_its_window()
    {
        var clock = new Microsoft.Extensions.Time.Testing.FakeTimeProvider(new DateTimeOffset(2026, 12, 9, 3, 0, 0, TimeSpan.Zero));
        SpaceReclaimer At(int startHour, int endHour) => new(null!, clock,
            new ReclaimOptions { WindowStart = new(startHour, 0), WindowEnd = new(endHour, 0), TimeZone = TimeZoneInfo.Utc });
        Assert.True(At(0, 6).InWindow());
        Assert.False(At(4, 6).InWindow());
        Assert.True(At(22, 5).InWindow());
        Assert.False(At(22, 2).InWindow());
        Assert.True(At(0, 0).InWindow());
    }
}

public sealed class WorkflowHistoryTests(Vaulty.Integration.Tests.Temporal.TemporalFixture fixture) : IClassFixture<Vaulty.Integration.Tests.Temporal.TemporalFixture>
{
    private async Task<List<string>> IdsAsync(string query)
    {
        var ids = new List<string>();
        await foreach (var execution in fixture.Server.Client.ListWorkflowsAsync(query)) ids.Add(execution.Id);
        return ids;
    }

    private async Task WaitForAsync(string query, Func<List<string>, bool> done)
    {
        // Temporal deletes a run in the background; on the dev server that can take well over half a minute.
        var deadline = DateTime.UtcNow.AddSeconds(120);
        List<string> ids;
        while (!done(ids = await IdsAsync(query)))
        {
            Assert.True(DateTime.UtcNow < deadline, $"visibility did not settle for {query}: {string.Join(", ", ids)}");
            await Task.Delay(500);
        }
    }

    [Vaulty.Integration.Tests.Temporal.TemporalFact]
    public async Task Erasing_removes_the_closed_runs_of_the_tenant_its_objects_and_restores_and_leaves_the_rest()
    {
        var client = fixture.Server.Client;
        var (tenant, objectId, restore, other) = (Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        var queue = $"nobody-{Guid.NewGuid():N}";
        var closed = new[]
        {
            Vaulty.Workflows.Tenants.TemporalWorkflowStarter.DiscoveryWorkflowId(tenant),
            Vaulty.Workflows.Retention.BackupDataDeletionWorkflow.IdFor(tenant),
            Vaulty.Workflows.Backup.BackupStarter.WorkflowId(objectId),
            $"{Vaulty.Workflows.Backup.BackupStarter.WorkflowId(objectId)}/{Guid.NewGuid():N}/sync",
            Vaulty.Workflows.Tenants.TemporalWorkflowStarter.RestoreWorkflowId(restore),
            Vaulty.Workflows.Backup.BackupStarter.WorkflowId(other),
        };
        foreach (var id in closed)
        {
            var handle = await client.StartWorkflowAsync("Placeholder", [], new Temporalio.Client.WorkflowOptions(id, queue));
            await handle.TerminateAsync("test");
        }
        var running = $"{Vaulty.Workflows.Backup.BackupStarter.WorkflowId(objectId)}/{Guid.NewGuid():N}/running";
        await client.StartWorkflowAsync("Placeholder", [], new Temporalio.Client.WorkflowOptions(running, queue));
        await WaitForAsync($"TaskQueue = '{queue}'", ids => ids.Count == closed.Length + 1);

        var result = await new Vaulty.Workflows.Retention.TemporalWorkflowHistory(client)
            .EraseAsync(new WorkflowScope(tenant, [objectId], [restore]));
        Assert.Equal(5, result.Erased);
        Assert.Equal(1, result.StillRunning);
        // Only the other object's run and the one still running remain.
        await WaitForAsync($"TaskQueue = '{queue}'", ids => ids.Count == 2);
        Assert.Equal(new[] { Vaulty.Workflows.Backup.BackupStarter.WorkflowId(other), running }.Order(), (await IdsAsync($"TaskQueue = '{queue}'")).Order());
    }
}
