using Dapper;
using Npgsql;
using Vaulty.Core.Abstractions;
using Vaulty.Core.Security;
using Vaulty.Infrastructure.Access;
using Vaulty.Infrastructure.Database;
using Vaulty.Infrastructure.Restore;
using Vaulty.Infrastructure.Retention;
using Vaulty.Infrastructure.Storage;
using Vaulty.Infrastructure.Tenants;
using Vaulty.Integration.Tests.Database;
using Vaulty.Repository.Format;
using Temporalio.Client;

namespace Vaulty.Integration.Tests.Retention;

/// <summary>Deleting backup data on purpose: at once with deletable storage, from the end of the lock with immutable storage.</summary>
public sealed class BackupDataDeletionTests(PostgresDatabase db) : IClassFixture<PostgresDatabase>
{
    private static UserAccess Admin(History history) =>
        new(Guid.NewGuid(), history.Org, true, Permissions.All.ToDictionary(p => p.Key, _ => (HashSet<Guid>?)null));

    private static async Task UseStorageAsync(NpgsqlDataSource api, bool objectLock) =>
        await new PlatformSettings(api).SetAsync(StorageSettings.SettingKey, new StorageSettings("wasabi", "eu-central-2", "https://s3.example.com",
            "v-backup", "v-export", "manual", new Dictionary<StorageRole, StorageIdentity>(), null) { ObjectLock = objectLock }, "test");

    private static Task ExcludeAsync(NpgsqlConnection owner, Guid objectId) =>
        owner.ExecuteAsync("UPDATE vaulty.protected_objects SET state = 'excluded', next_run_at = NULL WHERE id = @objectId", new { objectId });

    [PostgresFact]
    public async Task With_deletable_storage_the_data_of_one_object_is_deleted_at_once_and_the_rest_stays_restorable()
    {
        await using var history = new History(db, DateTimeOffset.UtcNow.AddDays(-10));
        history.Store.ObjectLock = false;
        var random = new Random(31);
        await history.SeedAsync(objects: 2, random);
        var snapshots = history.Objects.ToDictionary(o => o.Id, _ => new List<Guid>());
        for (var round = 0; round < 4; round++)
        {
            foreach (var (objectId, retention) in history.Objects) snapshots[objectId].Add(await history.BackupAsync(objectId, retention, round, random));
            history.Clock.Advance(TimeSpan.FromDays(1));
        }
        var (gone, _) = history.Objects[0];
        var (kept, _) = history.Objects[1];
        await using var api = VaultyDataSource.Create(db.Api);
        await UseStorageAsync(api, objectLock: false);
        await using var owner = new NpgsqlConnection(db.Migrator);
        var service = new BackupDataService(api, new PlatformSettings(api), history.Clock);
        var admin = Admin(history);

        // Backups must be stopped first, the action needs a fresh step-up and the permission.
        var active = await Assert.ThrowsAsync<InvalidOperationException>(() => service.RequestDeletionAsync(admin, true, history.Tenant, [gone], null));
        Assert.Contains("Exclude it from backup first", active.Message, StringComparison.Ordinal);
        await ExcludeAsync(owner, gone);
        await Assert.ThrowsAsync<StepUpRequiredException>(() => service.RequestDeletionAsync(admin, false, history.Tenant, [gone], null));
        var operatorOnly = new UserAccess(Guid.NewGuid(), history.Org, true, new Dictionary<string, HashSet<Guid>?>
        {
            [Permissions.CustomersView] = null, [Permissions.PoliciesView] = null, [Permissions.PoliciesManage] = null,
        });
        await Assert.ThrowsAsync<AccessException>(() => service.RequestDeletionAsync(operatorOnly, true, history.Tenant, [gone], null));

        Assert.Null((await service.DeletionInfoAsync(admin, history.Tenant, [gone])).EarliestAt);
        Assert.True(await service.RequestDeletionAsync(admin, true, history.Tenant, [gone], null));

        // Half of the tenant goes: more than the kill switch allows, but this deletion was asked for.
        var run = await history.Collector().RunAsync(history.Org, history.Tenant, dryRun: false);
        Assert.Equal("succeeded", run.State);
        Assert.Equal(1, run.ObjectsDeleted);
        Assert.Equal(snapshots[gone].Count, run.SnapshotsExpired);
        Assert.True(run.PacksDeleted > 0);

        Assert.Equal(0, await owner.ExecuteScalarAsync<int>(
            "SELECT count(*) FROM vaulty.snapshots WHERE protected_object_id = @gone AND state IN ('committed', 'partial')", new { gone }));
        Assert.Equal(0, await owner.ExecuteScalarAsync<int>("SELECT count(*) FROM vaulty.items WHERE protected_object_id = @gone", new { gone }));
        var row = await owner.QuerySingleAsync<(DateTime? DeletedAt, string DeltaState, Guid? LastSnapshot)>(
            "SELECT data_deleted_at, delta_state::text, last_snapshot_id FROM vaulty.protected_objects WHERE id = @gone", new { gone });
        Assert.NotNull(row.DeletedAt);
        Assert.Equal("{}", row.DeltaState);
        Assert.Null(row.LastSnapshot);
        foreach (var snapshot in snapshots[gone]) Assert.Null(await history.Store.HeadAsync(RepositoryLayout.Snapshot(history.Tenant, gone, snapshot)));

        // Every snapshot of the other object is still complete and readable.
        foreach (var snapshot in snapshots[kept]) Assert.NotEmpty(await history.ReadAsync(kept, snapshot));
        Assert.Equal(snapshots[kept].Count, await owner.ExecuteScalarAsync<int>(
            "SELECT count(*) FROM vaulty.snapshots WHERE protected_object_id = @kept AND state IN ('committed', 'partial')", new { kept }));

        var audit = (await owner.QueryAsync<string>(
            "SELECT action FROM vaulty.audit_events WHERE action LIKE 'backup.data%' AND target IN (@tenant, @object) ORDER BY seq",
            new { tenant = $"tenant:{history.Tenant}", @object = $"object:{gone}" })).ToList();
        Assert.Equal(["backup.data_deletion_requested", "backup.data_deleted"], audit);

        // Once all its backup data is gone, the tenant holds no backups and can be removed at once.
        var deletion = new TenantDeletion(api, history.Clock);
        Assert.True((await deletion.StateAsync(admin, history.Tenant)).HoldsBackups);
        await ExcludeAsync(owner, kept);
        Assert.True(await service.RequestDeletionAsync(admin, true, history.Tenant, [kept], null));
        await history.Collector().RunAsync(history.Org, history.Tenant, dryRun: false);
        Assert.False((await deletion.StateAsync(admin, history.Tenant)).HoldsBackups);
        Assert.DoesNotContain(history.Store.Keys, k => k.Contains("/packs/", StringComparison.Ordinal));
        await deletion.RemoveUnusedAsync(admin, true, history.Tenant);
    }

    [PostgresFact]
    public async Task With_immutable_storage_the_data_is_deleted_only_from_the_end_of_its_lock()
    {
        await using var history = new History(db, new DateTimeOffset(2025, 1, 1, 6, 0, 0, TimeSpan.Zero));
        var random = new Random(37);
        await history.SeedAsync(objects: 1, random);
        var (objectId, retention) = history.Objects[0];
        for (var round = 0; round < 3; round++)
        {
            await history.BackupAsync(objectId, retention, round, random);
            history.Clock.Advance(TimeSpan.FromDays(1));
        }
        await using var api = VaultyDataSource.Create(db.Api);
        await UseStorageAsync(api, objectLock: true);
        await using var owner = new NpgsqlConnection(db.Migrator);
        await ExcludeAsync(owner, objectId);
        var service = new BackupDataService(api, new PlatformSettings(api), history.Clock);
        var admin = Admin(history);

        var info = await service.DeletionInfoAsync(admin, history.Tenant, [objectId]);
        Assert.True(info.ObjectLock);
        var lockEnd = Assert.NotNull(info.EarliestAt);
        Assert.True(lockEnd > history.Clock.GetUtcNow().AddDays(retention));

        var now = await Assert.ThrowsAsync<InvalidOperationException>(() => service.RequestDeletionAsync(admin, true, history.Tenant, [objectId], null));
        Assert.Contains("locked until", now.Message, StringComparison.Ordinal);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.RequestDeletionAsync(admin, true, history.Tenant, [objectId], lockEnd.AddDays(-1)));
        Assert.False(await service.RequestDeletionAsync(admin, true, history.Tenant, [objectId], lockEnd));

        // Before the date: nothing happens.
        var early = await history.Collector(new GcOptions { MaxDeleteFraction = 1 }).RunAsync(history.Org, history.Tenant, dryRun: false);
        Assert.Equal(0, early.ObjectsDeleted);
        Assert.Equal(0, early.PacksDeleted);

        // From the date, every pack's lock has ended and the data goes.
        history.Clock.SetUtcNow(lockEnd.AddMinutes(1));
        var run = await history.Collector().RunAsync(history.Org, history.Tenant, dryRun: false);
        Assert.Equal(1, run.ObjectsDeleted);
        Assert.Equal(0, run.PacksLocked);
        Assert.DoesNotContain(history.Store.Keys, k => k.Contains("/packs/", StringComparison.Ordinal));
        Assert.Equal(0, await owner.ExecuteScalarAsync<int>("SELECT count(*) FROM vaulty.items WHERE protected_object_id = @objectId", new { objectId }));
    }

    [PostgresFact]
    public async Task A_deletion_can_be_withdrawn_selecting_the_object_again_withdraws_it_and_a_legal_hold_refuses_it()
    {
        await using var history = new History(db, DateTimeOffset.UtcNow);
        history.Store.ObjectLock = false;
        var random = new Random(41);
        await history.SeedAsync(objects: 1, random);
        var (objectId, retention) = history.Objects[0];
        await history.BackupAsync(objectId, retention, 0, random);
        await using var api = VaultyDataSource.Create(db.Api);
        await UseStorageAsync(api, objectLock: false);
        await using var owner = new NpgsqlConnection(db.Migrator);
        await ExcludeAsync(owner, objectId);
        var service = new BackupDataService(api, new PlatformSettings(api), history.Clock);
        var admin = Admin(history);
        const string Pending = "SELECT data_deletion_at IS NOT NULL FROM vaulty.protected_objects WHERE id = @objectId";

        Assert.False(await service.RequestDeletionAsync(admin, true, history.Tenant, [objectId], history.Clock.GetUtcNow().AddDays(30)));
        Assert.True(await owner.ExecuteScalarAsync<bool>(Pending, new { objectId }));
        Assert.Equal(1, await service.WithdrawDeletionAsync(admin, history.Tenant, [objectId]));
        Assert.False(await owner.ExecuteScalarAsync<bool>(Pending, new { objectId }));

        await service.RequestDeletionAsync(admin, true, history.Tenant, [objectId], history.Clock.GetUtcNow().AddDays(30));
        Assert.Equal(1, await new BackupSelection(api, history.Clock).SetAsync(admin, true, history.Tenant, [objectId], include: true));
        Assert.False(await owner.ExecuteScalarAsync<bool>(Pending, new { objectId }));

        await ExcludeAsync(owner, objectId);
        await new LegalHold(api).SetForObjectAsync(admin, objectId, true);
        var held = await Assert.ThrowsAsync<InvalidOperationException>(() => service.RequestDeletionAsync(admin, true, history.Tenant, [objectId], null));
        Assert.Contains("legal hold", held.Message, StringComparison.Ordinal);

        // A hold placed after the request wins: garbage collection keeps the data.
        await new LegalHold(api).SetForObjectAsync(admin, objectId, false);
        await service.RequestDeletionAsync(admin, true, history.Tenant, [objectId], history.Clock.GetUtcNow().AddDays(1));
        await new LegalHold(api).SetForObjectAsync(admin, objectId, true);
        history.Clock.Advance(TimeSpan.FromDays(2));
        var run = await history.Collector().RunAsync(history.Org, history.Tenant, dryRun: false);
        Assert.Equal(0, run.ObjectsDeleted);
        Assert.Equal(0, run.SnapshotsExpired);
    }

    [PostgresFact]
    public async Task The_overview_shows_each_object_with_its_backups_and_deletion()
    {
        await using var history = new History(db, DateTimeOffset.UtcNow);
        history.Store.ObjectLock = false;
        var random = new Random(43);
        await history.SeedAsync(objects: 2, random);
        foreach (var (objectId, retention) in history.Objects) await history.BackupAsync(objectId, retention, 0, random);
        await using var api = VaultyDataSource.Create(db.Api);
        await UseStorageAsync(api, objectLock: false);
        await using var owner = new NpgsqlConnection(db.Migrator);
        var stopped = history.Objects[0].Id;
        await ExcludeAsync(owner, stopped);
        var service = new BackupDataService(api, new PlatformSettings(api), history.Clock);
        var admin = Admin(history);
        var at = history.Clock.GetUtcNow().AddDays(14);
        await service.RequestDeletionAsync(admin, true, history.Tenant, [stopped], at);

        var tenant = Assert.Single(await service.TenantsAsync(admin), t => t.TenantId == history.Tenant);
        Assert.Equal((2, 1, 2, 1), (tenant.Objects, tenant.BackedUp, tenant.WithData, tenant.DeletionsPending));
        Assert.True(tenant.StoredBytes > 0);
        var (_, objects) = await service.ObjectsAsync(admin, history.Tenant);
        var row = objects.Single(o => o.Id == stopped);
        Assert.False(row.BackupActive);
        Assert.True(row.DeletionPending);
        Assert.Equal(1, row.Snapshots);
        Assert.Equal(at.ToUnixTimeSeconds(), row.DeletionAt!.Value.ToUnixTimeSeconds());
        Assert.True(objects.Single(o => o.Id != stopped).BackupActive);

        // Someone who does not see the customer sees nothing of it.
        var stranger = new UserAccess(Guid.NewGuid(), history.Org, true, new Dictionary<string, HashSet<Guid>?> { [Permissions.CustomersView] = [Guid.NewGuid()] });
        Assert.DoesNotContain(await service.TenantsAsync(stranger), t => t.TenantId == history.Tenant);
        Assert.Null((await service.ObjectsAsync(stranger, history.Tenant)).Tenant);
    }
}

/// <summary>The workflow that deletes requested backup data at once, on the Temporal dev server with the real garbage collector.</summary>
public sealed class BackupDataDeletionWorkflowTests(Vaulty.Integration.Tests.Temporal.TemporalFixture fixture)
    : IClassFixture<Vaulty.Integration.Tests.Temporal.TemporalFixture>
{
    [Vaulty.Integration.Tests.Temporal.TemporalFact]
    public async Task Deleting_now_runs_garbage_collection_of_the_tenant_until_nothing_is_left_to_delete()
    {
        await using var history = new History(fixture.Database, DateTimeOffset.UtcNow);
        history.Store.ObjectLock = false;
        var random = new Random(47);
        await history.SeedAsync(objects: 1, random);
        var (objectId, retention) = history.Objects[0];
        await history.BackupAsync(objectId, retention, 0, random);
        await using var api = VaultyDataSource.Create(fixture.Database.Api);
        await new PlatformSettings(api).SetAsync(StorageSettings.SettingKey, new StorageSettings("wasabi", "eu-central-2", "https://s3.example.com",
            "v-backup", "v-export", "manual", new Dictionary<StorageRole, StorageIdentity>(), null) { ObjectLock = false }, "test");
        await using var owner = new NpgsqlConnection(fixture.Database.Migrator);
        await owner.ExecuteAsync("UPDATE vaulty.protected_objects SET state = 'excluded', next_run_at = NULL WHERE id = @objectId", new { objectId });
        var admin = new UserAccess(Guid.NewGuid(), history.Org, true, Permissions.All.ToDictionary(p => p.Key, _ => (HashSet<Guid>?)null));
        Assert.True(await new BackupDataService(api, new PlatformSettings(api), history.Clock).RequestDeletionAsync(admin, true, history.Tenant, [objectId], null));

        var queue = $"gc-{Guid.NewGuid():N}";
        var activities = new Vaulty.Workflows.Retention.GcActivities(history.Gc, history.Collector(), new SpaceReclaimer(history.Gc, history.Clock), history.Clock,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<Vaulty.Workflows.Retention.GcActivities>.Instance, null!);
        using var worker = new Temporalio.Worker.TemporalWorker(fixture.Server.Client, new Temporalio.Worker.TemporalWorkerOptions(queue)
            .AddAllActivities(activities).AddWorkflow<Vaulty.Workflows.Retention.BackupDataDeletionWorkflow>());
        await worker.ExecuteAsync(async () =>
        {
            var summary = await fixture.Server.Client.ExecuteWorkflowAsync(
                (Vaulty.Workflows.Retention.BackupDataDeletionWorkflow w) => w.RunAsync(new Vaulty.Workflows.Retention.TenantTarget(history.Org, history.Tenant)),
                new Temporalio.Client.WorkflowOptions(Vaulty.Workflows.Retention.BackupDataDeletionWorkflow.IdFor(history.Tenant), queue));
            Assert.Equal(0, summary.Refused);
            Assert.True(summary.PacksDeleted > 0);
        });
        Assert.NotNull(await owner.ExecuteScalarAsync<DateTime?>("SELECT data_deleted_at FROM vaulty.protected_objects WHERE id = @objectId", new { objectId }));
        Assert.DoesNotContain(history.Store.Keys, k => k.Contains("/packs/", StringComparison.Ordinal));
        // Nothing of the deleted snapshots stays behind in the database either.
        Assert.Equal(0, await owner.ExecuteScalarAsync<int>("SELECT count(*) FROM vaulty.snapshots WHERE protected_object_id = @objectId", new { objectId }));
        Assert.Equal(0, await owner.ExecuteScalarAsync<int>("SELECT count(*) FROM vaulty.items WHERE protected_object_id = @objectId", new { objectId }));
    }
}
