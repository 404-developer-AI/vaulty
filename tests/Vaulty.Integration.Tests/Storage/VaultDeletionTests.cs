using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Dapper;
using Microsoft.Extensions.Time.Testing;
using Npgsql;
using Vaulty.Core.Abstractions;
using Vaulty.Core.Security;
using Vaulty.Infrastructure.Access;
using Vaulty.Infrastructure.Backup;
using Vaulty.Infrastructure.Database;
using Vaulty.Infrastructure.Retention;
using Vaulty.Infrastructure.Storage;
using Vaulty.Integration.Tests.Database;
using Vaulty.Integration.Tests.Retention;
using Vaulty.Repository.Format;
using Vaulty.Vault;

namespace Vaulty.Integration.Tests.Storage;

/// <summary>Key volumes that record what the vault asked for.</summary>
internal sealed class RecordingKeyVolumes : IKeyVolumes
{
    public ConcurrentQueue<string> Calls { get; } = new();
    public bool Enabled => true;

    public Task EnsureAsync(Guid tenant, CancellationToken cancellationToken) => Record("create", tenant);

    public Task ReleaseAsync(Guid tenant, CancellationToken cancellationToken) => Record("release", tenant);

    public Task CancelAsync(Guid tenant, CancellationToken cancellationToken) => Record("cancel", tenant);

    public Task DestroyAsync(Guid tenant, CancellationToken cancellationToken) => Record("destroy", tenant);

    private Task Record(string verb, Guid tenant)
    {
        Calls.Enqueue($"{verb} {tenant:D}");
        return Task.CompletedTask;
    }
}

/// <summary>The vault calls of Vaulty, each with the certificate of its role, as <see cref="VaultControl"/> makes them.</summary>
internal sealed class TestVaultControl(LocalVault vault, IReadOnlyDictionary<string, X509Certificate2> certificates) : IVaultControl
{
    private async Task<T> WithAsync<T>(string role, Func<VaultApi, Task<T>> action)
    {
        using var http = vault.Connection(certificates[role]).CreateHttpClient();
        return await action(new VaultApi(http));
    }

    public Task<bool> IsVaultAsync(CancellationToken cancellationToken = default) => Task.FromResult(true);

    public Task<TimeSpan> ReleaseWaitAsync(Guid tenantId, CancellationToken cancellationToken = default) =>
        WithAsync(VaultRoleNames.Reader, async api => TimeSpan.FromDays((await api.StatusAsync(cancellationToken)).ReleaseWaitDays));

    public Task<ReleaseDto> RequestReleaseAsync(Guid tenantId, Guid? protectedObjectId, CancellationToken cancellationToken = default) =>
        WithAsync(VaultRoleNames.Admin, api => api.RequestReleaseAsync(tenantId, protectedObjectId, cancellationToken));

    public Task<ReleaseDto?> CancelReleaseAsync(Guid tenantId, long releaseId, CancellationToken cancellationToken = default, Guid? protectedObjectId = null) =>
        WithAsync(VaultRoleNames.Admin, api => api.CancelReleaseAsync(releaseId, cancellationToken));

    public Task<IReadOnlyList<ReleaseDto>> ReleasesAsync(Guid tenantId, CancellationToken cancellationToken = default) =>
        WithAsync(VaultRoleNames.Reader, async api => (IReadOnlyList<ReleaseDto>)(await api.ReleasesAsync(cancellationToken)).Where(r => r.TenantId == tenantId).ToList());

    public Task SetLegalHoldAsync(Guid tenantId, Guid? protectedObjectId, bool hold, CancellationToken cancellationToken = default) =>
        WithAsync(VaultRoleNames.Admin, async api =>
        {
            await api.SetLegalHoldAsync(tenantId, protectedObjectId, hold, cancellationToken);
            return true;
        });

    public Task<ShredRefusalDto?> ShredAsync(Guid tenantId, CancellationToken cancellationToken = default) =>
        WithAsync(VaultRoleNames.Gc, api => api.ShredAsync(tenantId, cancellationToken));
}

/// <summary>Storage seen through two certificates: one to write or delete with, one to read with.</summary>
internal sealed class RoleStorage(IObjectStore write, IObjectStore read) : IBackupStorage
{
    public Task<IObjectStore> WorkerStoreAsync(CancellationToken cancellationToken = default) => Task.FromResult(write);
    public Task<IObjectStore> ReadStoreAsync(CancellationToken cancellationToken = default) => Task.FromResult(read);
    public Task<bool> ReadyAsync(CancellationToken cancellationToken = default) => Task.FromResult(true);
}

/// <summary>A test on a local vault: paired, with stores per role, a history of backups in PostgreSQL and a clock the test moves.</summary>
internal sealed class VaultHistory : IAsyncDisposable
{
    private readonly List<IDisposable> _owned = [];

    private VaultHistory(LocalVault vault, FakeTimeProvider clock, RecordingKeyVolumes volumes, History history, VaultObjectStore reader, VaultObjectStore gc,
        TestVaultControl control)
    {
        (Vault, Clock, Volumes, History, Reader, GcStore, Control) = (vault, clock, volumes, history, reader, gc, control);
    }

    public LocalVault Vault { get; }
    public FakeTimeProvider Clock { get; }
    public RecordingKeyVolumes Volumes { get; }
    public History History { get; }
    public VaultObjectStore Reader { get; }
    public VaultObjectStore GcStore { get; }
    public TestVaultControl Control { get; }

    public static async Task<VaultHistory> StartAsync(PostgresDatabase db)
    {
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var volumes = new RecordingKeyVolumes();
        var vault = await LocalVault.StartAsync(clock, volumes);
        var certificates = await vault.PairAsync();
        var worker = new VaultObjectStore(vault.Connection(certificates[VaultRoleNames.Worker]));
        var reader = new VaultObjectStore(vault.Connection(certificates[VaultRoleNames.Reader]));
        var gc = new VaultObjectStore(vault.Connection(certificates[VaultRoleNames.Gc]));
        var history = new History(db, clock, worker, new RoleStorage(worker, worker));
        // The tenant was placed on this vault, as Vaulty does at its first backup.
        vault.Metadata.AdmitTenant(history.Tenant, clock.GetUtcNow(), "test");
        var result = new VaultHistory(vault, clock, volumes, history, reader, gc, new TestVaultControl(vault, certificates));
        result._owned.AddRange([worker, reader, gc, .. certificates.Values]);
        return result;
    }

    /// <summary>Garbage collection as in the gc service: deletes with the gc certificate, reads with the reader certificate.</summary>
    public GarbageCollector Collector() => new(History.Gc, new RoleStorage(GcStore, Reader), History.Keys(History.Gc), Clock,
        new GcOptions { ReferenceClock = _ => Task.FromResult(Clock.GetUtcNow()) }, Control);

    public async Task<List<string>> KeysAsync(string prefix)
    {
        var keys = new List<string>();
        await foreach (var info in Reader.ListAsync(prefix)) keys.Add(info.Key);
        return keys;
    }

    public async ValueTask DisposeAsync()
    {
        await History.DisposeAsync();
        await Vault.DisposeAsync();
        foreach (var owned in _owned) owned.Dispose();
    }
}

public sealed class VaultDeletionTests(PostgresDatabase db) : IClassFixture<PostgresDatabase>
{
    private static UserAccess Admin(History history) =>
        new(Guid.NewGuid(), history.Org, true, Permissions.All.ToDictionary(p => p.Key, _ => (HashSet<Guid>?)null));

    private static Task ExcludeAsync(NpgsqlConnection owner, Guid objectId) =>
        owner.ExecuteAsync("UPDATE vaulty.protected_objects SET state = 'excluded', next_run_at = NULL WHERE id = @objectId", new { objectId });

    private static async Task<List<string>> AuditAsync(NpgsqlConnection owner, string prefix, params string[] targets) =>
        (await owner.QueryAsync<string>("SELECT action FROM vaulty.audit_events WHERE action LIKE @prefix AND target = ANY(@targets) ORDER BY seq",
            new { prefix = prefix + "%", targets })).ToList();

    [PostgresFact]
    public async Task Deleting_mailbox_A_on_a_vault_waits_for_the_vault_and_an_attachment_also_in_mailbox_B_stays_restorable()
    {
        await using var test = await VaultHistory.StartAsync(db);
        var history = test.History;
        var random = new Random(51);
        await history.SeedAsync(objects: 2, random);
        var (a, _) = history.Objects[0];
        var (b, _) = history.Objects[1];
        var snapshots = history.Objects.ToDictionary(o => o.Id, _ => new List<Guid>());
        for (var round = 0; round < 3; round++)
        {
            foreach (var (objectId, retention) in history.Objects)
            {
                snapshots[objectId].Add(await history.BackupAsync(objectId, retention, round, random, sharedItem: true));
            }
            test.Clock.Advance(TimeSpan.FromDays(1));
        }
        var shared = Convert.ToHexString(SHA256.HashData(History.Content(Guid.Empty, History.SharedItem, 1)));
        var before = new Dictionary<Guid, Dictionary<string, string>>();
        foreach (var s in snapshots[b]) before[s] = await history.ReadAsync(b, s, test.Reader);
        Assert.Equal(shared, before[snapshots[b][0]][History.SharedItem]);
        Assert.Equal(shared, (await history.ReadAsync(a, snapshots[a][0], test.Reader))[History.SharedItem]);

        await using var api = VaultyDataSource.Create(db.Api);
        await using var owner = new NpgsqlConnection(db.Migrator);
        var service = new BackupDataService(api, new PlatformSettings(api), test.Clock, test.Control);
        var admin = Admin(history);
        await ExcludeAsync(owner, a);

        // The earliest date is the end of the vault's waiting period (the retention ends later); never at once.
        var info = await service.DeletionInfoAsync(admin, history.Tenant, [a]);
        Assert.True(info.Vault);
        Assert.Equal(test.Clock.GetUtcNow().AddDays(30), info.WaitEndsAt!.Value, TimeSpan.FromSeconds(1));
        Assert.Equal(info.WaitEndsAt, info.EarliestAt);
        var tooSoon = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.RequestDeletionAsync(admin, true, history.Tenant, [a], test.Clock.GetUtcNow().AddDays(5)));
        Assert.Contains("vault's waiting period", tooSoon.Message, StringComparison.Ordinal);

        // A request is a release of the whole protected object on the vault; withdrawing cancels it there.
        Assert.False(await service.RequestDeletionAsync(admin, true, history.Tenant, [a], null));
        var firstRelease = await owner.ExecuteScalarAsync<long>("SELECT data_deletion_release_id FROM vaulty.protected_objects WHERE id = @a", new { a });
        var pending = (await test.Control.ReleasesAsync(history.Tenant)).Single(r => r.Id == firstRelease);
        Assert.Equal(("protected-object", a, "pending"), (pending.Kind, pending.ProtectedObjectId!.Value, pending.Status));
        Assert.Equal(1, await service.WithdrawDeletionAsync(admin, history.Tenant, [a]));
        Assert.Equal("cancelled", (await test.Control.ReleasesAsync(history.Tenant)).Single(r => r.Id == firstRelease).Status);
        Assert.False(await service.RequestDeletionAsync(admin, true, history.Tenant, [a], null));
        Assert.Equal(1, await owner.ExecuteScalarAsync<int>(
            "SELECT count(*) FROM vaulty.alerts WHERE tenant_id = @tenant AND kind = @kind AND resolved_at IS NULL",
            new { tenant = history.Tenant, kind = BackupDataService.ReleasePendingAlert }));

        // Before the vault's waiting period ends nothing of A goes, whatever garbage collection asks.
        test.Clock.Advance(TimeSpan.FromDays(29));
        Assert.Equal(0, test.Vault.ApplyDueReleases());
        var early = await test.Collector().RunAsync(history.Org, history.Tenant, dryRun: false);
        Assert.Equal(0, early.ObjectsDeleted);
        Assert.NotNull(await test.Reader.HeadAsync(RepositoryLayout.Snapshot(history.Tenant, a, snapshots[a][0])));

        test.Clock.Advance(TimeSpan.FromDays(1) + TimeSpan.FromMinutes(1));
        Assert.Equal(1, test.Vault.ApplyDueReleases());
        var run = await test.Collector().RunAsync(history.Org, history.Tenant, dryRun: false);
        Assert.Equal("succeeded", run.State);
        Assert.Equal(1, run.ObjectsDeleted);
        Assert.True(run.PacksDeleted > 0);
        foreach (var s in snapshots[a]) Assert.Null(await test.Reader.HeadAsync(RepositoryLayout.Snapshot(history.Tenant, a, s)));
        Assert.Equal(0, await owner.ExecuteScalarAsync<int>("SELECT count(*) FROM vaulty.items WHERE protected_object_id = @a", new { a }));

        // Mailbox B is complete, the shared attachment included, read back from the vault.
        foreach (var s in snapshots[b]) Assert.Equal(before[s], await history.ReadAsync(b, s, test.Reader));
        Assert.Equal(0, await owner.ExecuteScalarAsync<int>(
            "SELECT count(*) FROM vaulty.alerts WHERE tenant_id = @tenant AND kind = @kind AND resolved_at IS NULL",
            new { tenant = history.Tenant, kind = BackupDataService.ReleasePendingAlert }));
        Assert.Equal(["backup.data_deletion_requested", "backup.data_deletion_withdrawn", "backup.data_deletion_requested", "backup.data_deleted"],
            await AuditAsync(owner, "backup.data", $"tenant:{history.Tenant}", $"object:{a}"));
    }

    [PostgresFact]
    public async Task On_a_vault_a_legal_hold_stops_a_pending_deletion_there_too()
    {
        await using var test = await VaultHistory.StartAsync(db);
        var history = test.History;
        var random = new Random(52);
        await history.SeedAsync(objects: 1, random);
        var (a, retention) = history.Objects[0];
        await history.BackupAsync(a, retention, 0, random);
        await using var api = VaultyDataSource.Create(db.Api);
        await using var owner = new NpgsqlConnection(db.Migrator);
        await ExcludeAsync(owner, a);
        var admin = Admin(history);
        var service = new BackupDataService(api, new PlatformSettings(api), test.Clock, test.Control);
        Assert.False(await service.RequestDeletionAsync(admin, true, history.Tenant, [a], null));
        var release = await owner.ExecuteScalarAsync<long>("SELECT data_deletion_release_id FROM vaulty.protected_objects WHERE id = @a", new { a });

        var holds = new Vaulty.Infrastructure.Retention.LegalHold(api, test.Control);
        await holds.SetForObjectAsync(admin, a, hold: true);
        Assert.Equal("stopped", (await test.Control.ReleasesAsync(history.Tenant)).Single(r => r.Id == release).Status);
        Assert.Null(await owner.ExecuteScalarAsync<DateTime?>("SELECT data_deletion_at FROM vaulty.protected_objects WHERE id = @a", new { a }));
        Assert.Contains("backup.data_deletion_stopped", await AuditAsync(owner, "backup.data", $"tenant:{history.Tenant}"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => service.RequestDeletionAsync(admin, true, history.Tenant, [a], null));

        // The hold is on the vault as well; lifting it there never restarts the stopped release.
        Assert.Single(test.Vault.Metadata.ListLegalHolds(), h => h.Tenant == history.Tenant && h.ProtectedObject == a);
        await holds.SetForObjectAsync(admin, a, hold: false);
        Assert.Empty(test.Vault.Metadata.ListLegalHolds());
        Assert.Equal("stopped", (await test.Control.ReleasesAsync(history.Tenant)).Single(r => r.Id == release).Status);
    }

    [PostgresFact]
    public async Task A_tenant_that_leaves_a_vault_is_released_after_the_vaults_wait_then_purged_and_shredded()
    {
        await using var test = await VaultHistory.StartAsync(db);
        var history = test.History;
        var random = new Random(53);
        await history.SeedAsync(objects: 2, random);
        for (var round = 0; round < 2; round++)
        {
            foreach (var (objectId, retention) in history.Objects) await history.BackupAsync(objectId, retention, round, random, sharedItem: true);
            test.Clock.Advance(TimeSpan.FromDays(1));
        }
        var tenant = history.Tenant;
        var keyPrefix = $"tenants/{tenant:D}/keys/";
        Assert.NotEmpty(await test.KeysAsync(keyPrefix));
        Assert.Contains($"create {tenant:D}", test.Volumes.Calls);

        await using var api = VaultyDataSource.Create(db.Api);
        await using var owner = new NpgsqlConnection(db.Migrator);
        var deletion = new TenantDeletion(api, test.Clock, test.Control);
        var first = Admin(history);
        var second = Admin(history);

        // One administrator requests, another confirms at once: the waiting period is the vault's.
        await deletion.RequestAsync(first, true, tenant);
        var requested = await deletion.StateAsync(first, tenant);
        Assert.True(requested.Vault);
        Assert.Equal(requested.RequestedAt, requested.ConfirmableFrom);
        await Assert.ThrowsAsync<AccessException>(() => deletion.ConfirmAsync(first, true, tenant));
        await deletion.ConfirmAsync(second, true, tenant);
        var confirmed = await deletion.StateAsync(first, tenant);
        Assert.Equal(test.Clock.GetUtcNow().AddDays(30), confirmed.ReleaseAt!.Value, TimeSpan.FromSeconds(1));
        Assert.Contains($"release {tenant:D}", test.Volumes.Calls);

        // Withdrawing cancels the vault's release; asking again starts a full waiting period.
        test.Clock.Advance(TimeSpan.FromDays(10));
        await deletion.WithdrawAsync(second, tenant);
        Assert.Equal("active", (await deletion.StateAsync(first, tenant)).State);
        Assert.Contains($"cancel {tenant:D}", test.Volumes.Calls);
        await deletion.RequestAsync(first, true, tenant);
        await deletion.ConfirmAsync(second, true, tenant);
        var releaseAt = (await deletion.StateAsync(first, tenant)).ReleaseAt!.Value;
        Assert.Equal(test.Clock.GetUtcNow().AddDays(30), releaseAt, TimeSpan.FromSeconds(1));

        // What a snapshot of the data volume would keep: every object of the tenant outside its key volume.
        var dataVolume = new List<byte[]>();
        foreach (var key in (await test.KeysAsync($"tenants/{tenant:D}/")).Where(k => !k.StartsWith(keyPrefix, StringComparison.Ordinal)))
        {
            await using var stream = await test.Reader.GetAsync(key);
            using var copy = new MemoryStream();
            await stream.CopyToAsync(copy);
            dataVolume.Add(copy.ToArray());
        }
        Assert.NotEmpty(dataVolume);

        // Until the vault releases the tenant, garbage collection leaves it alone.
        var early = await test.Collector().RunAsync(history.Org, tenant, dryRun: false);
        Assert.False(early.TenantReleased);
        Assert.Equal(0, early.PacksDeleted);

        test.Clock.Advance(TimeSpan.FromDays(30) + TimeSpan.FromMinutes(1));
        Assert.Equal(1, test.Vault.ApplyDueReleases());
        var late = await Assert.ThrowsAsync<InvalidOperationException>(() => deletion.WithdrawAsync(second, tenant));
        Assert.Contains("already released", late.Message, StringComparison.Ordinal);

        var run = await test.Collector().RunAsync(history.Org, tenant, dryRun: false);
        Assert.Equal("succeeded", run.State);
        Assert.True(run.TenantReleased);
        Assert.True(run.KeysShredded, run.Note);
        Assert.Equal(2, run.ObjectsDeleted);

        // Nothing of the tenant is left on the vault, its key volume with its snapshots is destroyed and the database no
        // longer holds its wrapped key: nothing of it can be decrypted.
        Assert.Empty(await test.KeysAsync($"tenants/{tenant:D}/"));
        Assert.Contains($"destroy {tenant:D}", test.Volumes.Calls);
        Assert.Equal(0, await owner.ExecuteScalarAsync<int>("SELECT count(*) FROM vaulty.tenant_keys WHERE tenant_id = @tenant", new { tenant }));
        var row = await owner.QuerySingleAsync<(string State, DateTime? Shredded)>(
            "SELECT state, keys_shredded_at FROM vaulty.tenants WHERE id = @tenant", new { tenant });
        Assert.Equal("deleted", row.State);
        Assert.NotNull(row.Shredded);
        var shreddedState = await deletion.StateAsync(first, tenant);
        Assert.NotNull(shreddedState.KeysShreddedAt);
        var noKey = await Assert.ThrowsAsync<InvalidOperationException>(() => history.Keys(history.Worker).GetAsync(history.Org, tenant));
        Assert.Contains("destroyed", noKey.Message, StringComparison.Ordinal);
        // No copy of the wrapped key was ever outside the key volume, so a snapshot of the data volume holds none.
        Assert.DoesNotContain(dataVolume, bytes => System.Text.Encoding.UTF8.GetString(bytes).Contains("wrapped_key", StringComparison.Ordinal));

        // Its database rows went in the same run: only the minimal record of the tenant is left.
        Assert.True(run.TenantPurged, run.Note);
        Assert.NotNull(await owner.ExecuteScalarAsync<DateTime?>("SELECT purged_at FROM vaulty.tenants WHERE id = @tenant", new { tenant }));
        Assert.Equal(0, await owner.ExecuteScalarAsync<int>("SELECT count(*) FROM vaulty.snapshots WHERE tenant_id = @tenant", new { tenant }));
        Assert.Equal(0, await owner.ExecuteScalarAsync<int>("SELECT count(*) FROM vaulty.items WHERE tenant_id = @tenant", new { tenant }));
        Assert.Equal(0, await owner.ExecuteScalarAsync<int>("SELECT count(*) FROM vaulty.protected_objects WHERE tenant_id = @tenant", new { tenant }));

        // A later run touches nothing and never makes a new key.
        var again = await test.Collector().RunAsync(history.Org, tenant, dryRun: false);
        Assert.False(again.KeysShredded);
        Assert.Equal(0, await owner.ExecuteScalarAsync<int>("SELECT count(*) FROM vaulty.tenant_keys WHERE tenant_id = @tenant", new { tenant }));

        Assert.Equal(
            ["tenant.deletion_requested", "tenant.deletion_confirmed", "tenant.deletion_withdrawn", "tenant.deletion_requested", "tenant.deletion_confirmed",
                "tenant.released", "tenant.keys_shredded", "tenant.purged"],
            await AuditAsync(owner, "tenant.", $"tenant:{tenant}"));
    }
}
