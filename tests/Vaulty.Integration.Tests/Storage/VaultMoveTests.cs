using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Dapper;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Npgsql;
using Vaulty.Core.Abstractions;
using Vaulty.Core.Crypto;
using Vaulty.Infrastructure.Backup;
using Vaulty.Infrastructure.Database;
using Vaulty.Infrastructure.Retention;
using Vaulty.Infrastructure.Secrets;
using Vaulty.Infrastructure.Storage;
using Vaulty.Integration.Tests.Database;
using Vaulty.Integration.Tests.Retention;
using Vaulty.Vault;

namespace Vaulty.Integration.Tests.Storage;

/// <summary>The store of a tenant as the workers get it at each call: it follows the placement as that changes.</summary>
internal sealed class TenantStoreView(IBackupStorage storage) : IObjectStore
{
    public Guid Tenant { get; set; }

    private Task<IObjectStore> Store() => storage.TenantStoreAsync(Tenant);

    public async Task<ObjectInfo> PutAsync(string key, Stream content, ObjectPutOptions options, CancellationToken cancellationToken = default) =>
        await (await Store()).PutAsync(key, content, options, cancellationToken);

    public async Task<Stream> GetAsync(string key, ByteRange? range = null, CancellationToken cancellationToken = default) =>
        await (await Store()).GetAsync(key, range, cancellationToken);

    public async Task<ObjectInfo?> HeadAsync(string key, CancellationToken cancellationToken = default) => await (await Store()).HeadAsync(key, cancellationToken);

    public async IAsyncEnumerable<ObjectInfo> ListAsync(string prefix, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        await foreach (var o in (await Store()).ListAsync(prefix, cancellationToken)) yield return o;
    }

    public async Task DeleteAsync(string key, CancellationToken cancellationToken = default) => await (await Store()).DeleteAsync(key, cancellationToken);
}

/// <summary>
/// Two local vaults behind one Vaulty, with real backups in PostgreSQL: a tenant, or one protected object of it, moves
/// from the first vault to the second while backups go on; the first vault lets go only with the second's receipt, and the
/// tenant verifies on the second vault afterwards.
/// </summary>
public sealed class VaultMoveTests(PostgresDatabase db) : IClassFixture<PostgresDatabase>
{
    private sealed class Rig : IAsyncDisposable
    {
        public required LocalVault A { get; init; }
        public required LocalVault B { get; init; }
        public required StorageClientFactory Factory { get; init; }
        public required StorageSettings Settings { get; init; }
        public required NpgsqlDataSource Api { get; init; }
        public required NpgsqlDataSource Worker { get; init; }
        public required NpgsqlDataSource Gc { get; init; }
        public required History History { get; init; }
        public required VaultPlacement WorkerPlacement { get; init; }

        public VaultSettings VaultA => Settings.AllVaults.Single(v => v.Address.Contains(A.Address, StringComparison.Ordinal));
        public VaultSettings VaultB => Settings.AllVaults.Single(v => v.Address.Contains(B.Address, StringComparison.Ordinal));

        private VaultPlacement Placement(NpgsqlDataSource dataSource) => new(dataSource, Factory, TimeProvider.System, NullLogger<VaultPlacement>.Instance);

        /// <summary>The portal (start, cancel, peering).</summary>
        public VaultMoves Portal => new(Api, Factory, Placement(Api), TimeProvider.System, NullLogger<VaultMoves>.Instance);

        /// <summary>The worker's vault watch (following).</summary>
        public VaultMoves Watch => new(Worker, Factory, WorkerPlacement, TimeProvider.System, NullLogger<VaultMoves>.Instance);

        /// <summary>Garbage collection (cleaning up).</summary>
        public VaultMoves Gc_ => new(Gc, Factory, Placement(Gc), TimeProvider.System, NullLogger<VaultMoves>.Instance);

        public VaultControl Control => new(Factory, Placement(Api));

        public IBackupStorage GcStorage => new S3BackupStorage(Factory, StorageRole.Gc, new VaultStores(Factory, Placement(Gc)));

        public MoveService Mover => B.Service<MoveService>();

        /// <summary>Steps the receiving vault until the move is no longer under way there.</summary>
        public async Task RunMoveAsync()
        {
            for (var i = 0; i < 30; i++)
            {
                if (await Mover.RunOnceAsync(CancellationToken.None) == 0) return;
            }
            throw new InvalidOperationException("The move did not end.");
        }

        public async ValueTask DisposeAsync()
        {
            await History.DisposeAsync();
            await A.DisposeAsync();
            await B.DisposeAsync();
            await Api.DisposeAsync();
            await Worker.DisposeAsync();
            await Gc.DisposeAsync();
        }
    }

    private async Task<Rig> StartAsync()
    {
        // A has the most room: new tenants go there.
        var a = await LocalVault.StartAsync(disk: new FakeDisk(1L << 40, 0.10));
        var b = await LocalVault.StartAsync(disk: new FakeDisk(1L << 40, 0.50));
        var api = VaultyDataSource.Create(db.Api);
        var secrets = new PostgresSecretStore(api, new SecretCipher(RandomNumberGenerator.GetBytes(32), "host-a"), TimeProvider.System, TimeSpan.Zero);
        var settings = new PlatformSettings(api);
        await using (var owner = new NpgsqlConnection(db.Admin))
        {
            await owner.ExecuteAsync("DELETE FROM vaulty.platform_settings WHERE key = @key; DELETE FROM vaulty.vault_placements;", new { key = StorageSettings.SettingKey });
        }
        var factory = new StorageClientFactory(settings, secrets, TimeProvider.System);
        var setup = new VaultSetup(settings, secrets, factory, TimeProvider.System, NullLogger<VaultSetup>.Instance);
        await setup.PairAsync(a.Address, PairingService.Open(a.Metadata, DateTimeOffset.UtcNow).Code, "user:test");
        var paired = await setup.PairAsync(b.Address, PairingService.Open(b.Metadata, DateTimeOffset.UtcNow).Code, "user:test");
        Assert.True(paired.Ready);
        var worker = VaultyDataSource.Create(db.Worker);
        var gc = VaultyDataSource.Create(db.Gc);
        var workerPlacement = new VaultPlacement(worker, factory, TimeProvider.System, NullLogger<VaultPlacement>.Instance);
        var storage = new S3BackupStorage(factory, StorageRole.Worker, new VaultStores(factory, workerPlacement));
        var view = new TenantStoreView(storage);
        var history = new History(db, new FakeTimeProvider(DateTimeOffset.UtcNow), view, storage) { RouteByObject = true };
        view.Tenant = history.Tenant;
        return new Rig
        {
            A = a, B = b, Factory = factory, Settings = paired, Api = api, Worker = worker, Gc = gc, History = history, WorkerPlacement = workerPlacement,
        };
    }

    /// <summary>Vaulty proposes the vaults to each other; the operators confirm the fingerprints on both consoles.</summary>
    private static async Task PeerAsync(Rig rig)
    {
        var before = Assert.Single(await rig.Portal.PeeringAsync());
        Assert.False(before.Ready);
        Assert.Equal(("unknown", "unknown"), (before.AToB, before.BToA));
        Assert.Equal(2, await rig.Portal.ProposePeersAsync(rig.History.Org, "user:test"));
        Assert.Equal(0, await rig.Portal.ProposePeersAsync(rig.History.Org, "user:test"));
        var proposed = Assert.Single(await rig.Portal.PeeringAsync());
        Assert.Equal(("proposed", "proposed"), (proposed.AToB, proposed.BToA));
        Assert.True(rig.A.Metadata.ConfirmPeer(rig.B.Service<PeerIdentity>().Thumbprint, DateTimeOffset.UtcNow));
        Assert.True(rig.B.Metadata.ConfirmPeer(rig.A.Service<PeerIdentity>().Thumbprint, DateTimeOffset.UtcNow));
        Assert.True(Assert.Single(await rig.Portal.PeeringAsync()).Ready);
    }

    private async Task<(string Status, string? Error)> MoveRowAsync(string id)
    {
        await using var owner = new NpgsqlConnection(db.Admin);
        return await owner.QuerySingleAsync<(string, string?)>("SELECT status, error FROM vaulty.vault_moves WHERE id = @id", new { id });
    }

    private static long TenantObjects(LocalVault vault, Guid tenant) => vault.Metadata.TenantTotals(tenant).Objects;

    [PostgresFact]
    public async Task A_tenant_moves_while_backups_go_on_the_first_vault_lets_go_only_after_the_receipt_and_the_tenant_verifies_on_the_second()
    {
        await using var rig = await StartAsync();
        var history = rig.History;
        var random = new Random(1210);
        await history.SeedAsync(objects: 2, random);
        var snapshots = new Dictionary<Guid, Guid>();
        foreach (var (objectId, retention) in history.Objects) snapshots[objectId] = await history.BackupAsync(objectId, retention, 0, random);
        Assert.True(rig.A.Metadata.KnowsTenant(history.Tenant));
        Assert.False(rig.B.Metadata.KnowsTenant(history.Tenant));
        var before = new Dictionary<Guid, Dictionary<string, string>>();
        foreach (var (objectId, snapshot) in snapshots) before[objectId] = await history.ReadAsync(objectId, snapshot);

        // Without trust between the vaults no move starts.
        var refused = await Assert.ThrowsAsync<InvalidOperationException>(() => rig.Portal.StartAsync(history.Org, history.Tenant, null, rig.VaultB.Id, "user:test"));
        Assert.Contains("does not trust", refused.Message, StringComparison.Ordinal);
        await PeerAsync(rig);

        var move = await rig.Portal.StartAsync(history.Org, history.Tenant, null, rig.VaultB.Id, "user:test");
        Assert.Equal(("moving", rig.VaultA.Id, rig.VaultB.Id), (move.Status, move.FromVault, move.ToVault));
        await Assert.ThrowsAsync<InvalidOperationException>(() => rig.Portal.StartAsync(history.Org, history.Tenant, null, rig.VaultB.Id, "user:test"));

        // While the second vault copies, backups go on on the first.
        Assert.Equal(1, await rig.Mover.RunOnceAsync(CancellationToken.None));
        var (first, firstRetention) = history.Objects[0];
        snapshots[first] = await history.BackupAsync(first, firstRetention, 1, random);
        before[first] = await history.ReadAsync(first, snapshots[first]);

        // Until the first vault took the receipt, nothing of the tenant can be removed there, not by garbage collection
        // after moves and not by a direct delete with Vaulty's own garbage-collection certificate.
        Assert.Equal(0, await rig.Gc_.CleanUpAsync());
        var gcStore = await rig.Factory.CreateVaultStoreAsync(rig.VaultA, VaultRoleNames.Gc);
        using (gcStore)
        {
            var key = rig.A.Metadata.ListObjects($"tenants/{history.Tenant:D}/packs/", null, 1).Single().Key;
            await Assert.ThrowsAsync<ObjectLockedException>(() => gcStore.DeleteAsync(key));
        }

        // The receiver caught up: the first vault freezes the tenant; a backup now waits (a transient refusal, nothing written).
        for (var i = 0; i < 5 && rig.A.Metadata.FindMove(move.Id)!.Status == Vaulty.Vault.MoveStatus.Copying; i++)
        {
            rig.Mover.CrashHook = point => point == "verified" ? throw new SimulatedMoveCrashException(point) : ValueTask.CompletedTask;
            try
            {
                await rig.Mover.RunOnceAsync(CancellationToken.None);
            }
            catch (SimulatedMoveCrashException)
            {
            }
        }
        Assert.Equal(Vaulty.Vault.MoveStatus.Frozen, rig.A.Metadata.FindMove(move.Id)!.Status);
        var objectsOnA = TenantObjects(rig.A, history.Tenant);
        await Assert.ThrowsAsync<VaultTenantMovingException>(() => history.BackupAsync(first, firstRetention, 2, random));
        Assert.Equal(objectsOnA, TenantObjects(rig.A, history.Tenant));

        // The move completes with the receipt.
        rig.Mover.CrashHook = null;
        await rig.RunMoveAsync();
        Assert.Equal(Vaulty.Vault.MoveStatus.Completed, rig.A.Metadata.FindMove(move.Id)!.Status);
        Assert.Equal(VaultTenantState.Moved, rig.A.Metadata.FindTenant(history.Tenant)!.State);

        // A backup before Vaulty followed: the first vault says the tenant moved, the placement follows (no critical alert),
        // and the next attempt writes to the second vault.
        var (second, secondRetention) = history.Objects[1];
        var follow = await Assert.ThrowsAsync<VaultPlacementException>(() => history.BackupAsync(second, secondRetention, 1, random));
        Assert.True(follow.Transient);
        var objectsOnB = TenantObjects(rig.B, history.Tenant);
        snapshots[second] = await history.BackupAsync(second, secondRetention, 1, random);
        before[second] = await history.ReadAsync(second, snapshots[second]);
        Assert.True(TenantObjects(rig.B, history.Tenant) > objectsOnB);
        await using (var owner = new NpgsqlConnection(db.Admin))
        {
            Assert.Equal((rig.VaultB.Id, "moved"), await owner.QuerySingleAsync<(Guid, string)>(
                "SELECT vault_id, reason FROM vaulty.vault_placements WHERE tenant_id = @tenant", new { tenant = history.Tenant }));
            Assert.Equal(0, await owner.ExecuteScalarAsync<int>(
                "SELECT count(*) FROM vaulty.alerts WHERE tenant_id = @tenant AND severity = 'critical' AND resolved_at IS NULL", new { tenant = history.Tenant }));
        }

        // The worker's watch records the move; garbage collection then removes the first vault's copy, all of it.
        Assert.Equal(1, await rig.Watch.FollowAsync());
        Assert.Equal("moved", (await MoveRowAsync(move.Id)).Status);
        Assert.True(await rig.Gc_.CleanUpAsync() > 0);
        Assert.Equal(0, TenantObjects(rig.A, history.Tenant));
        Assert.Equal(0, await rig.Gc_.CleanUpAsync());
        Assert.Equal("cleaned", (await MoveRowAsync(move.Id)).Status);

        // On the second vault the tenant verifies, and every snapshot reads back as it was written.
        var verification = await new VerificationService(history.Gc, rig.GcStorage, history.Keys(history.Gc), history.Clock,
            new VerificationOptions { WeeklyScrubFraction = 7, DrillItems = 100 }).RunAsync(history.Org, history.Tenant);
        Assert.Empty(verification.Failures);
        Assert.Equal(2, verification.SnapshotsChecked);
        Assert.True(verification.PacksScrubbed > 0 && verification.ItemsDrilled > 0);
        foreach (var (objectId, snapshot) in snapshots) Assert.Equal(before[objectId], await history.ReadAsync(objectId, snapshot));
    }

    [PostgresFact]
    public async Task One_protected_object_moves_and_the_split_tenant_backs_up_restores_holds_and_verifies_across_both_vaults()
    {
        await using var rig = await StartAsync();
        var history = rig.History;
        var random = new Random(1211);
        await history.SeedAsync(objects: 2, random);
        var snapshots = new Dictionary<Guid, Guid>();
        // Both mailboxes hold the same attachment: their first backups share a pack.
        foreach (var (objectId, retention) in history.Objects) snapshots[objectId] = await history.BackupAsync(objectId, retention, 0, random, sharedItem: true);
        await PeerAsync(rig);
        var (stays, staysRetention) = history.Objects[0];
        var (moves, movesRetention) = history.Objects[1];

        var move = await rig.Portal.StartAsync(history.Org, history.Tenant, moves, rig.VaultB.Id, "user:test");
        await rig.RunMoveAsync();
        Assert.Equal(1, await rig.Watch.FollowAsync());
        Assert.Equal("moved", (await MoveRowAsync(move.Id)).Status);
        Assert.True(rig.B.Metadata.FindTenant(history.Tenant)!.Partial);
        Assert.Equal(VaultTenantState.Admitted, rig.A.Metadata.FindTenant(history.Tenant)!.State);
        await using (var owner = new NpgsqlConnection(db.Admin))
        {
            Assert.Equal(rig.VaultA.Id, await owner.ExecuteScalarAsync<Guid>("SELECT vault_id FROM vaulty.vault_placements WHERE tenant_id = @t", new { t = history.Tenant }));
            Assert.Equal(rig.VaultB.Id, await owner.ExecuteScalarAsync<Guid>(
                "SELECT vault_id FROM vaulty.vault_object_placements WHERE protected_object_id = @moves", new { moves }));
            Assert.True(await owner.ExecuteScalarAsync<int>("SELECT count(*) FROM vaulty.vault_chunk_index WHERE tenant_id = @t", new { t = history.Tenant }) > 0);
        }

        // Each object backs up to its own vault.
        var (aBefore, bBefore) = (TenantObjects(rig.A, history.Tenant), TenantObjects(rig.B, history.Tenant));
        snapshots[moves] = await history.BackupAsync(moves, movesRetention, 1, random);
        Assert.Equal(aBefore, TenantObjects(rig.A, history.Tenant));
        Assert.True(TenantObjects(rig.B, history.Tenant) > bBefore);
        bBefore = TenantObjects(rig.B, history.Tenant);
        snapshots[stays] = await history.BackupAsync(stays, staysRetention, 1, random);
        Assert.True(TenantObjects(rig.A, history.Tenant) > aBefore);
        Assert.Equal(bBefore, TenantObjects(rig.B, history.Tenant));
        var before = new Dictionary<Guid, Dictionary<string, string>>();
        foreach (var (objectId, snapshot) in snapshots) before[objectId] = await history.ReadAsync(objectId, snapshot);

        // The first vault lets go of what only the moved object used; the shared pack stays there for the other mailbox.
        Assert.True(await rig.Gc_.CleanUpAsync() > 0);
        await using (var owner = new NpgsqlConnection(db.Admin))
        {
            Assert.True(await owner.ExecuteScalarAsync<int>("SELECT count(*) FROM vaulty.vault_moved_packs WHERE tenant_id = @t", new { t = history.Tenant }) > 0);
        }
        Assert.NotEmpty(rig.A.Metadata.ListObjects($"tenants/{history.Tenant:D}/snapshots/{stays:D}/", null, 100));
        Assert.DoesNotContain(rig.A.Metadata.ListObjects($"tenants/{history.Tenant:D}/snapshots/{moves:D}/", null, 100),
            o => !o.Key.EndsWith("LATEST", StringComparison.Ordinal));

        // Reading and verifying the whole tenant reads from both vaults; the stores of a split tenant merge them.
        foreach (var (objectId, snapshot) in snapshots) Assert.Equal(before[objectId], await history.ReadAsync(objectId, snapshot));
        var verification = await new VerificationService(history.Gc, rig.GcStorage, history.Keys(history.Gc), history.Clock,
            new VerificationOptions { WeeklyScrubFraction = 7, DrillItems = 100 }).RunAsync(history.Org, history.Tenant);
        Assert.Empty(verification.Failures);
        Assert.Equal(2, verification.SnapshotsChecked);
        Assert.IsType<TenantVaultsStore>(await history.Storage.TenantStoreAsync(history.Tenant));

        // A legal hold on the tenant goes to both vaults; one on the moved object only to its vault.
        await rig.Control.SetLegalHoldAsync(history.Tenant, null, true);
        Assert.Contains(rig.A.Metadata.ListLegalHolds(), h => h.Tenant == history.Tenant && h.ProtectedObject is null);
        Assert.Contains(rig.B.Metadata.ListLegalHolds(), h => h.Tenant == history.Tenant && h.ProtectedObject is null);
        await rig.Control.SetLegalHoldAsync(history.Tenant, moves, true);
        Assert.Contains(rig.B.Metadata.ListLegalHolds(), h => h.ProtectedObject == moves);
        Assert.DoesNotContain(rig.A.Metadata.ListLegalHolds(), h => h.ProtectedObject == moves);

        // A split tenant does not move as a whole, and the moved object does not move again (yet).
        await Assert.ThrowsAsync<InvalidOperationException>(() => rig.Portal.StartAsync(history.Org, history.Tenant, null, rig.VaultB.Id, "user:test"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => rig.Portal.StartAsync(history.Org, history.Tenant, moves, rig.VaultA.Id, "user:test"));
    }
}
