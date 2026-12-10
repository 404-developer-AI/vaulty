using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using Dapper;
using Npgsql;
using Vaulty.Core.Abstractions;
using Vaulty.Core.Crypto;
using Vaulty.Core.Domain;
using Vaulty.Infrastructure.Database;
using Vaulty.Infrastructure.Keys;
using Vaulty.Infrastructure.Secrets;
using Vaulty.Infrastructure.Storage;
using Vaulty.Repository.Format;

namespace Vaulty.Infrastructure.Backup;

/// <summary>The object store the workers write to (the worker identity on the backup bucket).</summary>
public interface IBackupStorage
{
    Task<IObjectStore> WorkerStoreAsync(CancellationToken cancellationToken = default);

    /// <summary>True when the connection test of the storage account passed (required before any backup is planned).</summary>
    Task<bool> ReadyAsync(CancellationToken cancellationToken = default);

    /// <summary>True for immutable storage (Object Lock); false when the organization chose deletable storage.</summary>
    Task<bool> ObjectLockAsync(CancellationToken cancellationToken = default) => Task.FromResult(true);

    /// <summary>
    /// The store to read with. The same as <see cref="WorkerStoreAsync"/>, except for garbage collection on a vault, where
    /// the garbage-collection certificate may only list and delete: there it reads with the reader certificate.
    /// </summary>
    Task<IObjectStore> ReadStoreAsync(CancellationToken cancellationToken = default) => WorkerStoreAsync(cancellationToken);

    /// <summary>
    /// The store of one tenant's backup data. With vaults that is the tenant's own vault; the workers place a tenant that no
    /// vault holds yet at its first write, the other identities see such a tenant as empty. Other storage has one store.
    /// </summary>
    Task<IObjectStore> TenantStoreAsync(Guid tenantId, CancellationToken cancellationToken = default) => WorkerStoreAsync(cancellationToken);

    /// <summary>Like <see cref="ReadStoreAsync"/>, for one tenant (see <see cref="TenantStoreAsync"/>).</summary>
    Task<IObjectStore> TenantReadStoreAsync(Guid tenantId, CancellationToken cancellationToken = default) => ReadStoreAsync(cancellationToken);

    /// <summary>
    /// The store a backup of one protected object writes to: with vaults, the vault of that object (it may have moved to
    /// another vault than its tenant's). Otherwise the same as <see cref="TenantStoreAsync"/>.
    /// </summary>
    Task<IObjectStore> ObjectStoreAsync(Guid tenantId, Guid protectedObjectId, CancellationToken cancellationToken = default) =>
        TenantStoreAsync(tenantId, cancellationToken);

    /// <summary>
    /// The vault of a protected object when that is not its tenant's own vault (its chunk index is kept per vault); null
    /// when it lives with its tenant.
    /// </summary>
    Task<Guid?> SplitVaultAsync(Guid tenantId, Guid protectedObjectId, CancellationToken cancellationToken = default) => Task.FromResult<Guid?>(null);
}

/// <summary>
/// The stores of the paired vaults, one per vault and vault role, each reporting a refusal for an unknown tenant to the
/// placement. Shared by the backup storage of every identity.
/// </summary>
public sealed class VaultStores(StorageClientFactory factory, VaultPlacement placement)
{
    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly Dictionary<(Guid Vault, string Role, string Thumbprint), PlacementGuardedStore> _stores = [];

    public VaultPlacement Placement => placement;

    /// <summary>
    /// The store of a tenant's vault as one vault role. <paramref name="place"/>: place a tenant no vault holds yet (workers
    /// only); otherwise such a tenant gets an empty store.
    /// </summary>
    public async Task<IObjectStore> ForTenantAsync(Guid tenantId, string vaultRole, bool place, CancellationToken cancellationToken, Guid? protectedObjectId = null)
    {
        var layout = await placement.LayoutAsync(tenantId, place, cancellationToken).ConfigureAwait(false);
        if (layout is null) return EmptyTenantStore.Instance;
        // A protected object that moved to another vault: its backups write there, and only there.
        if (protectedObjectId is { } o && layout.Objects.TryGetValue(o, out var own)) return await ForVaultAsync(own, vaultRole, cancellationToken).ConfigureAwait(false);
        if (!layout.Split) return await ForVaultAsync(layout.Vault, vaultRole, cancellationToken).ConfigureAwait(false);
        var stores = new Dictionary<Guid, IObjectStore>();
        foreach (var holder in layout.Holders) stores[holder.Id] = await ForVaultAsync(holder, vaultRole, cancellationToken).ConfigureAwait(false);
        return new TenantVaultsStore(layout, stores);
    }

    /// <summary>The vault of a protected object when it is not its tenant's own; null when it lives with its tenant.</summary>
    public async Task<Guid?> SplitVaultAsync(Guid tenantId, Guid protectedObjectId, CancellationToken cancellationToken)
    {
        var layout = await placement.LayoutAsync(tenantId, place: false, cancellationToken).ConfigureAwait(false);
        return layout is not null && layout.Objects.TryGetValue(protectedObjectId, out var vault) ? vault.Id : null;
    }

    public async Task<IObjectStore> ForVaultAsync(VaultSettings vault, string vaultRole, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(vault);
        var key = (vault.Id, vaultRole, vault.Certificates.TryGetValue(vaultRole, out var t) ? t : "");
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_stores.TryGetValue(key, out var store)) return store;
            store = new PlacementGuardedStore(await factory.CreateVaultStoreAsync(vault, vaultRole, cancellationToken).ConfigureAwait(false), vault, placement);
            _stores[key] = store;
            return store;
        }
        finally
        {
            _lock.Release();
        }
    }
}

/// <summary>The backup bucket through one storage identity: the worker identity by default, the garbage-collection identity in the gc service.</summary>
public sealed class S3BackupStorage(StorageClientFactory factory, StorageRole role = StorageRole.Worker, VaultStores? vaults = null) : IBackupStorage
{
    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly Dictionary<StorageRole, (string AccessKeyId, IObjectStore Store)> _cached = [];

    public Task<IObjectStore> WorkerStoreAsync(CancellationToken cancellationToken = default) => StoreAsync(role, cancellationToken);

    public async Task<IObjectStore> ReadStoreAsync(CancellationToken cancellationToken = default)
    {
        var settings = await factory.SettingsAsync(cancellationToken).ConfigureAwait(false);
        return await StoreAsync(settings is { IsVault: true } && role == StorageRole.Gc ? StorageRole.Api : role, cancellationToken).ConfigureAwait(false);
    }

    public async Task<IObjectStore> TenantStoreAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        var settings = await factory.SettingsAsync(cancellationToken).ConfigureAwait(false);
        if (settings is not { IsVault: true }) return await WorkerStoreAsync(cancellationToken).ConfigureAwait(false);
        return await Vaults().ForTenantAsync(tenantId, VaultSettings.RoleOf(role), place: role == StorageRole.Worker, cancellationToken).ConfigureAwait(false);
    }

    public async Task<IObjectStore> ObjectStoreAsync(Guid tenantId, Guid protectedObjectId, CancellationToken cancellationToken = default)
    {
        var settings = await factory.SettingsAsync(cancellationToken).ConfigureAwait(false);
        if (settings is not { IsVault: true }) return await WorkerStoreAsync(cancellationToken).ConfigureAwait(false);
        return await Vaults().ForTenantAsync(tenantId, VaultSettings.RoleOf(role), place: role == StorageRole.Worker, cancellationToken, protectedObjectId)
            .ConfigureAwait(false);
    }

    public async Task<Guid?> SplitVaultAsync(Guid tenantId, Guid protectedObjectId, CancellationToken cancellationToken = default)
    {
        var settings = await factory.SettingsAsync(cancellationToken).ConfigureAwait(false);
        if (settings is not { IsVault: true }) return null;
        return await Vaults().SplitVaultAsync(tenantId, protectedObjectId, cancellationToken).ConfigureAwait(false);
    }

    public async Task<IObjectStore> TenantReadStoreAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        var settings = await factory.SettingsAsync(cancellationToken).ConfigureAwait(false);
        if (settings is not { IsVault: true }) return await ReadStoreAsync(cancellationToken).ConfigureAwait(false);
        // Garbage collection may only list and delete on a vault: it reads with the reader certificate.
        var readRole = role == StorageRole.Gc ? StorageRole.Api : role;
        return await Vaults().ForTenantAsync(tenantId, VaultSettings.RoleOf(readRole), place: false, cancellationToken).ConfigureAwait(false);
    }

    private VaultStores Vaults() => vaults ?? throw new InvalidOperationException("The storage is a vault, but this service was set up without vault placement.");

    private async Task<IObjectStore> StoreAsync(StorageRole storeRole, CancellationToken cancellationToken)
    {
        var settings = await factory.SettingsAsync(cancellationToken).ConfigureAwait(false)
                       ?? throw new InvalidOperationException("Object storage is not configured.");
        if (settings.IsVault)
        {
            throw new InvalidOperationException("With vaults every tenant has its own vault; this call needs the tenant (TenantStoreAsync).");
        }
        var keyId = settings.Identities[storeRole].AccessKeyId;
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_cached.TryGetValue(storeRole, out var c) && c.AccessKeyId == keyId) return c.Store;
            var store = await factory.CreateAsync(storeRole, cancellationToken: cancellationToken).ConfigureAwait(false);
            _cached[storeRole] = (keyId, store);
            return store;
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<bool> ReadyAsync(CancellationToken cancellationToken = default) =>
        (await factory.SettingsAsync(cancellationToken).ConfigureAwait(false))?.Ready == true;

    public async Task<bool> ObjectLockAsync(CancellationToken cancellationToken = default) =>
        (await factory.SettingsAsync(cancellationToken).ConfigureAwait(false)) is not { IsVault: false, ObjectLock: false };
}

/// <summary>
/// Unwrapped tenant keys for the workers, kept for a few minutes. Creates a tenant's first data key at its first backup
/// (wrapped in the database and as an immutable key file in object storage).
/// </summary>
public sealed class TenantKeyProvider(NpgsqlDataSource dataSource, IMasterKeySource masterKey, IBackupStorage storage, TimeProvider clock)
{
    private static readonly TimeSpan CacheDuration = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan KeyFileLock = TimeSpan.FromDays(3650);
    private readonly ConcurrentDictionary<Guid, (DateTimeOffset At, byte[][] Keys, int[] Versions, HashSet<Guid> Shredded)> _cache = new();

    public async Task<RepositoryKeys> GetAsync(Guid organizationId, Guid tenantId, CancellationToken cancellationToken = default)
    {
        if (!_cache.TryGetValue(tenantId, out var cached) || clock.GetUtcNow() - cached.At > CacheDuration)
        {
            var key = masterKey.ReadMasterKey();
            try
            {
                using var wrapper = new SoftwareKeyWrapper(key, masterKey.Version);
                var service = new TenantKeyService(wrapper, await storage.TenantStoreAsync(tenantId, cancellationToken).ConfigureAwait(false), clock);
                await using (var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false))
                {
                    var (exists, destroyed) = await session.Connection.QuerySingleAsync<(bool, bool)>(new CommandDefinition(
                        """
                        SELECT EXISTS (SELECT 1 FROM vaulty.tenant_keys WHERE tenant_id = @tenantId),
                               EXISTS (SELECT 1 FROM vaulty.tenants WHERE id = @tenantId AND keys_shredded_at IS NOT NULL)
                        """, new { tenantId }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
                    // A shredded tenant never gets a key again: nothing of it can be read or written any more.
                    if (destroyed) throw new InvalidOperationException("The keys of this tenant were destroyed; its backup data can no longer be read.");
                    if (!exists)
                    {
                        await service.CreateAsync(session, tenantId, clock.GetUtcNow() + KeyFileLock, cancellationToken).ConfigureAwait(false);
                        await session.CommitAsync(cancellationToken).ConfigureAwait(false);
                    }
                }
                await using var read = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
                using var loaded = await service.LoadAsync(read, tenantId, cancellationToken).ConfigureAwait(false);
                var versions = Enumerable.Range(1, loaded.CurrentVersion).ToArray();
                var shredded = (await read.Connection.QueryAsync<Guid>(new CommandDefinition(
                    "SELECT protected_object_id FROM vaulty.key_tombstones WHERE tenant_id = @tenantId AND confirmed_by IS NOT NULL", new { tenantId },
                    read.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false)).ToHashSet();
                cached = (clock.GetUtcNow(), versions.Select(v => loaded.DataKey(v).ToArray()).ToArray(), versions, shredded);
                _cache[tenantId] = cached;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }
        return new RepositoryKeys(tenantId, cached.Versions.Zip(cached.Keys).ToDictionary(p => p.First, p => p.Second), cached.Shredded.Contains);
    }

    /// <summary>Drops a tenant's unwrapped keys from memory (after shredding).</summary>
    public void Forget(Guid tenantId)
    {
        if (_cache.TryRemove(tenantId, out var cached))
        {
            foreach (var key in cached.Keys) CryptographicOperations.ZeroMemory(key);
        }
    }
}

public sealed record EffectivePolicy(int FrequencyMinutes, int RetentionDays, IReadOnlySet<string> ExcludedFolders, bool LegalHold)
{
    /// <summary>Object Lock lasts the retention plus 30 days of margin; a legal hold keeps data for at least ten years.</summary>
    public DateTimeOffset LockUntil(DateTimeOffset now) => now.AddDays((LegalHold ? Math.Max(RetentionDays, 3650) : RetentionDays) + 30);
}

/// <summary>The policy that applies to a protected object: its own, else its tenant's, else the defaults.</summary>
public static class PolicyResolver
{
    public static async Task<EffectivePolicy> ForObjectAsync(NpgsqlDataSource dataSource, Guid organizationId, Guid tenantId, Guid objectId,
        CancellationToken cancellationToken = default)
    {
        await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
        var row = await session.Connection.QuerySingleOrDefaultAsync<(int Frequency, int Retention, string Exclusions)?>(new CommandDefinition(
            """
            SELECT frequency_minutes, retention_days, exclusions::text FROM vaulty.policies
             WHERE tenant_id = @tenantId AND (protected_object_id = @objectId OR protected_object_id IS NULL)
             ORDER BY protected_object_id NULLS LAST LIMIT 1
            """, new { tenantId, objectId }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
        var hold = await session.Connection.ExecuteScalarAsync<bool>(new CommandDefinition(
            "SELECT o.legal_hold OR t.legal_hold FROM vaulty.protected_objects o JOIN vaulty.tenants t ON t.id = o.tenant_id WHERE o.id = @objectId",
            new { objectId }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
        var excluded = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (row is { } r)
        {
            using var doc = JsonDocument.Parse(r.Exclusions);
            if (doc.RootElement.TryGetProperty("folders", out var folders) && folders.ValueKind == JsonValueKind.Array)
            {
                foreach (var f in folders.EnumerateArray()) if (f.GetString() is { } name) excluded.Add(name);
            }
            return new EffectivePolicy(r.Frequency, Math.Max(r.Retention, Policy.MinimumRetentionDays), excluded, hold);
        }
        return new EffectivePolicy(Policy.DefaultFrequencyMinutes, Policy.MinimumRetentionDays, excluded, hold);
    }
}
