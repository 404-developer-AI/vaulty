using System.Runtime.CompilerServices;
using Vaulty.Core.Abstractions;

namespace Vaulty.Infrastructure.Storage;

/// <summary>
/// The store of a tenant split over several vaults (protected objects moved to another vault). Reads find an object on
/// whichever vault holds it, starting with the tenant's own; listings merge every vault; a claim goes to the vault of its
/// protected object; key files are written to every vault (each needs them to decrypt what it holds); other writes go to
/// the tenant's own vault (a backup of a moved object writes through that object's store, not this one); removing an
/// object removes it wherever it is.
/// </summary>
public sealed class TenantVaultsStore(TenantLayout layout, IReadOnlyDictionary<Guid, IObjectStore> stores) : IObjectStore, IRetentionClaims
{
    public TenantLayout Layout => layout;

    private IObjectStore Own => stores[layout.Vault.Id];

    private IEnumerable<IObjectStore> All => layout.Holders.Select(h => stores[h.Id]);

    public async Task<ObjectInfo> PutAsync(string key, Stream content, ObjectPutOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(content);
        if (!IsKeyFile(key)) return await Own.PutAsync(key, content, options, cancellationToken).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        await content.CopyToAsync(buffer, cancellationToken).ConfigureAwait(false);
        ObjectInfo? first = null;
        foreach (var store in All)
        {
            buffer.Position = 0;
            var info = await store.PutAsync(key, buffer, options, cancellationToken).ConfigureAwait(false);
            first ??= info;
        }
        return first!;
    }

    public async Task<Stream> GetAsync(string key, ByteRange? range = null, CancellationToken cancellationToken = default)
    {
        ObjectNotFoundException? missing = null;
        foreach (var store in All)
        {
            try
            {
                return await store.GetAsync(key, range, cancellationToken).ConfigureAwait(false);
            }
            catch (ObjectNotFoundException ex)
            {
                missing ??= ex;
            }
        }
        throw missing ?? new ObjectNotFoundException(key);
    }

    public async Task<ObjectInfo?> HeadAsync(string key, CancellationToken cancellationToken = default)
    {
        foreach (var store in All)
        {
            if (await store.HeadAsync(key, cancellationToken).ConfigureAwait(false) is { } info) return info;
        }
        return null;
    }

    public async IAsyncEnumerable<ObjectInfo> ListAsync(string prefix, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        // Each vault lists in key order; the merge keeps that order and names a key held twice (a shared pack) once.
        var merged = new SortedDictionary<string, ObjectInfo>(StringComparer.Ordinal);
        foreach (var store in All)
        {
            await foreach (var info in store.ListAsync(prefix, cancellationToken).ConfigureAwait(false)) merged.TryAdd(info.Key, info);
        }
        foreach (var info in merged.Values) yield return info;
    }

    public async Task DeleteAsync(string key, CancellationToken cancellationToken = default)
    {
        foreach (var store in All)
        {
            try
            {
                await store.DeleteAsync(key, cancellationToken).ConfigureAwait(false);
            }
            catch (ObjectNotFoundException)
            {
            }
        }
    }

    public Task ClaimSnapshotAsync(Guid tenantId, Guid protectedObjectId, Guid snapshotId, DateTimeOffset retainUntil, IReadOnlyCollection<string> keys,
        CancellationToken cancellationToken = default) =>
        stores[layout.VaultOf(protectedObjectId).Id] is IRetentionClaims claims
            ? claims.ClaimSnapshotAsync(tenantId, protectedObjectId, snapshotId, retainUntil, keys, cancellationToken)
            : throw new InvalidOperationException("The vault store takes no claims.");

    /// <summary>The tenant's key files (wrapped data keys): every vault that holds part of the tenant needs them.</summary>
    public static bool IsKeyFile(string key) => key.Contains("/keys/", StringComparison.Ordinal);
}
