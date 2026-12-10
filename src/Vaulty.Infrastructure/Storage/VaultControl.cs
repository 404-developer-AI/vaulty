using Vaulty.Vault;

namespace Vaulty.Infrastructure.Storage;

/// <summary>
/// The release, legal hold and shredding calls Vaulty makes to the vault of a tenant, each with the certificate of the role
/// the vault allows for it: releases and holds with the administration certificate, the list of releases and the waiting
/// period with the reader certificate, shredding with the garbage-collection certificate.
/// </summary>
public interface IVaultControl
{
    /// <summary>True when the storage of this installation is paired vaults.</summary>
    Task<bool> IsVaultAsync(CancellationToken cancellationToken = default);

    /// <summary>The waiting period for releases on the tenant's vault (set on its console only).</summary>
    Task<TimeSpan> ReleaseWaitAsync(Guid tenantId, CancellationToken cancellationToken = default);

    /// <summary>Starts (or finds) the release of a whole protected object, or of the whole tenant when <paramref name="protectedObjectId"/> is null.</summary>
    Task<ReleaseDto> RequestReleaseAsync(Guid tenantId, Guid? protectedObjectId, CancellationToken cancellationToken = default);

    /// <summary>
    /// Cancels a pending release on the vault that holds it (the vault of <paramref name="protectedObjectId"/> for the release
    /// of a protected object); null when it is no longer pending.
    /// </summary>
    Task<ReleaseDto?> CancelReleaseAsync(Guid tenantId, long releaseId, CancellationToken cancellationToken = default, Guid? protectedObjectId = null);

    /// <summary>
    /// The releases of a tenant, pending and closed: on its own vault, and for a split tenant also those of the protected
    /// objects on the other vaults (match a release by id and protected object).
    /// </summary>
    Task<IReadOnlyList<ReleaseDto>> ReleasesAsync(Guid tenantId, CancellationToken cancellationToken = default);

    Task SetLegalHoldAsync(Guid tenantId, Guid? protectedObjectId, bool hold, CancellationToken cancellationToken = default);

    /// <summary>Crypto-shredding of a released tenant on its vault; null when done, else the vault's reason.</summary>
    Task<ShredRefusalDto?> ShredAsync(Guid tenantId, CancellationToken cancellationToken = default);
}

/// <summary>
/// The calls on the vaults of a tenant. A tenant split over several vaults is released, held and shredded on every vault
/// that holds part of it; a release or hold of one protected object goes to the vault of that object.
/// </summary>
public sealed class VaultControl(StorageClientFactory factory, VaultPlacement placement) : IVaultControl
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    public async Task<bool> IsVaultAsync(CancellationToken cancellationToken = default) =>
        (await factory.SettingsAsync(cancellationToken).ConfigureAwait(false))?.IsVault == true;

    public async Task<TimeSpan> ReleaseWaitAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        // A tenant no vault holds yet is placed at its first backup; until then the waiting period of any vault applies.
        // A split tenant waits for the longest period of its vaults.
        var layout = await placement.LayoutAsync(tenantId, place: false, cancellationToken).ConfigureAwait(false);
        var vaults = layout?.Holders ?? [await FirstAsync(cancellationToken).ConfigureAwait(false)];
        var longest = TimeSpan.Zero;
        foreach (var vault in vaults)
        {
            var wait = await WithAsync(vault, tenantId, VaultRoleNames.Reader,
                async api => TimeSpan.FromDays((await api.StatusAsync(cancellationToken).ConfigureAwait(false)).ReleaseWaitDays), cancellationToken).ConfigureAwait(false);
            if (wait > longest) longest = wait;
        }
        return longest;
    }

    public async Task<ReleaseDto> RequestReleaseAsync(Guid tenantId, Guid? protectedObjectId, CancellationToken cancellationToken = default)
    {
        // Releasing a tenant that no vault holds yet places it first: the release then follows the same path as any other.
        var layout = await placement.LayoutAsync(tenantId, place: true, cancellationToken).ConfigureAwait(false)
                     ?? throw new VaultPlacementException($"Tenant {tenantId} has no vault.");
        if (protectedObjectId is { } o)
        {
            return await WithAsync(layout.VaultOf(o), tenantId, VaultRoleNames.Admin, api => api.RequestReleaseAsync(tenantId, o, cancellationToken), cancellationToken)
                .ConfigureAwait(false);
        }
        // The whole tenant: on the other vaults first, the tenant's own vault last; its release is the one Vaulty follows.
        foreach (var other in layout.Holders.Skip(1))
        {
            await WithAsync(other, tenantId, VaultRoleNames.Admin, api => api.RequestReleaseAsync(tenantId, null, cancellationToken), cancellationToken).ConfigureAwait(false);
        }
        return await WithAsync(layout.Vault, tenantId, VaultRoleNames.Admin, api => api.RequestReleaseAsync(tenantId, null, cancellationToken), cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task<ReleaseDto?> CancelReleaseAsync(Guid tenantId, long releaseId, CancellationToken cancellationToken = default, Guid? protectedObjectId = null)
    {
        if (await placement.LayoutAsync(tenantId, place: false, cancellationToken).ConfigureAwait(false) is not { } layout) return null;
        var vault = protectedObjectId is { } o ? layout.VaultOf(o) : layout.Vault;
        var cancelled = await WithAsync(vault, tenantId, VaultRoleNames.Admin, api => api.CancelReleaseAsync(releaseId, cancellationToken), cancellationToken)
            .ConfigureAwait(false);
        if (protectedObjectId is null && cancelled is { Kind: "tenant" })
        {
            // The release of the whole tenant was asked on every vault of it: it is withdrawn on every vault.
            foreach (var other in layout.Holders.Skip(1))
            {
                await WithAsync(other, tenantId, VaultRoleNames.Admin, async api =>
                {
                    foreach (var r in (await api.ReleasesAsync(cancellationToken).ConfigureAwait(false))
                             .Where(r => r.TenantId == tenantId && r.Kind == "tenant" && r.Status == "pending"))
                    {
                        await api.CancelReleaseAsync(r.Id, cancellationToken).ConfigureAwait(false);
                    }
                    return true;
                }, cancellationToken).ConfigureAwait(false);
            }
        }
        return cancelled;
    }

    public async Task<IReadOnlyList<ReleaseDto>> ReleasesAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        if (await placement.LayoutAsync(tenantId, place: false, cancellationToken).ConfigureAwait(false) is not { } layout) return [];
        var result = new List<ReleaseDto>();
        foreach (var vault in layout.Holders)
        {
            var own = vault.Id == layout.Vault.Id;
            var all = await WithAsync(vault, tenantId, VaultRoleNames.Reader, api => api.ReleasesAsync(cancellationToken), cancellationToken).ConfigureAwait(false);
            // From another vault only the releases of the protected objects that live there.
            result.AddRange(all.Where(r => r.TenantId == tenantId
                                           && (own ? r.ProtectedObjectId is not { } p || layout.VaultOf(p).Id == vault.Id
                                               : r.ProtectedObjectId is { } q && layout.VaultOf(q).Id == vault.Id)));
        }
        return result;
    }

    public async Task SetLegalHoldAsync(Guid tenantId, Guid? protectedObjectId, bool hold, CancellationToken cancellationToken = default)
    {
        // A hold on a tenant that no vault holds yet places it, so the hold is on the vault before its first backup.
        var layout = await placement.LayoutAsync(tenantId, place: hold, cancellationToken).ConfigureAwait(false);
        if (layout is null) return;
        var vaults = protectedObjectId is { } o ? [layout.VaultOf(o)] : layout.Holders;
        foreach (var vault in vaults)
        {
            await WithAsync(vault, tenantId, VaultRoleNames.Admin, async api =>
            {
                await api.SetLegalHoldAsync(tenantId, protectedObjectId, hold, cancellationToken).ConfigureAwait(false);
                return true;
            }, cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task<ShredRefusalDto?> ShredAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        // No vault holds the tenant: there is nothing of it on any vault to shred. A split tenant is shredded on every vault;
        // the first refusal is the answer, and the next run asks again (shredding twice changes nothing).
        if (await placement.LayoutAsync(tenantId, place: false, cancellationToken).ConfigureAwait(false) is not { } layout) return null;
        ShredRefusalDto? refusal = null;
        foreach (var vault in layout.Holders)
        {
            refusal ??= await WithAsync(vault, tenantId, VaultRoleNames.Gc, api => api.ShredAsync(tenantId, cancellationToken), cancellationToken).ConfigureAwait(false);
        }
        return refusal;
    }

    private async Task<VaultSettings> FirstAsync(CancellationToken cancellationToken)
    {
        var settings = await factory.SettingsAsync(cancellationToken).ConfigureAwait(false);
        if (settings is not { IsVault: true }) throw new InvalidOperationException("The storage of this installation is not a vault.");
        return settings.AllVaults[0];
    }

    private async Task<T> WithAsync<T>(VaultSettings vault, Guid tenantId, string role, Func<VaultApi, Task<T>> action, CancellationToken cancellationToken)
    {
        var connection = await factory.VaultConnectionAsync(vault, role, cancellationToken).ConfigureAwait(false);
        using var certificate = connection.ClientCertificate;
        using var http = connection.CreateHttpClient(Timeout);
        try
        {
            return await action(new VaultApi(http)).ConfigureAwait(false);
        }
        catch (VaultTenantUnknownException ex) when (ex.Moved)
        {
            await placement.FollowMoveAsync(tenantId, vault, role, CancellationToken.None).ConfigureAwait(false);
            throw new VaultPlacementException(ex.Message + " The placement follows the move; try again.", transient: true);
        }
        catch (VaultTenantUnknownException)
        {
            await placement.ReportRefusalAsync(tenantId, vault, role, CancellationToken.None).ConfigureAwait(false);
            throw;
        }
    }
}
