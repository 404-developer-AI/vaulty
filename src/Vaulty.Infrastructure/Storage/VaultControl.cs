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

    /// <summary>Cancels a pending release on the tenant's vault; null when it is no longer pending.</summary>
    Task<ReleaseDto?> CancelReleaseAsync(Guid tenantId, long releaseId, CancellationToken cancellationToken = default);

    /// <summary>The releases of a tenant on its vault, pending and closed.</summary>
    Task<IReadOnlyList<ReleaseDto>> ReleasesAsync(Guid tenantId, CancellationToken cancellationToken = default);

    Task SetLegalHoldAsync(Guid tenantId, Guid? protectedObjectId, bool hold, CancellationToken cancellationToken = default);

    /// <summary>Crypto-shredding of a released tenant on its vault; null when done, else the vault's reason.</summary>
    Task<ShredRefusalDto?> ShredAsync(Guid tenantId, CancellationToken cancellationToken = default);
}

public sealed class VaultControl(StorageClientFactory factory, VaultPlacement placement) : IVaultControl
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    public async Task<bool> IsVaultAsync(CancellationToken cancellationToken = default) =>
        (await factory.SettingsAsync(cancellationToken).ConfigureAwait(false))?.IsVault == true;

    public async Task<TimeSpan> ReleaseWaitAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        // A tenant no vault holds yet is placed at its first backup; until then the waiting period of any vault applies.
        var vault = await placement.VaultOfAsync(tenantId, place: false, cancellationToken).ConfigureAwait(false) ?? await FirstAsync(cancellationToken).ConfigureAwait(false);
        return await WithAsync(vault, tenantId, VaultRoleNames.Reader, async api => TimeSpan.FromDays((await api.StatusAsync(cancellationToken).ConfigureAwait(false)).ReleaseWaitDays),
            cancellationToken).ConfigureAwait(false);
    }

    public async Task<ReleaseDto> RequestReleaseAsync(Guid tenantId, Guid? protectedObjectId, CancellationToken cancellationToken = default)
    {
        // Releasing a tenant that no vault holds yet places it first: the release then follows the same path as any other.
        var vault = await placement.VaultOfAsync(tenantId, place: true, cancellationToken).ConfigureAwait(false)
                    ?? throw new VaultPlacementException($"Tenant {tenantId} has no vault.");
        return await WithAsync(vault, tenantId, VaultRoleNames.Admin, api => api.RequestReleaseAsync(tenantId, protectedObjectId, cancellationToken), cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task<ReleaseDto?> CancelReleaseAsync(Guid tenantId, long releaseId, CancellationToken cancellationToken = default)
    {
        if (await placement.VaultOfAsync(tenantId, place: false, cancellationToken).ConfigureAwait(false) is not { } vault) return null;
        return await WithAsync(vault, tenantId, VaultRoleNames.Admin, api => api.CancelReleaseAsync(releaseId, cancellationToken), cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<ReleaseDto>> ReleasesAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        if (await placement.VaultOfAsync(tenantId, place: false, cancellationToken).ConfigureAwait(false) is not { } vault) return [];
        var all = await WithAsync(vault, tenantId, VaultRoleNames.Reader, api => api.ReleasesAsync(cancellationToken), cancellationToken).ConfigureAwait(false);
        return all.Where(r => r.TenantId == tenantId).ToList();
    }

    public async Task SetLegalHoldAsync(Guid tenantId, Guid? protectedObjectId, bool hold, CancellationToken cancellationToken = default)
    {
        // A hold on a tenant that no vault holds yet places it, so the hold is on the vault before its first backup.
        var vault = await placement.VaultOfAsync(tenantId, place: hold, cancellationToken).ConfigureAwait(false);
        if (vault is null) return;
        await WithAsync(vault, tenantId, VaultRoleNames.Admin, async api =>
        {
            await api.SetLegalHoldAsync(tenantId, protectedObjectId, hold, cancellationToken).ConfigureAwait(false);
            return true;
        }, cancellationToken).ConfigureAwait(false);
    }

    public async Task<ShredRefusalDto?> ShredAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        // No vault holds the tenant: there is nothing of it on any vault to shred.
        if (await placement.VaultOfAsync(tenantId, place: false, cancellationToken).ConfigureAwait(false) is not { } vault) return null;
        return await WithAsync(vault, tenantId, VaultRoleNames.Gc, api => api.ShredAsync(tenantId, cancellationToken), cancellationToken).ConfigureAwait(false);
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
        catch (VaultTenantUnknownException)
        {
            await placement.ReportRefusalAsync(tenantId, vault, role, CancellationToken.None).ConfigureAwait(false);
            throw;
        }
    }
}
