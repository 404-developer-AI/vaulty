using Vaulty.Vault;

namespace Vaulty.Infrastructure.Storage;

/// <summary>
/// The release, legal hold and shredding calls Vaulty makes to a paired vault, each with the certificate of the role the
/// vault allows for it: releases and holds with the administration certificate, the list of releases and the waiting
/// period with the reader certificate, shredding with the garbage-collection certificate.
/// </summary>
public interface IVaultControl
{
    /// <summary>True when the storage of this installation is a paired vault.</summary>
    Task<bool> IsVaultAsync(CancellationToken cancellationToken = default);

    /// <summary>The vault's waiting period for releases (set on its console only).</summary>
    Task<TimeSpan> ReleaseWaitAsync(CancellationToken cancellationToken = default);

    /// <summary>Starts (or finds) the release of a whole protected object, or of the whole tenant when <paramref name="protectedObjectId"/> is null.</summary>
    Task<ReleaseDto> RequestReleaseAsync(Guid tenantId, Guid? protectedObjectId, CancellationToken cancellationToken = default);

    /// <summary>Cancels a pending release; null when it is no longer pending.</summary>
    Task<ReleaseDto?> CancelReleaseAsync(long releaseId, CancellationToken cancellationToken = default);

    Task<IReadOnlyList<ReleaseDto>> ReleasesAsync(CancellationToken cancellationToken = default);

    Task SetLegalHoldAsync(Guid tenantId, Guid? protectedObjectId, bool hold, CancellationToken cancellationToken = default);

    /// <summary>Crypto-shredding of a released tenant on the vault; null when done, else the vault's reason.</summary>
    Task<ShredRefusalDto?> ShredAsync(Guid tenantId, CancellationToken cancellationToken = default);
}

public sealed class VaultControl(StorageClientFactory factory) : IVaultControl
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    public async Task<bool> IsVaultAsync(CancellationToken cancellationToken = default) =>
        (await factory.SettingsAsync(cancellationToken).ConfigureAwait(false))?.IsVault == true;

    public Task<TimeSpan> ReleaseWaitAsync(CancellationToken cancellationToken = default) =>
        WithAsync(VaultRoleNames.Reader, async api => TimeSpan.FromDays((await api.StatusAsync(cancellationToken).ConfigureAwait(false)).ReleaseWaitDays),
            cancellationToken);

    public Task<ReleaseDto> RequestReleaseAsync(Guid tenantId, Guid? protectedObjectId, CancellationToken cancellationToken = default) =>
        WithAsync(VaultRoleNames.Admin, api => api.RequestReleaseAsync(tenantId, protectedObjectId, cancellationToken), cancellationToken);

    public Task<ReleaseDto?> CancelReleaseAsync(long releaseId, CancellationToken cancellationToken = default) =>
        WithAsync(VaultRoleNames.Admin, api => api.CancelReleaseAsync(releaseId, cancellationToken), cancellationToken);

    public Task<IReadOnlyList<ReleaseDto>> ReleasesAsync(CancellationToken cancellationToken = default) =>
        WithAsync(VaultRoleNames.Reader, api => api.ReleasesAsync(cancellationToken), cancellationToken);

    public Task SetLegalHoldAsync(Guid tenantId, Guid? protectedObjectId, bool hold, CancellationToken cancellationToken = default) =>
        WithAsync(VaultRoleNames.Admin, async api =>
        {
            await api.SetLegalHoldAsync(tenantId, protectedObjectId, hold, cancellationToken).ConfigureAwait(false);
            return true;
        }, cancellationToken);

    public Task<ShredRefusalDto?> ShredAsync(Guid tenantId, CancellationToken cancellationToken = default) =>
        WithAsync(VaultRoleNames.Gc, api => api.ShredAsync(tenantId, cancellationToken), cancellationToken);

    private async Task<T> WithAsync<T>(string role, Func<VaultApi, Task<T>> action, CancellationToken cancellationToken)
    {
        var settings = await factory.SettingsAsync(cancellationToken).ConfigureAwait(false);
        if (settings is not { IsVault: true }) throw new InvalidOperationException("The storage of this installation is not a vault.");
        var connection = await factory.VaultConnectionAsync(settings.Vault!, role, cancellationToken).ConfigureAwait(false);
        using var certificate = connection.ClientCertificate;
        using var http = connection.CreateHttpClient(Timeout);
        return await action(new VaultApi(http)).ConfigureAwait(false);
    }
}
