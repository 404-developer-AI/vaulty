namespace Vaulty.Vault;

public enum ShredOutcome
{
    Shredded,

    /// <summary>No release of the tenant has taken effect.</summary>
    NotReleased,

    /// <summary>A legal hold covers the tenant or one of its protected objects.</summary>
    LegalHold,

    /// <summary>The key helper's own waiting period has not passed; asking again later succeeds.</summary>
    Waiting,
}

/// <summary>
/// Crypto-shredding of a tenant on the vault: only once its release has taken effect and no legal hold covers it, the
/// tenant's key files are deleted and its key volume is destroyed together with that volume's snapshots. From then on no
/// copy of the tenant's wrapped key is left on the vault, so nothing of the tenant can be decrypted, not even from a
/// snapshot of the pool. Asking again after success does no harm.
/// </summary>
public sealed class ShredService(MetadataStore metadata, FileObjectStore store, IKeyVolumes keyVolumes, AlarmService alarms, TimeProvider clock)
{
    public async Task<(ShredOutcome Outcome, string Message)> ShredAsync(Guid tenant, string requestedBy, CancellationToken cancellationToken)
    {
        if (clock is TrustedClock { IsSuspicious: true }) return (ShredOutcome.Waiting, "The vault's clock is not trusted right now.");
        var (released, held) = metadata.TenantState(tenant);
        // A tenant that moved to another vault with a valid receipt is released here as a whole.
        released |= metadata.FindTenant(tenant)?.State == VaultTenantState.Moved;
        if (held)
        {
            alarms.Raise(AlarmService.Warning, "shred-refused", $"Shredding tenant {tenant}, asked by {requestedBy}, was refused: a legal hold covers it.");
            return (ShredOutcome.LegalHold, "A legal hold covers this tenant.");
        }
        if (!released)
        {
            alarms.Raise(AlarmService.Critical, "shred-refused",
                $"Shredding tenant {tenant}, asked by {requestedBy}, was refused: no release of the tenant has taken effect.");
            return (ShredOutcome.NotReleased, "No release of this tenant has taken effect.");
        }

        string? after = null;
        var deleted = 0;
        while (true)
        {
            var page = store.List(ObjectKeys.KeyPrefix(tenant), after, 1000);
            foreach (var key in page.Select(o => o.Key))
            {
                if ((await store.DeleteAsync(key, cancellationToken).ConfigureAwait(false)).Outcome == DeleteOutcome.Deletable) deleted++;
            }
            if (page.Count < 1000) break;
            after = page[^1].Key;
        }
        try
        {
            // The helper's start is idempotent: when it failed at the request, its own wait starts now.
            await keyVolumes.ReleaseAsync(tenant, cancellationToken).ConfigureAwait(false);
            await keyVolumes.DestroyAsync(tenant, cancellationToken).ConfigureAwait(false);
        }
        catch (KeyVolumeRefusedException e)
        {
            alarms.Raise(AlarmService.Warning, "shred-waiting", $"The key volume of tenant {tenant} is not destroyed yet: {e.Message}");
            return (ShredOutcome.Waiting, e.Message);
        }
        alarms.Raise(AlarmService.Critical, "tenant-shredded",
            $"Tenant {tenant} was shredded at the request of {requestedBy}: {Core.Text.Units.Count(deleted, "key file")} deleted{(keyVolumes.Enabled ? ", key volume and its snapshots destroyed" : "")}.");
        return (ShredOutcome.Shredded, "");
    }
}
