using System.Collections.Concurrent;
using System.Globalization;
using System.Runtime.CompilerServices;
using Dapper;
using Microsoft.Extensions.Logging;
using Npgsql;
using Vaulty.Core;
using Vaulty.Core.Abstractions;
using Vaulty.Infrastructure.Audit;
using Vaulty.Infrastructure.Database;
using Vaulty.Infrastructure.Retention;
using Vaulty.Vault;

namespace Vaulty.Infrastructure.Storage;

/// <summary>How full a vault is, as the placement rules see it.</summary>
public enum VaultFillLevel
{
    /// <summary>Below the threshold for new tenants: takes new tenants.</summary>
    Accepting,

    /// <summary>At or above 80 %: takes no new tenants; its own tenants keep growing on it.</summary>
    Full,

    /// <summary>At or above 85 %: tenants should move to a vault with room.</summary>
    Move,

    /// <summary>At or above 90 %: add a vault.</summary>
    AddVault,
}

/// <summary>The capacity of one paired vault, read from its status; <see cref="Error"/> when it could not be reached.</summary>
/// <param name="Version">The release the vault runs, as it reports it; null when it could not be reached.</param>
public sealed record VaultCapacity(VaultSettings Vault, long TotalBytes, long FreeBytes, int Tenants, string? Error = null, string? Version = null)
{
    public bool Reachable => Error is null;

    /// <summary>The vault runs an older release than this Vaulty: it lacks fixes and features Vaulty may rely on.</summary>
    public bool Outdated => Reachable && ReleaseVersion.Compare(Version, ProductInfo.Version) < 0;

    public double UsedFraction => TotalBytes <= 0 ? 1 : 1 - (double)FreeBytes / TotalBytes;

    public VaultFillLevel Level => VaultPlacementRules.LevelOf(UsedFraction);
}

/// <summary>
/// Where a new tenant goes. Every tenant lives entirely on one vault: deduplication stays within the tenant, a restore reads
/// from one place, a leaving customer is cleaned up on one vault, and losing a vault touches only its own tenants.
/// </summary>
public static class VaultPlacementRules
{
    /// <summary>From this fill level a vault takes no new tenants.</summary>
    public const double NoNewTenantsAt = 0.80;

    /// <summary>From this fill level tenants should move off the vault.</summary>
    public const double MoveAt = 0.85;

    /// <summary>From this fill level another vault is needed.</summary>
    public const double AddVaultAt = 0.90;

    public static VaultFillLevel LevelOf(double usedFraction) => usedFraction switch
    {
        >= AddVaultAt => VaultFillLevel.AddVault,
        >= MoveAt => VaultFillLevel.Move,
        >= NoNewTenantsAt => VaultFillLevel.Full,
        _ => VaultFillLevel.Accepting,
    };

    /// <summary>
    /// The vault for a new tenant: of the reachable vaults below <see cref="NoNewTenantsAt"/>, the one with the most free
    /// space (the earliest paired on a tie). Null when no vault qualifies.
    /// </summary>
    public static VaultCapacity? ChooseForNewTenant(IEnumerable<VaultCapacity> vaults)
    {
        ArgumentNullException.ThrowIfNull(vaults);
        return vaults.Select((v, i) => (Vault: v, Order: i))
            .Where(v => v.Vault.Reachable && v.Vault.Level == VaultFillLevel.Accepting)
            .OrderByDescending(v => v.Vault.FreeBytes).ThenBy(v => v.Order)
            .Select(v => v.Vault).FirstOrDefault();
    }
}

/// <summary>
/// Placement could not be decided or does not match the vaults. Nothing was written, read or removed.
/// <see cref="Transient"/>: try again later (a vault could not be reached).
/// </summary>
public sealed class VaultPlacementException(string message, bool transient = false) : ObjectStoreException(message)
{
    public bool Transient { get; } = transient;
}

/// <summary>One difference between Vaulty's placement list and what the vaults say they hold.</summary>
/// <param name="Problem">missing (no row, one vault holds it), wrong-vault (the row names a vault that does not hold it),
/// several-vaults, unknown-vault (the row names a vault that is not paired), nowhere (data in Vaulty, no vault holds it),
/// not-admitted (a row for a tenant without data that its vault does not hold).</param>
public sealed record PlacementMismatch(Guid TenantId, string TenantName, Guid? ListedVault, IReadOnlyList<Guid> HeldBy, string Problem)
{
    /// <summary>
    /// Repairable from the vaults: exactly one vault holds the tenant (the list follows it), or the tenant has no data and
    /// no vault holds it (the row goes; its next backup places it afresh).
    /// </summary>
    public bool Repairable => (HeldBy.Count == 1 && Problem is "missing" or "wrong-vault" or "unknown-vault") || Problem == "not-admitted";
}

public sealed record PlacementCheck(DateTimeOffset CheckedAt, int Tenants, IReadOnlyList<PlacementMismatch> Mismatches, IReadOnlyList<string> Unreachable);

/// <summary>A tenant as placed, for the portal.</summary>
public sealed record TenantPlacement(Guid TenantId, string TenantName, Guid VaultId, DateTimeOffset PlacedAt, string Reason);

/// <summary>
/// Where a tenant's data is: its own vault, and the protected objects that moved to another vault (a split tenant).
/// </summary>
public sealed record TenantLayout(VaultSettings Vault, IReadOnlyDictionary<Guid, VaultSettings> Objects)
{
    public bool Split => Objects.Count > 0;

    /// <summary>Every vault that holds some of the tenant, its own vault first.</summary>
    public IReadOnlyList<VaultSettings> Holders =>
        [Vault, .. Objects.Values.Where(v => v.Id != Vault.Id).DistinctBy(v => v.Id).OrderBy(v => v.Id)];

    /// <summary>The vault of one protected object.</summary>
    public VaultSettings VaultOf(Guid protectedObjectId) => Objects.TryGetValue(protectedObjectId, out var v) ? v : Vault;
}

/// <summary>
/// Which tenant lives on which vault. The list in PostgreSQL is a cache: the vaults themselves are the truth, each knows
/// the tenants it holds and refuses every other. So a changed row makes the named vault refuse (and raise an alarm on its
/// own channel, and Vaulty raises one here); a lost row is found again by asking the vaults; and a new tenant is only
/// placed when no vault holds it and every vault could be asked.
/// </summary>
public sealed class VaultPlacement(NpgsqlDataSource dataSource, StorageClientFactory factory, TimeProvider clock, ILogger<VaultPlacement> logger)
{
    public const string AlertKind = "vault.placement";
    public const string CapacityAlertKind = "vault.capacity";

    /// <summary>A vault that runs an older release than this Vaulty (one alert per vault).</summary>
    public const string VersionAlertKind = "vault.version";
    private static readonly TimeSpan CacheDuration = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan AskTimeout = TimeSpan.FromSeconds(20);
    private readonly ConcurrentDictionary<Guid, (Guid Vault, DateTimeOffset At)> _cache = new();
    private readonly ConcurrentDictionary<Guid, (IReadOnlyDictionary<Guid, Guid> Objects, DateTimeOffset At)> _objects = new();

    /// <summary>
    /// The vault of a tenant. With <paramref name="place"/> a tenant that no vault holds yet is placed on the vault the
    /// rules choose (and admitted there); without, such a tenant has no vault and the answer is null.
    /// </summary>
    public async Task<VaultSettings?> VaultOfAsync(Guid tenantId, bool place, CancellationToken cancellationToken = default)
    {
        var settings = await factory.SettingsAsync(cancellationToken).ConfigureAwait(false);
        if (settings is not { IsVault: true }) throw new InvalidOperationException("The storage of this installation is not a vault.");
        var now = clock.GetUtcNow();
        if (_cache.TryGetValue(tenantId, out var cached) && now - cached.At < CacheDuration && settings.FindVault(cached.Vault) is { } known) return known;

        var organizationId = await OrganizationOfAsync(tenantId, cancellationToken).ConfigureAwait(false);
        await using (var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false))
        {
            if (await ListedAsync(session, tenantId, cancellationToken).ConfigureAwait(false) is { } listed)
            {
                if (settings.FindVault(listed) is not { } vault)
                {
                    await RaiseAsync(session, tenantId, "critical",
                        "The placement of this tenant names a vault that is not paired. Nothing was written or read; check the placement in Settings > Storage.",
                        new { vault = listed }, cancellationToken).ConfigureAwait(false);
                    await session.CommitAsync(cancellationToken).ConfigureAwait(false);
                    throw new VaultPlacementException($"The placement of tenant {tenantId} names vault {listed}, which is not paired.");
                }
                _cache[tenantId] = (vault.Id, now);
                return vault;
            }
        }

        // No row: the vaults decide. Every vault is asked; one that cannot be asked might hold the tenant.
        var answers = await AskAllAsync(settings.AllVaults, tenantId, cancellationToken).ConfigureAwait(false);
        // A vault that holds only some protected objects of the tenant (it was split) is not its own vault.
        var holders = answers.Where(a => a.Tenant is { State: "admitted", Partial: false }).Select(a => a.Vault).ToList();
        var unreachable = answers.Where(a => a.Error is not null).ToList();
        await using (var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false))
        {
            // One placement at a time per tenant: two workers never place one tenant on two vaults.
            await session.Connection.ExecuteAsync(new CommandDefinition("SELECT pg_advisory_xact_lock(hashtextextended(@key, 0))",
                new { key = $"vault-placement:{tenantId:D}" }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
            if (await ListedAsync(session, tenantId, cancellationToken).ConfigureAwait(false) is { } meanwhile && settings.FindVault(meanwhile) is { } placed)
            {
                _cache[tenantId] = (placed.Id, now);
                return placed;
            }
            var hasData = await HasDataAsync(session, tenantId, cancellationToken).ConfigureAwait(false);
            if (holders.Count > 1)
            {
                await RaiseAsync(session, tenantId, "critical",
                    $"Several vaults hold this tenant ({string.Join(", ", holders.Select(h => h.Label))}). Nothing was written or read; check the placement in Settings > Storage.",
                    new { vaults = holders.Select(h => h.Id) }, cancellationToken).ConfigureAwait(false);
                await session.CommitAsync(cancellationToken).ConfigureAwait(false);
                throw new VaultPlacementException($"Several vaults hold tenant {tenantId}.");
            }
            if (holders.Count == 1)
            {
                var holder = holders[0];
                await InsertAsync(session, organizationId, tenantId, holder.Id, "found-on-vault", cancellationToken).ConfigureAwait(false);
                if (hasData)
                {
                    // The list had lost this tenant; the vault that holds it said so. Nothing went wrong, but the list was changed.
                    await RaiseAsync(session, tenantId, "warning",
                        $"The placement of this tenant was missing from Vaulty's list; it was taken from the vault that holds it ({holder.Label}).",
                        new { vault = holder.Id }, cancellationToken).ConfigureAwait(false);
                }
                await session.CommitAsync(cancellationToken).ConfigureAwait(false);
                _cache[tenantId] = (holder.Id, now);
                return holder;
            }
            if (unreachable.Count > 0)
            {
                throw new VaultPlacementException(
                    $"Vault {string.Join(", ", unreachable.Select(u => u.Vault.Label))} cannot be reached, so it is not certain where tenant {tenantId} lives: {unreachable[0].Error}",
                    transient: true);
            }
            if (hasData)
            {
                await RaiseAsync(session, tenantId, "critical",
                    "Vaulty holds backups of this tenant, but no paired vault holds the tenant. Nothing was written or read; check the placement in Settings > Storage.",
                    null, cancellationToken).ConfigureAwait(false);
                await session.CommitAsync(cancellationToken).ConfigureAwait(false);
                throw new VaultPlacementException($"No paired vault holds tenant {tenantId}, although Vaulty holds backups of it.");
            }
            if (!place) return null;

            var choice = VaultPlacementRules.ChooseForNewTenant(answers.Select(a => a.Capacity!));
            if (choice is null)
            {
                await RaisePlatformAsync(session, "critical",
                    $"No vault has room for a new tenant: every vault is {VaultPlacementRules.NoNewTenantsAt:P0} full or more. Add a vault in Settings > Storage.",
                    cancellationToken).ConfigureAwait(false);
                await session.CommitAsync(cancellationToken).ConfigureAwait(false);
                throw new VaultPlacementException("No vault has room for a new tenant. Add a vault.");
            }
            await AdmitAsync(choice.Vault, tenantId, cancellationToken).ConfigureAwait(false);
            await InsertAsync(session, organizationId, tenantId, choice.Vault.Id, "new-tenant", cancellationToken).ConfigureAwait(false);
            await AuditLog.WriteAsync(session, "system:placement", "tenant.placed", $"tenant:{tenantId}",
                new { vault = choice.Vault.Id, name = choice.Vault.ServerName, used_percent = Math.Round(choice.UsedFraction * 100, 1), free_bytes = choice.FreeBytes },
                cancellationToken).ConfigureAwait(false);
            await session.CommitAsync(cancellationToken).ConfigureAwait(false);
            logger.LogInformation("Placed tenant {Tenant} on vault {Vault} ({Used:P1} used)", tenantId, choice.Vault.Label, choice.UsedFraction);
            _cache[tenantId] = (choice.Vault.Id, now);
            return choice.Vault;
        }
    }

    /// <summary>
    /// The layout of a tenant: its vault (see <see cref="VaultOfAsync"/>) and the protected objects that live on another
    /// vault. Null when no vault holds the tenant and <paramref name="place"/> is false.
    /// </summary>
    public async Task<TenantLayout?> LayoutAsync(Guid tenantId, bool place, CancellationToken cancellationToken = default)
    {
        var vault = await VaultOfAsync(tenantId, place, cancellationToken).ConfigureAwait(false);
        if (vault is null) return null;
        var now = clock.GetUtcNow();
        var settings = await factory.SettingsAsync(cancellationToken).ConfigureAwait(false);
        if (_objects.TryGetValue(tenantId, out var cached) && now - cached.At < CacheDuration) return Resolve(cached.Objects);
        var organizationId = await OrganizationOfAsync(tenantId, cancellationToken).ConfigureAwait(false);
        await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
        var rows = (await session.Connection.QueryAsync<(Guid ObjectId, Guid VaultId)>(new CommandDefinition(
            "SELECT protected_object_id, vault_id FROM vaulty.vault_object_placements WHERE tenant_id = @tenantId", new { tenantId }, session.Transaction,
            cancellationToken: cancellationToken)).ConfigureAwait(false)).ToDictionary(r => r.ObjectId, r => r.VaultId);
        _objects[tenantId] = (rows, now);
        return Resolve(rows);

        TenantLayout Resolve(IReadOnlyDictionary<Guid, Guid> objects)
        {
            var placed = new Dictionary<Guid, VaultSettings>();
            foreach (var (objectId, vaultId) in objects)
            {
                if (vaultId == vault.Id) continue;
                placed[objectId] = settings?.FindVault(vaultId)
                                   ?? throw new VaultPlacementException($"A protected object of tenant {tenantId} is placed on vault {vaultId}, which is not paired.");
            }
            return new TenantLayout(vault, placed);
        }
    }

    /// <summary>
    /// A vault refused a request because the tenant, or a protected object of it, moved to another vault with a receipt.
    /// Nothing is wrong: the placement follows what the vaults now say (no alert), and the request is tried again.
    /// </summary>
    public async Task FollowMoveAsync(Guid tenantId, VaultSettings vault, string operation, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(vault);
        Forget(tenantId);
        logger.LogInformation("Vault {Vault} refused {Operation} for tenant {Tenant}: it moved; the placement follows", vault.Label, operation, tenantId);
        try
        {
            await SyncFromVaultsAsync(tenantId, "system:placement", cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is NpgsqlException or InvalidOperationException or ObjectStoreException)
        {
            logger.LogWarning(ex, "Could not follow the move of tenant {Tenant} yet", tenantId);
        }
    }

    /// <summary>
    /// Takes the placement of a tenant and its protected objects from the vaults after a move: the tenant's vault is the
    /// one that holds all of it, and every vault that holds part of it names the protected objects it holds. Changes
    /// nothing while a vault cannot be asked or the vaults disagree. Returns true when the placement changed.
    /// </summary>
    public async Task<bool> SyncFromVaultsAsync(Guid tenantId, string actor, CancellationToken cancellationToken = default)
    {
        var settings = await factory.SettingsAsync(cancellationToken).ConfigureAwait(false);
        if (settings is not { IsVault: true }) return false;
        var answers = await AskAllAsync(settings.AllVaults, tenantId, cancellationToken).ConfigureAwait(false);
        if (answers.Any(a => a.Error is not null)) return false;
        var whole = answers.Where(a => a.Tenant is { State: "admitted", Partial: false }).Select(a => a.Vault).ToList();
        if (whole.Count != 1) return false;
        var objects = new Dictionary<Guid, Guid>();
        foreach (var a in answers.Where(a => a.Tenant is { State: "admitted", Partial: true }))
        {
            foreach (var o in a.Tenant!.ProtectedObjects ?? []) objects[o] = a.Vault.Id;
        }
        var organizationId = await OrganizationOfAsync(tenantId, cancellationToken).ConfigureAwait(false);
        await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
        await session.Connection.ExecuteAsync(new CommandDefinition("SELECT pg_advisory_xact_lock(hashtextextended(@key, 0))",
            new { key = $"vault-placement:{tenantId:D}" }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
        var listed = await ListedAsync(session, tenantId, cancellationToken).ConfigureAwait(false);
        var before = (await session.Connection.QueryAsync<(Guid ObjectId, Guid VaultId)>(new CommandDefinition(
            "SELECT protected_object_id, vault_id FROM vaulty.vault_object_placements WHERE tenant_id = @tenantId", new { tenantId }, session.Transaction,
            cancellationToken: cancellationToken)).ConfigureAwait(false)).ToDictionary(r => r.ObjectId, r => r.VaultId);
        var changed = false;
        var now = clock.GetUtcNow();
        if (listed != whole[0].Id)
        {
            await session.Connection.ExecuteAsync(new CommandDefinition(
                """
                INSERT INTO vaulty.vault_placements (organization_id, tenant_id, vault_id, placed_at, reason)
                VALUES (@organizationId, @tenantId, @vault, @now, 'moved')
                ON CONFLICT (tenant_id) DO UPDATE SET vault_id = excluded.vault_id, placed_at = excluded.placed_at, reason = excluded.reason
                """, new { organizationId, tenantId, vault = whole[0].Id, now }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
            changed = true;
        }
        // Objects that came back to the tenant's vault, or whose rows name another vault than the one holding them.
        foreach (var (objectId, vaultId) in before.Where(b => !objects.TryGetValue(b.Key, out var v) || v != b.Value))
        {
            await session.Connection.ExecuteAsync(new CommandDefinition("DELETE FROM vaulty.vault_object_placements WHERE protected_object_id = @objectId",
                new { objectId }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
            changed = true;
            _ = vaultId;
        }
        foreach (var (objectId, vaultId) in objects.Where(o => !before.TryGetValue(o.Key, out var v) || v != o.Value))
        {
            // Only protected objects Vaulty knows; a vault that names another one is ignored here.
            changed |= await session.Connection.ExecuteAsync(new CommandDefinition(
                """
                INSERT INTO vaulty.vault_object_placements (organization_id, tenant_id, protected_object_id, vault_id, placed_at)
                SELECT @organizationId, @tenantId, o.id, @vaultId, @now FROM vaulty.protected_objects o WHERE o.id = @objectId AND o.tenant_id = @tenantId
                ON CONFLICT (protected_object_id) DO UPDATE SET vault_id = excluded.vault_id, placed_at = excluded.placed_at
                """, new { organizationId, tenantId, objectId, vaultId, now }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false) > 0;
        }
        if (changed)
        {
            await AuditLog.WriteAsync(session, actor, "tenant.placement_moved", $"tenant:{tenantId}",
                new { vault = whole[0].Id, previous = listed, objects = objects.Select(o => new { protected_object = o.Key, vault = o.Value }) }, cancellationToken)
                .ConfigureAwait(false);
        }
        await session.CommitAsync(cancellationToken).ConfigureAwait(false);
        Forget(tenantId);
        return changed;
    }

    /// <summary>
    /// A vault refused a request for a tenant it does not hold: the list named the wrong vault. Raises a critical alert on the
    /// tenant and forgets the cached placement; the request itself has failed and nothing was changed.
    /// </summary>
    public async Task ReportRefusalAsync(Guid tenantId, VaultSettings vault, string operation, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(vault);
        _cache.TryRemove(tenantId, out _);
        logger.LogCritical("Vault {Vault} refused {Operation} for tenant {Tenant}: it does not hold that tenant", vault.Label, operation, tenantId);
        try
        {
            var organizationId = await OrganizationOfAsync(tenantId, cancellationToken).ConfigureAwait(false);
            await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
            await RaiseAsync(session, tenantId, "critical",
                $"The vault {vault.Label} refused a request for this tenant: it does not hold it. Vaulty's placement list does not match the vaults; nothing was written, read or removed. Check the placement in Settings > Storage.",
                new { vault = vault.Id, operation }, cancellationToken).ConfigureAwait(false);
            await session.CommitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is NpgsqlException or InvalidOperationException)
        {
            logger.LogError(ex, "Could not record the refusal of vault {Vault} for tenant {Tenant}", vault.Label, tenantId);
        }
    }

    /// <summary>Forgets the cached placement of a tenant.</summary>
    public void Forget(Guid tenantId)
    {
        _cache.TryRemove(tenantId, out _);
        _objects.TryRemove(tenantId, out _);
    }

    /// <summary>The capacity of every paired vault, read with the reader certificate.</summary>
    public async Task<IReadOnlyList<VaultCapacity>> CapacitiesAsync(CancellationToken cancellationToken = default)
    {
        var settings = await factory.SettingsAsync(cancellationToken).ConfigureAwait(false);
        if (settings is not { IsVault: true }) return [];
        return (await AskAllAsync(settings.AllVaults, null, cancellationToken).ConfigureAwait(false)).Select(a => a.Capacity!).ToList();
    }

    /// <summary>The placement of every tenant of an organization.</summary>
    public async Task<IReadOnlyList<TenantPlacement>> ListAsync(Guid organizationId, CancellationToken cancellationToken = default)
    {
        await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
        var rows = await session.Connection.QueryAsync<(Guid TenantId, string TenantName, Guid VaultId, DateTime PlacedAt, string Reason)>(new CommandDefinition(
            """
            SELECT p.tenant_id, coalesce(t.display_name, '') AS tenant_name, p.vault_id, p.placed_at, p.reason
              FROM vaulty.vault_placements p JOIN vaulty.tenants t ON t.id = p.tenant_id ORDER BY t.display_name
            """, transaction: session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
        return rows.Select(r => new TenantPlacement(r.TenantId, r.TenantName, r.VaultId,
            new DateTimeOffset(DateTime.SpecifyKind(r.PlacedAt, DateTimeKind.Utc)), r.Reason)).ToList();
    }

    /// <summary>
    /// Compares the list with what every vault says it holds, for the tenants of an organization that have a placement or
    /// backup data. Changes nothing.
    /// </summary>
    public async Task<PlacementCheck> CheckAsync(Guid organizationId, CancellationToken cancellationToken = default)
    {
        var settings = await factory.SettingsAsync(cancellationToken).ConfigureAwait(false);
        if (settings is not { IsVault: true }) return new PlacementCheck(clock.GetUtcNow(), 0, [], []);
        var held = new Dictionary<Guid, List<Guid>>();
        var unreachable = new List<string>();
        foreach (var vault in settings.AllVaults)
        {
            try
            {
                var connection = await factory.VaultConnectionAsync(vault, VaultRoleNames.Reader, cancellationToken).ConfigureAwait(false);
                using var certificate = connection.ClientCertificate;
                using var http = connection.CreateHttpClient(AskTimeout);
                foreach (var t in await new VaultApi(http).TenantsAsync(cancellationToken).ConfigureAwait(false))
                {
                    if (t.State != "admitted" || t.Partial) continue;
                    if (!held.TryGetValue(t.Tenant, out var list)) held[t.Tenant] = list = [];
                    list.Add(vault.Id);
                }
            }
            catch (Exception ex) when (ex is HttpRequestException or ObjectStoreException or TaskCanceledException or InvalidOperationException)
            {
                unreachable.Add($"{vault.Label}: {ex.Message}");
            }
        }
        await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
        var tenants = (await session.Connection.QueryAsync<(Guid Id, string Name, Guid? Listed, bool HasData)>(new CommandDefinition(
            """
            SELECT t.id, t.display_name, p.vault_id,
                   EXISTS (SELECT 1 FROM vaulty.packs k WHERE k.tenant_id = t.id AND k.state <> 'deleted') AS has_data
              FROM vaulty.tenants t LEFT JOIN vaulty.vault_placements p ON p.tenant_id = t.id
             WHERE t.purged_at IS NULL AND t.keys_shredded_at IS NULL
            """, transaction: session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false)).ToList();
        var mismatches = new List<PlacementMismatch>();
        foreach (var t in tenants)
        {
            var by = held.TryGetValue(t.Id, out var list) ? (IReadOnlyList<Guid>)list : [];
            string? problem = null;
            if (by.Count > 1) problem = "several-vaults";
            else if (t.Listed is { } listed && settings.FindVault(listed) is null) problem = "unknown-vault";
            else if (t.Listed is { } named && by.Count == 1 && by[0] != named) problem = "wrong-vault";
            else if (t.Listed is not null && by.Count == 0 && unreachable.Count == 0) problem = t.HasData ? "nowhere" : "not-admitted";
            else if (t.Listed is null && by.Count == 1) problem = "missing";
            else if (t.Listed is null && by.Count == 0 && t.HasData && unreachable.Count == 0) problem = "nowhere";
            if (problem is not null) mismatches.Add(new PlacementMismatch(t.Id, t.Name, t.Listed, by, problem));
        }
        return new PlacementCheck(clock.GetUtcNow(), tenants.Count, mismatches, unreachable);
    }

    /// <summary>
    /// Sets the placement of the repairable mismatches to the vault that holds the tenant. Nothing moves: only the list
    /// follows the vaults. Audited. Returns the number of tenants repaired.
    /// </summary>
    public async Task<int> RepairAsync(Guid organizationId, string actor, CancellationToken cancellationToken = default)
    {
        var check = await CheckAsync(organizationId, cancellationToken).ConfigureAwait(false);
        var repairable = check.Mismatches.Where(m => m.Repairable).ToList();
        if (repairable.Count == 0) return 0;
        await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
        var now = clock.GetUtcNow();
        foreach (var m in repairable)
        {
            if (m.Problem == "not-admitted")
            {
                await session.Connection.ExecuteAsync(new CommandDefinition("DELETE FROM vaulty.vault_placements WHERE tenant_id = @TenantId",
                    new { m.TenantId }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
            }
            else
            {
                await session.Connection.ExecuteAsync(new CommandDefinition(
                    """
                    INSERT INTO vaulty.vault_placements (organization_id, tenant_id, vault_id, placed_at, reason)
                    VALUES (@organizationId, @TenantId, @vault, @now, 'found-on-vault')
                    ON CONFLICT (tenant_id) DO UPDATE SET vault_id = excluded.vault_id, placed_at = excluded.placed_at, reason = excluded.reason
                    """, new { organizationId, m.TenantId, vault = m.HeldBy[0], now }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
            }
            await session.Connection.ExecuteAsync(new CommandDefinition(
                "UPDATE vaulty.alerts SET resolved_at = @now WHERE tenant_id = @TenantId AND kind = @kind AND resolved_at IS NULL",
                new { now, m.TenantId, kind = AlertKind }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
            await AuditLog.WriteAsync(session, actor, "tenant.placement_repaired", $"tenant:{m.TenantId}",
                new { problem = m.Problem, listed = m.ListedVault, vault = m.HeldBy.Count == 1 ? m.HeldBy[0] : (Guid?)null }, cancellationToken).ConfigureAwait(false);
            _cache.TryRemove(m.TenantId, out _);
        }
        await session.CommitAsync(cancellationToken).ConfigureAwait(false);
        return repairable.Count;
    }

    /// <summary>
    /// Raises or closes the capacity alerts of the vaults in every organization: one per vault at its current level (full,
    /// move, add a vault) and one when a vault cannot be reached. Returns the capacities.
    /// </summary>
    public async Task<IReadOnlyList<VaultCapacity>> CheckCapacityAsync(CancellationToken cancellationToken = default)
    {
        var capacities = await CapacitiesAsync(cancellationToken).ConfigureAwait(false);
        if (capacities.Count == 0) return capacities;
        List<Guid> organizations;
        await using (var connection = await dataSource.OpenConnectionAsync(cancellationToken).ConfigureAwait(false))
        {
            organizations = (await connection.QueryAsync<Guid>(new CommandDefinition("SELECT vaulty.active_organization_ids()", cancellationToken: cancellationToken))
                .ConfigureAwait(false)).ToList();
        }
        var now = clock.GetUtcNow();
        var noRoom = VaultPlacementRules.ChooseForNewTenant(capacities) is null;
        foreach (var organization in organizations)
        {
            await using var session = await OrganizationSession.BeginAsync(dataSource, organization, cancellationToken).ConfigureAwait(false);
            foreach (var c in capacities)
            {
                (string Severity, string Message)? alert = !c.Reachable
                    ? ("critical", $"The vault {c.Vault.Label} cannot be reached: {c.Error}. Its tenants cannot be backed up or restored, and no new tenant is placed until it answers.")
                    : c.Level switch
                    {
                        VaultFillLevel.AddVault => ("critical", $"The vault {c.Vault.Label} is {Percent(c.UsedFraction)} full ({Size(c.FreeBytes)} free). Add a vault in Settings > Storage."),
                        VaultFillLevel.Move => ("warning", $"The vault {c.Vault.Label} is {Percent(c.UsedFraction)} full ({Size(c.FreeBytes)} free). Tenants should move to a vault with room."),
                        VaultFillLevel.Full => ("info", $"The vault {c.Vault.Label} is {Percent(c.UsedFraction)} full ({Size(c.FreeBytes)} free) and takes no new tenants."),
                        _ => null,
                    };
                await SetPlatformAlertAsync(session, $"{CapacityAlertKind}.{c.Vault.Id:N}", alert, new
                {
                    vault = c.Vault.Id, name = c.Vault.ServerName, address = c.Vault.Address, total_bytes = c.TotalBytes, free_bytes = c.FreeBytes,
                    used_percent = Math.Round(c.UsedFraction * 100, 1), tenants = c.Tenants, reachable = c.Reachable,
                }, now, cancellationToken).ConfigureAwait(false);
            }
            foreach (var c in capacities.Where(c => c.Reachable))
            {
                await SetPlatformAlertAsync(session, $"{VersionAlertKind}.{c.Vault.Id:N}", VersionAlert(c), new
                {
                    vault = c.Vault.Id, name = c.Vault.ServerName, vault_version = c.Version, vaulty_version = ProductInfo.Version,
                }, now, cancellationToken).ConfigureAwait(false);
            }
            await SetPlatformAlertAsync(session, $"{CapacityAlertKind}.no-room",
                noRoom ? ("critical", "No vault takes new tenants: every vault is full or cannot be reached. A new tenant cannot get its first backup. Add a vault in Settings > Storage.") : null,
                new { vaults = capacities.Count }, now, cancellationToken).ConfigureAwait(false);
            await session.CommitAsync(cancellationToken).ConfigureAwait(false);
        }
        return capacities;
    }

    private sealed record Answer(VaultSettings Vault, VaultCapacity? Capacity, VaultTenantDto? Tenant, string? Error);

    /// <summary>Status (and, for a tenant, whether it holds it) of every vault, in parallel, with the reader certificate.</summary>
    private async Task<IReadOnlyList<Answer>> AskAllAsync(IReadOnlyList<VaultSettings> vaults, Guid? tenantId, CancellationToken cancellationToken) =>
        await Task.WhenAll(vaults.Select(async vault =>
        {
            try
            {
                var connection = await factory.VaultConnectionAsync(vault, VaultRoleNames.Reader, cancellationToken).ConfigureAwait(false);
                using var certificate = connection.ClientCertificate;
                using var http = connection.CreateHttpClient(AskTimeout);
                var api = new VaultApi(http);
                var status = await api.StatusAsync(cancellationToken).ConfigureAwait(false);
                var tenant = tenantId is { } id ? await api.TenantAsync(id, cancellationToken).ConfigureAwait(false) : null;
                return new Answer(vault, new VaultCapacity(vault, status.TotalBytes, status.FreeBytes, status.Tenants, Version: status.Version), tenant, null);
            }
            catch (Exception ex) when (ex is HttpRequestException or ObjectStoreException or TaskCanceledException or InvalidOperationException
                                           or System.Security.Cryptography.CryptographicException)
            {
                if (cancellationToken.IsCancellationRequested) throw;
                return new Answer(vault, new VaultCapacity(vault, 0, 0, 0, ex.Message), null, ex.Message);
            }
        })).ConfigureAwait(false);

    private async Task AdmitAsync(VaultSettings vault, Guid tenantId, CancellationToken cancellationToken)
    {
        var connection = await factory.VaultConnectionAsync(vault, VaultRoleNames.Admin, cancellationToken).ConfigureAwait(false);
        using var certificate = connection.ClientCertificate;
        using var http = connection.CreateHttpClient(AskTimeout);
        try
        {
            await new VaultApi(http).AdmitTenantAsync(tenantId, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            throw new VaultPlacementException($"The vault {vault.Label} could not take on tenant {tenantId}: {ex.Message}", transient: true);
        }
    }

    private async Task<Guid> OrganizationOfAsync(Guid tenantId, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        return await connection.ExecuteScalarAsync<Guid?>(new CommandDefinition("SELECT vaulty.tenant_organization(@tenantId)", new { tenantId },
                   cancellationToken: cancellationToken)).ConfigureAwait(false)
               ?? throw new InvalidOperationException($"Tenant {tenantId} does not exist.");
    }

    private static Task<Guid?> ListedAsync(OrganizationSession session, Guid tenantId, CancellationToken cancellationToken) =>
        session.Connection.ExecuteScalarAsync<Guid?>(new CommandDefinition("SELECT vault_id FROM vaulty.vault_placements WHERE tenant_id = @tenantId",
            new { tenantId }, session.Transaction, cancellationToken: cancellationToken));

    private static Task<bool> HasDataAsync(OrganizationSession session, Guid tenantId, CancellationToken cancellationToken) =>
        session.Connection.ExecuteScalarAsync<bool>(new CommandDefinition(
            """
            SELECT EXISTS (SELECT 1 FROM vaulty.packs WHERE tenant_id = @tenantId AND state <> 'deleted')
                OR EXISTS (SELECT 1 FROM vaulty.snapshots WHERE tenant_id = @tenantId AND state IN ('committed', 'partial'))
            """, new { tenantId }, session.Transaction, cancellationToken: cancellationToken));

    private static Task InsertAsync(OrganizationSession session, Guid organizationId, Guid tenantId, Guid vaultId, string reason, CancellationToken cancellationToken) =>
        session.Connection.ExecuteAsync(new CommandDefinition(
            """
            INSERT INTO vaulty.vault_placements (organization_id, tenant_id, vault_id, reason) VALUES (@organizationId, @tenantId, @vaultId, @reason)
            ON CONFLICT (tenant_id) DO NOTHING
            """, new { organizationId, tenantId, vaultId, reason }, session.Transaction, cancellationToken: cancellationToken));

    private static Task RaiseAsync(OrganizationSession session, Guid tenantId, string severity, string message, object? details, CancellationToken cancellationToken) =>
        Alerts.RaiseAsync(session, tenantId, null, AlertKind, severity, message, details, cancellationToken, publishEvent: false);

    private Task RaisePlatformAsync(OrganizationSession session, string severity, string message, CancellationToken cancellationToken) =>
        SetPlatformAlertAsync(session, $"{CapacityAlertKind}.no-room", (severity, message), new { }, clock.GetUtcNow(), cancellationToken);

    /// <summary>One open platform alert per kind at its current severity (as for the disks of the host).</summary>
    private static async Task SetPlatformAlertAsync(OrganizationSession session, string kind, (string Severity, string Message)? alert, object details,
        DateTimeOffset now, CancellationToken cancellationToken)
    {
        await session.Connection.ExecuteAsync(new CommandDefinition(
            "UPDATE vaulty.alerts SET resolved_at = @now WHERE kind = @kind AND tenant_id IS NULL AND resolved_at IS NULL AND severity IS DISTINCT FROM @severity",
            new { now, kind, severity = alert?.Severity }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
        if (alert is not { } a) return;
        if (!await Alerts.RaiseAsync(session, null, null, kind, a.Severity, a.Message, details, cancellationToken, publishEvent: false).ConfigureAwait(false))
        {
            await session.Connection.ExecuteAsync(new CommandDefinition(
                "UPDATE vaulty.alerts SET message = @message, details = @details::jsonb WHERE kind = @kind AND tenant_id IS NULL AND resolved_at IS NULL",
                new { kind, message = a.Message, details = System.Text.Json.JsonSerializer.Serialize(details) }, session.Transaction, cancellationToken: cancellationToken))
                .ConfigureAwait(false);
        }
    }

    /// <summary>The warning for a vault that runs an older release than this Vaulty, with the command that updates it.</summary>
    public static (string Severity, string Message)? VersionAlert(VaultCapacity capacity)
    {
        ArgumentNullException.ThrowIfNull(capacity);
        return capacity.Outdated
            ? ("warning", $"The vault {capacity.Vault.Label} runs {capacity.Version}, older than this Vaulty ({ProductInfo.Version}). " +
                          $"Update it at its console: vaulty update --to {ProductInfo.Version}")
            : null;
    }

    private static string Percent(double fraction) => (fraction * 100).ToString("0", CultureInfo.InvariantCulture) + " %";

    private static string Size(long bytes) => bytes >= 1L << 40
        ? (bytes / (double)(1L << 40)).ToString("0.0", CultureInfo.InvariantCulture) + " TiB"
        : (bytes / (double)(1L << 30)).ToString("0.0", CultureInfo.InvariantCulture) + " GiB";
}

/// <summary>
/// A vault's object store that reports a refusal for an unknown tenant to the placement (a critical alert in Vaulty) before
/// the error goes up. Everything else passes through unchanged, including the retention claims.
/// </summary>
public sealed class PlacementGuardedStore(VaultObjectStore inner, VaultSettings vault, VaultPlacement placement) : IObjectStore, IRetentionClaims, IDisposable
{
    public VaultSettings Vault => vault;

    public Task<ObjectInfo> PutAsync(string key, Stream content, ObjectPutOptions options, CancellationToken cancellationToken = default) =>
        Guard(() => inner.PutAsync(key, content, options, cancellationToken), "put", cancellationToken);

    public Task<Stream> GetAsync(string key, ByteRange? range = null, CancellationToken cancellationToken = default) =>
        Guard(() => inner.GetAsync(key, range, cancellationToken), "get", cancellationToken);

    public Task<ObjectInfo?> HeadAsync(string key, CancellationToken cancellationToken = default) =>
        Guard(() => inner.HeadAsync(key, cancellationToken), "head", cancellationToken);

    public async IAsyncEnumerable<ObjectInfo> ListAsync(string prefix, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        await using var e = inner.ListAsync(prefix, cancellationToken).GetAsyncEnumerator(cancellationToken);
        while (true)
        {
            bool more;
            try
            {
                more = await e.MoveNextAsync().ConfigureAwait(false);
            }
            catch (VaultTenantUnknownException ex)
            {
                await ReportAsync(ex, "list", cancellationToken).ConfigureAwait(false);
                throw;
            }
            if (!more) yield break;
            yield return e.Current;
        }
    }

    public Task DeleteAsync(string key, CancellationToken cancellationToken = default) =>
        Guard(async () =>
        {
            await inner.DeleteAsync(key, cancellationToken).ConfigureAwait(false);
            return true;
        }, "delete", cancellationToken);

    public Task ClaimSnapshotAsync(Guid tenantId, Guid protectedObjectId, Guid snapshotId, DateTimeOffset retainUntil, IReadOnlyCollection<string> keys,
        CancellationToken cancellationToken = default) =>
        Guard(async () =>
        {
            await inner.ClaimSnapshotAsync(tenantId, protectedObjectId, snapshotId, retainUntil, keys, cancellationToken).ConfigureAwait(false);
            return true;
        }, "claim", cancellationToken);

    public void Dispose() => inner.Dispose();

    private async Task<T> Guard<T>(Func<Task<T>> call, string operation, CancellationToken cancellationToken)
    {
        try
        {
            return await call().ConfigureAwait(false);
        }
        catch (VaultTenantUnknownException ex)
        {
            await ReportAsync(ex, operation, cancellationToken).ConfigureAwait(false);
            throw;
        }
    }

    private async Task ReportAsync(VaultTenantUnknownException ex, string operation, CancellationToken cancellationToken)
    {
        _ = cancellationToken;
        if (ex.TenantId is not { } tenant) return;
        if (ex.Moved)
        {
            // Moved with a receipt: the placement follows; the caller tries again (on the vault that holds it now).
            await placement.FollowMoveAsync(tenant, vault, operation, CancellationToken.None).ConfigureAwait(false);
            throw new VaultPlacementException(ex.Message + " The placement follows the move; try again.", transient: true);
        }
        await placement.ReportRefusalAsync(tenant, vault, operation, CancellationToken.None).ConfigureAwait(false);
    }
}

/// <summary>The store of a tenant that no vault holds: nothing in it, and nothing can be written to it.</summary>
public sealed class EmptyTenantStore : IObjectStore
{
    public static readonly EmptyTenantStore Instance = new();

    public Task<ObjectInfo> PutAsync(string key, Stream content, ObjectPutOptions options, CancellationToken cancellationToken = default) =>
        throw new VaultPlacementException($"No vault holds the tenant of '{key}'; it is placed at its first backup.");

    public Task<Stream> GetAsync(string key, ByteRange? range = null, CancellationToken cancellationToken = default) => throw new ObjectNotFoundException(key);

    public Task<ObjectInfo?> HeadAsync(string key, CancellationToken cancellationToken = default) => Task.FromResult<ObjectInfo?>(null);

    public async IAsyncEnumerable<ObjectInfo> ListAsync(string prefix, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        await Task.CompletedTask.ConfigureAwait(false);
        yield break;
    }

    public Task DeleteAsync(string key, CancellationToken cancellationToken = default) => Task.CompletedTask;
}
