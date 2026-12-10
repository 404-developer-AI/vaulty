using Dapper;
using Microsoft.Extensions.Logging;
using Npgsql;
using Vaulty.Core.Abstractions;
using Vaulty.Infrastructure.Audit;
using Vaulty.Infrastructure.Database;
using Vaulty.Infrastructure.Retention;
using Vaulty.Vault;

namespace Vaulty.Infrastructure.Storage;

/// <summary>Whether two vaults trust each other for moves: each must have confirmed the other on its own console.</summary>
public sealed record VaultPeering(VaultSettings A, VaultSettings B, string? AToB, string? BToA, string? AFingerprint, string? BFingerprint, string? Error)
{
    /// <summary>Both consoles confirmed the other vault: tenants can move between them.</summary>
    public bool Ready => AToB == "confirmed" && BToA == "confirmed";
}

/// <summary>A move as Vaulty started and follows it.</summary>
public sealed record VaultMoveRow(string Id, Guid TenantId, string TenantName, Guid? ProtectedObjectId, string? ObjectName, Guid FromVault, Guid ToVault,
    string Status, DateTimeOffset StartedAt, string StartedBy, DateTimeOffset? MovedAt, DateTimeOffset? CleanedAt, long Objects, long Bytes, string? Error)
{
    public bool Active => Status == "moving";
}

/// <summary>
/// Moving a tenant, or one protected object, from one vault to another. Vaulty only asks: it proposes the vaults to each
/// other (an operator confirms on each console), asks the first vault to start a move and the second to receive it, and
/// follows. The vaults do the rest between themselves: the second copies and checks everything and signs a receipt, and
/// only with that receipt does the first let go. Vaulty then moves the placement and, as garbage collection, removes the
/// first vault's copy as far as that vault allows.
/// </summary>
public sealed class VaultMoves(NpgsqlDataSource dataSource, StorageClientFactory factory, VaultPlacement placement, TimeProvider clock, ILogger<VaultMoves> logger)
{
    public const string AlertKind = "vault.move";
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    /// <summary>For every two paired vaults: whether each knows and confirmed the other.</summary>
    public async Task<IReadOnlyList<VaultPeering>> PeeringAsync(CancellationToken cancellationToken = default)
    {
        var vaults = await VaultsAsync(cancellationToken).ConfigureAwait(false);
        var known = new Dictionary<Guid, (VaultIdentityDto Identity, IReadOnlyList<PeerDto> Peers)?>();
        var errors = new Dictionary<Guid, string>();
        foreach (var vault in vaults)
        {
            try
            {
                known[vault.Id] = await WithAsync(vault, VaultRoleNames.Reader, async api =>
                    (await api.IdentityAsync(cancellationToken).ConfigureAwait(false), await api.PeersAsync(cancellationToken).ConfigureAwait(false)), cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception ex) when (Unreachable(ex))
            {
                known[vault.Id] = null;
                errors[vault.Id] = ex.Message;
            }
        }
        var result = new List<VaultPeering>();
        for (var i = 0; i < vaults.Count; i++)
        {
            for (var j = i + 1; j < vaults.Count; j++)
            {
                var (a, b) = (vaults[i], vaults[j]);
                var (ka, kb) = (known[a.Id], known[b.Id]);
                string? State((VaultIdentityDto Identity, IReadOnlyList<PeerDto> Peers)? on, (VaultIdentityDto Identity, IReadOnlyList<PeerDto> Peers)? other) =>
                    on is null || other is null ? null : on.Value.Peers.FirstOrDefault(p => p.Thumbprint == other.Value.Identity.PeerThumbprint)?.State ?? "unknown";
                var error = errors.TryGetValue(a.Id, out var ea) ? $"{a.Label}: {ea}" : errors.TryGetValue(b.Id, out var eb) ? $"{b.Label}: {eb}" : null;
                result.Add(new VaultPeering(a, b, State(ka, kb), State(kb, ka), ka?.Identity.Fingerprint, kb?.Identity.Fingerprint, error));
            }
        }
        return result;
    }

    /// <summary>
    /// Proposes every paired vault to every other one that does not know it yet. A vault trusts a proposed peer for nothing
    /// until an operator confirms its fingerprint on that vault's console. Returns the number of proposals made.
    /// </summary>
    public async Task<int> ProposePeersAsync(Guid organizationId, string actor, CancellationToken cancellationToken = default)
    {
        var vaults = await VaultsAsync(cancellationToken).ConfigureAwait(false);
        var identities = new Dictionary<Guid, VaultIdentityDto>();
        foreach (var vault in vaults)
        {
            identities[vault.Id] = await WithAsync(vault, VaultRoleNames.Reader, api => api.IdentityAsync(cancellationToken), cancellationToken).ConfigureAwait(false);
        }
        var proposed = 0;
        foreach (var on in vaults)
        {
            var peers = await WithAsync(on, VaultRoleNames.Reader, api => api.PeersAsync(cancellationToken), cancellationToken).ConfigureAwait(false);
            foreach (var other in vaults.Where(v => v.Id != on.Id))
            {
                var identity = identities[other.Id];
                if (peers.Any(p => p.Thumbprint == identity.PeerThumbprint)) continue;
                // The server thumbprint Vaulty pinned when pairing, not the one the vault reports: a vault cannot vouch for itself.
                await WithAsync(on, VaultRoleNames.Admin, api => api.ProposePeerAsync(
                    new PeerProposalDto(other.ServerName, other.Address, other.ServerThumbprint, identity.PeerCertificate), cancellationToken), cancellationToken)
                    .ConfigureAwait(false);
                proposed++;
            }
        }
        if (proposed > 0)
        {
            await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
            await AuditLog.WriteAsync(session, actor, "vault.peers_proposed", null,
                new { vaults = vaults.Select(v => new { v.Id, name = v.ServerName, fingerprint = identities[v.Id].Fingerprint }), proposals = proposed },
                cancellationToken).ConfigureAwait(false);
            await session.CommitAsync(cancellationToken).ConfigureAwait(false);
        }
        return proposed;
    }

    /// <summary>The protected objects of a tenant that have backups, with the vault each lives on (null: with its tenant).</summary>
    public async Task<IReadOnlyList<(Guid Id, string Name, string Kind, Guid? Vault)>> ObjectsAsync(Guid organizationId, Guid tenantId,
        CancellationToken cancellationToken = default)
    {
        await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
        return (await session.Connection.QueryAsync<(Guid Id, string Name, string Kind, Guid? Vault)>(new CommandDefinition(
            """
            SELECT o.id, o.display_name, o.kind, p.vault_id
              FROM vaulty.protected_objects o LEFT JOIN vaulty.vault_object_placements p ON p.protected_object_id = o.id
             WHERE o.tenant_id = @tenantId AND o.last_snapshot_id IS NOT NULL
             ORDER BY o.kind, o.display_name
            """, new { tenantId }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false)).ToList();
    }

    /// <summary>The moves of an organization, newest first.</summary>
    public async Task<IReadOnlyList<VaultMoveRow>> ListAsync(Guid organizationId, CancellationToken cancellationToken = default)
    {
        await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
        return await ListAsync(session, null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Starts moving a tenant, or one protected object of it, to another vault: the vault that holds it now starts the move
    /// and the other receives it. Refuses (with the vault's reason) when either vault does. Audited.
    /// </summary>
    public async Task<VaultMoveRow> StartAsync(Guid organizationId, Guid tenantId, Guid? protectedObjectId, Guid toVault, string actor,
        CancellationToken cancellationToken = default)
    {
        var settings = await factory.SettingsAsync(cancellationToken).ConfigureAwait(false);
        if (settings is not { IsVault: true }) throw new InvalidOperationException("The storage of this installation is not a vault.");
        var target = settings.FindVault(toVault) ?? throw new InvalidOperationException("That vault is not paired.");
        var layout = await placement.LayoutAsync(tenantId, place: false, cancellationToken).ConfigureAwait(false)
                     ?? throw new InvalidOperationException("No vault holds this tenant yet; it is placed at its first backup.");
        VaultSettings from;
        if (protectedObjectId is { } objectId)
        {
            if (layout.Objects.ContainsKey(objectId))
            {
                throw new InvalidOperationException("This protected object already lives on another vault than its tenant. Moving it again is not supported yet.");
            }
            from = layout.Vault;
        }
        else
        {
            if (layout.Split) throw new InvalidOperationException("This tenant is split over several vaults. A split tenant cannot move as a whole.");
            from = layout.Vault;
        }
        if (from.Id == target.Id) throw new InvalidOperationException($"This already lives on {target.Label}.");

        await using (var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false))
        {
            var active = await session.Connection.ExecuteScalarAsync<bool>(new CommandDefinition(
                "SELECT EXISTS (SELECT 1 FROM vaulty.vault_moves WHERE tenant_id = @tenantId AND status = 'moving')", new { tenantId }, session.Transaction,
                cancellationToken: cancellationToken)).ConfigureAwait(false);
            if (active) throw new InvalidOperationException("A move of this tenant is already under way.");
            if (protectedObjectId is { } o && !await session.Connection.ExecuteScalarAsync<bool>(new CommandDefinition(
                    "SELECT EXISTS (SELECT 1 FROM vaulty.protected_objects WHERE id = @o AND tenant_id = @tenantId)", new { o, tenantId }, session.Transaction,
                    cancellationToken: cancellationToken)).ConfigureAwait(false))
            {
                throw new InvalidOperationException("That protected object does not belong to this tenant.");
            }
        }

        var fromIdentity = await WithAsync(from, VaultRoleNames.Reader, api => api.IdentityAsync(cancellationToken), cancellationToken).ConfigureAwait(false);
        var toIdentity = await WithAsync(target, VaultRoleNames.Reader, api => api.IdentityAsync(cancellationToken), cancellationToken).ConfigureAwait(false);
        MoveDto move;
        try
        {
            move = await WithAsync(from, VaultRoleNames.Admin, api => api.StartMoveAsync(new StartMoveRequest(tenantId, protectedObjectId, toIdentity.PeerThumbprint),
                cancellationToken), cancellationToken).ConfigureAwait(false);
        }
        catch (VaultMoveRefusedException ex)
        {
            throw new InvalidOperationException(Explain(ex, from));
        }
        try
        {
            await WithAsync(target, VaultRoleNames.Admin, api => api.ReceiveMoveAsync(new ReceiveMoveRequest(move.Id, tenantId, protectedObjectId, fromIdentity.PeerThumbprint),
                cancellationToken), cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is VaultMoveRefusedException || Unreachable(ex))
        {
            // The receiving vault did not take it: the first vault stops the move again, nothing moved.
            try
            {
                await WithAsync(from, VaultRoleNames.Admin, api => api.CancelMoveAsync(move.Id, cancellationToken), cancellationToken).ConfigureAwait(false);
            }
            catch (Exception cancel) when (cancel is VaultMoveRefusedException || Unreachable(cancel))
            {
                logger.LogWarning(cancel, "Could not cancel move {Move} on {Vault}", move.Id, from.Label);
            }
            throw new InvalidOperationException(ex is VaultMoveRefusedException refused ? Explain(refused, target) : $"{target.Label} cannot be reached: {ex.Message}");
        }

        await using (var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false))
        {
            await session.Connection.ExecuteAsync(new CommandDefinition(
                """
                INSERT INTO vaulty.vault_moves (id, organization_id, tenant_id, protected_object_id, from_vault, to_vault, started_at, started_by)
                VALUES (@id, @organizationId, @tenantId, @protectedObjectId, @from, @to, @now, @actor)
                """, new { id = move.Id, organizationId, tenantId, protectedObjectId, from = from.Id, to = target.Id, now = clock.GetUtcNow(), actor },
                session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
            await AuditLog.WriteAsync(session, actor, "vault.move_started", $"tenant:{tenantId}",
                new { move = move.Id, protected_object = protectedObjectId, from = from.Id, to = target.Id }, cancellationToken).ConfigureAwait(false);
            var started = (await ListAsync(session, move.Id, cancellationToken).ConfigureAwait(false))[0];
            await session.CommitAsync(cancellationToken).ConfigureAwait(false);
            logger.LogInformation("Started move {Move} of tenant {Tenant} from {From} to {To}", move.Id, tenantId, from.Label, target.Label);
            return started;
        }
    }

    /// <summary>
    /// Cancels a move while the vaults still allow it (the first vault, before it took a receipt). Audited.
    /// </summary>
    public async Task CancelAsync(Guid organizationId, string moveId, string actor, CancellationToken cancellationToken = default)
    {
        await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
        var row = (await ListAsync(session, moveId, cancellationToken).ConfigureAwait(false)).FirstOrDefault(r => r.Active)
                  ?? throw new InvalidOperationException("This move is not under way.");
        var from = await VaultAsync(row.FromVault, cancellationToken).ConfigureAwait(false);
        try
        {
            await WithAsync(from, VaultRoleNames.Admin, api => api.CancelMoveAsync(moveId, cancellationToken), cancellationToken).ConfigureAwait(false);
        }
        catch (VaultMoveRefusedException ex)
        {
            throw new InvalidOperationException(Explain(ex, from));
        }
        await AuditLog.WriteAsync(session, actor, "vault.move_cancel_requested", $"tenant:{row.TenantId}", new { move = moveId }, cancellationToken).ConfigureAwait(false);
        await session.CommitAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Follows every move under way: when both vaults completed it, the placement moves (and for a protected object its
    /// chunk index on the new vault is seeded with what was copied); when a vault ended it otherwise, it is closed with an
    /// alert. Returns the number of moves that changed.
    /// </summary>
    public async Task<int> FollowAsync(CancellationToken cancellationToken = default)
    {
        var changed = 0;
        foreach (var organizationId in await OrganizationsAsync(cancellationToken).ConfigureAwait(false))
        {
            List<VaultMoveRow> active;
            await using (var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false))
            {
                active = (await ListAsync(session, null, cancellationToken).ConfigureAwait(false)).Where(r => r.Active).ToList();
            }
            foreach (var row in active)
            {
                try
                {
                    if (await FollowOneAsync(organizationId, row, cancellationToken).ConfigureAwait(false)) changed++;
                }
                catch (Exception ex) when (Unreachable(ex) || ex is NpgsqlException)
                {
                    logger.LogWarning(ex, "Could not follow move {Move} yet", row.Id);
                }
            }
        }
        return changed;
    }

    private async Task<bool> FollowOneAsync(Guid organizationId, VaultMoveRow row, CancellationToken cancellationToken)
    {
        var from = await VaultAsync(row.FromVault, cancellationToken).ConfigureAwait(false);
        var to = await VaultAsync(row.ToVault, cancellationToken).ConfigureAwait(false);
        var source = await WithAsync(from, VaultRoleNames.Reader, api => api.MoveAsync(row.Id, cancellationToken), cancellationToken).ConfigureAwait(false);
        var destination = await WithAsync(to, VaultRoleNames.Reader, api => api.MoveAsync(row.Id, cancellationToken), cancellationToken).ConfigureAwait(false);
        var now = clock.GetUtcNow();
        if (source is { Status: "completed" } && destination is { Status: "completed" } && source.ReceiptSha256 == destination.ReceiptSha256)
        {
            await placement.SyncFromVaultsAsync(row.TenantId, "system:placement", cancellationToken).ConfigureAwait(false);
            await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
            if (row.ProtectedObjectId is not null) await SeedChunkIndexAsync(session, organizationId, row.TenantId, to, cancellationToken).ConfigureAwait(false);
            await session.Connection.ExecuteAsync(new CommandDefinition(
                """
                UPDATE vaulty.vault_moves SET status = 'moved', moved_at = @now, objects = @objects, bytes = @bytes, receipt_sha256 = @receipt, error = NULL
                 WHERE id = @id AND status = 'moving'
                """, new { id = row.Id, now, objects = source.Objects, bytes = source.Bytes, receipt = source.ReceiptSha256 }, session.Transaction,
                cancellationToken: cancellationToken)).ConfigureAwait(false);
            await session.Connection.ExecuteAsync(new CommandDefinition(
                "UPDATE vaulty.alerts SET resolved_at = @now WHERE tenant_id = @tenantId AND kind = @kind AND resolved_at IS NULL",
                new { now, tenantId = row.TenantId, kind = AlertKind }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
            await AuditLog.WriteAsync(session, "system:placement", "vault.move_completed", $"tenant:{row.TenantId}",
                new { move = row.Id, protected_object = row.ProtectedObjectId, from = from.Id, to = to.Id, objects = source.Objects, bytes = source.Bytes,
                    receipt_sha256 = source.ReceiptSha256 }, cancellationToken).ConfigureAwait(false);
            await session.CommitAsync(cancellationToken).ConfigureAwait(false);
            placement.Forget(row.TenantId);
            logger.LogInformation("Move {Move} of tenant {Tenant} completed: {Objects} objects on {To}", row.Id, row.TenantId, source.Objects, to.Label);
            return true;
        }
        var ended = source?.Status is "cancelled" or "failed" ? source : destination?.Status is "cancelled" or "failed" ? destination : null;
        if (ended is not null || source is null)
        {
            var status = ended?.Status == "failed" ? "failed" : "cancelled";
            var error = ended?.Error ?? (source is null ? $"{from.Label} does not know this move." : null);
            await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
            await session.Connection.ExecuteAsync(new CommandDefinition(
                "UPDATE vaulty.vault_moves SET status = @status, error = @error WHERE id = @id AND status = 'moving'",
                new { id = row.Id, status, error }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
            if (status == "failed")
            {
                await Alerts.RaiseAsync(session, row.TenantId, row.ProtectedObjectId, AlertKind, "warning",
                    $"Moving to {to.Label} stopped: {error} Nothing moved; the data stays on {from.Label}.", new { move = row.Id }, cancellationToken, publishEvent: false)
                    .ConfigureAwait(false);
            }
            await AuditLog.WriteAsync(session, "system:placement", $"vault.move_{status}", $"tenant:{row.TenantId}", new { move = row.Id, error }, cancellationToken)
                .ConfigureAwait(false);
            await session.CommitAsync(cancellationToken).ConfigureAwait(false);
            return true;
        }
        // Still under way: keep the counts and the last error of either vault for the portal.
        var progress = destination ?? source;
        var message = destination?.Error ?? source.Error;
        await using (var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false))
        {
            await session.Connection.ExecuteAsync(new CommandDefinition(
                "UPDATE vaulty.vault_moves SET objects = @objects, bytes = @bytes, error = @message WHERE id = @id AND status = 'moving'",
                new { id = row.Id, objects = progress.Objects, bytes = progress.Bytes, message }, session.Transaction, cancellationToken: cancellationToken))
                .ConfigureAwait(false);
            await session.CommitAsync(cancellationToken).ConfigureAwait(false);
        }
        return false;
    }

    /// <summary>
    /// After a protected object moved: the chunks of the packs the new vault received are known there, so the object's
    /// next backup there deduplicates against them.
    /// </summary>
    private async Task SeedChunkIndexAsync(OrganizationSession session, Guid organizationId, Guid tenantId, VaultSettings vault, CancellationToken cancellationToken)
    {
        var packs = new List<string>();
        using (var store = await factory.CreateVaultStoreAsync(vault, VaultRoleNames.Reader, cancellationToken).ConfigureAwait(false))
        {
            await foreach (var o in store.ListAsync($"tenants/{tenantId:D}/packs/", cancellationToken).ConfigureAwait(false)) packs.Add(o.Key);
        }
        foreach (var batch in packs.Chunk(1000))
        {
            await session.Connection.ExecuteAsync(new CommandDefinition(
                """
                INSERT INTO vaulty.vault_chunk_index (organization_id, tenant_id, vault_id, chunk_hash, pack_id, "offset", length, plaintext_length)
                SELECT c.organization_id, c.tenant_id, @vault, c.chunk_hash, c.pack_id, c."offset", c.length, c.plaintext_length
                  FROM vaulty.chunk_index c JOIN vaulty.packs p ON p.id = c.pack_id
                 WHERE c.tenant_id = @tenantId AND p.tenant_id = @tenantId AND p.object_key = ANY(@keys) AND p.state <> 'deleted'
                ON CONFLICT (tenant_id, vault_id, chunk_hash) DO NOTHING
                """, new { vault = vault.Id, tenantId, keys = batch }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
        }
        _ = organizationId;
    }

    /// <summary>
    /// Garbage collection after moves: on the vault a tenant or protected object moved away from, removes what that vault
    /// now allows (it lists only what the move covered and nothing still claimed there). Packs removed from the tenant's
    /// own vault are recorded, so backups there no longer deduplicate against them. A move is cleaned up when the vault
    /// lists nothing more.
    /// Returns the number of objects removed.
    /// </summary>
    public async Task<int> CleanUpAsync(CancellationToken cancellationToken = default)
    {
        var removed = 0;
        foreach (var organizationId in await OrganizationsAsync(cancellationToken).ConfigureAwait(false))
        {
            List<VaultMoveRow> moved;
            await using (var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false))
            {
                moved = (await ListAsync(session, null, cancellationToken).ConfigureAwait(false)).Where(r => r.Status == "moved").ToList();
            }
            foreach (var row in moved)
            {
                try
                {
                    removed += await CleanUpOneAsync(organizationId, row, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (Unreachable(ex) || ex is NpgsqlException)
                {
                    logger.LogWarning(ex, "Could not clean up after move {Move} yet", row.Id);
                }
            }
        }
        return removed;
    }

    private async Task<int> CleanUpOneAsync(Guid organizationId, VaultMoveRow row, CancellationToken cancellationToken)
    {
        var from = await VaultAsync(row.FromVault, cancellationToken).ConfigureAwait(false);
        var deleted = new List<string>();
        var refused = 0;
        using (var store = await factory.CreateVaultStoreAsync(from, VaultRoleNames.Gc, cancellationToken).ConfigureAwait(false))
        {
            string? after = null;
            do
            {
                var page = await WithAsync(from, VaultRoleNames.Gc, api => api.MoveDeletableAsync(row.Id, after, 1000, cancellationToken), cancellationToken)
                    .ConfigureAwait(false);
                foreach (var key in page.Keys)
                {
                    try
                    {
                        await store.DeleteAsync(key, cancellationToken).ConfigureAwait(false);
                        deleted.Add(key);
                    }
                    catch (ObjectLockedException)
                    {
                        refused++; // claimed again meanwhile (a backup on this vault uses it): it stays
                    }
                    catch (ObjectNotFoundException)
                    {
                        deleted.Add(key);
                    }
                }
                after = page.Next;
            }
            while (after is not null);
        }
        var now = clock.GetUtcNow();
        await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
        var packs = deleted.Where(k => k.Contains("/packs/", StringComparison.Ordinal)).ToArray();
        if (row.ProtectedObjectId is not null && packs.Length > 0)
        {
            // These packs left the tenant's own vault: a backup there no longer deduplicates against them (reading still
            // finds them, on the vault the object moved to).
            await session.Connection.ExecuteAsync(new CommandDefinition(
                """
                INSERT INTO vaulty.vault_moved_packs (organization_id, tenant_id, pack_id, vault_id, moved_at)
                SELECT p.organization_id, p.tenant_id, p.id, @to, @now FROM vaulty.packs p WHERE p.tenant_id = @tenantId AND p.object_key = ANY(@packs)
                ON CONFLICT (pack_id) DO NOTHING
                """, new { tenantId = row.TenantId, packs, to = row.ToVault, now }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
        }
        if (deleted.Count == 0 && refused == 0)
        {
            await session.Connection.ExecuteAsync(new CommandDefinition(
                "UPDATE vaulty.vault_moves SET status = 'cleaned', cleaned_at = @now WHERE id = @id AND status = 'moved'", new { id = row.Id, now },
                session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
            await AuditLog.WriteAsync(session, "system:gc", "vault.move_cleaned", $"tenant:{row.TenantId}", new { move = row.Id, vault = from.Id }, cancellationToken)
                .ConfigureAwait(false);
        }
        else if (deleted.Count > 0)
        {
            await AuditLog.WriteAsync(session, "system:gc", "vault.move_cleanup", $"tenant:{row.TenantId}",
                new { move = row.Id, vault = from.Id, removed = deleted.Count, kept = refused }, cancellationToken).ConfigureAwait(false);
        }
        await session.CommitAsync(cancellationToken).ConfigureAwait(false);
        return deleted.Count;
    }

    private static async Task<List<VaultMoveRow>> ListAsync(OrganizationSession session, string? id, CancellationToken cancellationToken)
    {
        var rows = await session.Connection.QueryAsync<(string Id, Guid TenantId, string TenantName, Guid? ProtectedObjectId, string? ObjectName, Guid FromVault,
            Guid ToVault, string Status, DateTime StartedAt, string StartedBy, DateTime? MovedAt, DateTime? CleanedAt, long Objects, long Bytes, string? Error)>(
            new CommandDefinition(
                """
                SELECT m.id, m.tenant_id, coalesce(t.display_name, ''), m.protected_object_id, o.display_name, m.from_vault, m.to_vault, m.status,
                       m.started_at, m.started_by, m.moved_at, m.cleaned_at, m.objects, m.bytes, m.error
                  FROM vaulty.vault_moves m JOIN vaulty.tenants t ON t.id = m.tenant_id
                  LEFT JOIN vaulty.protected_objects o ON o.id = m.protected_object_id
                 WHERE @id::text IS NULL OR m.id = @id
                 ORDER BY m.started_at DESC LIMIT 200
                """, new { id }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
        static DateTimeOffset Utc(DateTime d) => new(DateTime.SpecifyKind(d, DateTimeKind.Utc));
        return rows.Select(r => new VaultMoveRow(r.Id, r.TenantId, r.TenantName, r.ProtectedObjectId, r.ObjectName, r.FromVault, r.ToVault, r.Status,
            Utc(r.StartedAt), r.StartedBy, r.MovedAt is { } m ? Utc(m) : null, r.CleanedAt is { } c ? Utc(c) : null, r.Objects, r.Bytes, r.Error)).ToList();
    }

    private async Task<IReadOnlyList<Guid>> OrganizationsAsync(CancellationToken cancellationToken)
    {
        var settings = await factory.SettingsAsync(cancellationToken).ConfigureAwait(false);
        if (settings is not { IsVault: true } || settings.AllVaults.Count < 2) return [];
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        return (await connection.QueryAsync<Guid>(new CommandDefinition("SELECT vaulty.active_organization_ids()", cancellationToken: cancellationToken))
            .ConfigureAwait(false)).ToList();
    }

    private async Task<IReadOnlyList<VaultSettings>> VaultsAsync(CancellationToken cancellationToken)
    {
        var settings = await factory.SettingsAsync(cancellationToken).ConfigureAwait(false);
        return settings is { IsVault: true } ? settings.AllVaults : [];
    }

    private async Task<VaultSettings> VaultAsync(Guid id, CancellationToken cancellationToken)
    {
        var settings = await factory.SettingsAsync(cancellationToken).ConfigureAwait(false);
        return settings?.FindVault(id) ?? throw new InvalidOperationException($"Vault {id} is not paired.");
    }

    private async Task<T> WithAsync<T>(VaultSettings vault, string role, Func<VaultApi, Task<T>> action, CancellationToken cancellationToken)
    {
        var connection = await factory.VaultConnectionAsync(vault, role, cancellationToken).ConfigureAwait(false);
        using var certificate = connection.ClientCertificate;
        using var http = connection.CreateHttpClient(Timeout);
        return await action(new VaultApi(http)).ConfigureAwait(false);
    }

    private static bool Unreachable(Exception ex) =>
        ex is HttpRequestException or ObjectStoreException or TaskCanceledException or System.Security.Cryptography.CryptographicException;

    private static string Explain(VaultMoveRefusedException ex, VaultSettings vault) => ex.Error switch
    {
        "unknown-peer" => $"{vault.Label} does not trust the other vault yet. Propose the vaults to each other and confirm the fingerprints on both consoles.",
        "move-active" => $"{vault.Label} already has a move of this tenant under way.",
        "tenant-split" => "This tenant is split over several vaults and cannot move as a whole.",
        "tenant-present" or "object-present" => $"{vault.Label} already holds this.",
        "tenant-left" => $"This tenant left {vault.Label}; it cannot come back there.",
        _ => $"{vault.Label} refused: {ex.Message}",
    };
}
