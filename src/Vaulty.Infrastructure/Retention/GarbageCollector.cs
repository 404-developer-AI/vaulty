using System.Text.Json;
using Dapper;
using Npgsql;
using Vaulty.Core.Abstractions;
using Vaulty.Infrastructure.Audit;
using Vaulty.Infrastructure.Backup;
using Vaulty.Infrastructure.Database;
using Vaulty.Infrastructure.Storage;
using Vaulty.Repository.Engine;
using Vaulty.Repository.Format;

namespace Vaulty.Infrastructure.Retention;

public sealed record GcOptions
{
    /// <summary>A run that would remove more than this share of a tenant's stored bytes is refused (kill switch).</summary>
    public double MaxDeleteFraction { get; init; } = 0.25;

    /// <summary>Largest accepted difference between this host's clock and the database clock.</summary>
    public TimeSpan MaxClockSkew { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>Data of failed backups is kept this long before it counts as unreferenced.</summary>
    public TimeSpan FailedBackupGrace { get; init; } = TimeSpan.FromDays(7);

    /// <summary>The independent clock this host's clock is compared with; null means the database clock.</summary>
    public Func<CancellationToken, Task<DateTimeOffset>>? ReferenceClock { get; init; }
}

/// <param name="ObjectsDeleted">Protected objects whose backup data was deleted on request in this run (or would be, in a dry run).</param>
/// <param name="TenantReleased">A leaving tenant that the vault released in this run, or would be purged.</param>
/// <param name="KeysShredded">The tenant's keys were destroyed in this run.</param>
/// <param name="Note">What still waits, such as the vault's key helper.</param>
/// <param name="RowsPurged">Database rows of a purged tenant or of deleted snapshots removed in this run.</param>
/// <param name="TenantPurged">The tenant's rows are gone now; only its minimal record and its audit log remain.</param>
/// <param name="PurgeDue">In a dry run: a real run has database rows to purge, or may have.</param>
public sealed record GcReport(
    Guid RunId, bool DryRun, string State, string? Reason, int SnapshotsExpired, int LiveSnapshots, int PacksDeleted, long BytesDeleted,
    int PacksWaitingForLock, int PacksLocked, int ManifestsDeleted, int ItemRowsDeleted, long TenantBytes, IReadOnlyList<string> SampleKeys,
    int ObjectsDeleted = 0, bool TenantReleased = false, bool KeysShredded = false, string? Note = null, long RowsPurged = 0, bool TenantPurged = false,
    bool PurgeDue = false);

/// <summary>
/// Garbage collection of one tenant, mark and sweep. Mark: snapshots outside retention (never under legal hold, and never
/// the newest snapshot of an object that still exists) expire; everything a remaining snapshot references is live. Sweep:
/// packs, index files, manifests and snapshot roots that nothing live references and whose Object Lock has expired are
/// deleted with the garbage-collection identity, the only one that may delete. Refuses to run when the clocks disagree,
/// while a backup of the tenant runs, or when a run would remove more than the kill-switch share of the tenant.
/// A protected object whose backup data an administrator asked to delete, once that date has come, loses every snapshot
/// whatever its retention; such a run is not held back by the kill switch, since the deletion was asked for. Its item
/// rows and failure records are removed and the object is reset, so a later backup starts from scratch.
/// With deletable storage (no Object Lock on the backup bucket) the recorded lock dates are not binding: unreferenced data
/// is removed at once.
/// On a vault the vault has the last word: it reads with the reader certificate, a requested deletion of a protected object
/// waits until the vault has released it (or its retention has ended), and a leaving tenant is only purged once the vault
/// has released it. Then everything of the tenant is removed and its keys are destroyed, in the database and on the vault
/// (crypto-shredding).
/// With other storage a deleted tenant's data goes as its retention and lock end; once storage holds nothing of it but
/// its key files, its keys are destroyed in the database too.
/// Once its keys are destroyed the database rows of a tenant are purged, with the history of its workflow runs (see
/// <see cref="DatabasePurge"/>); a purged tenant is never touched again. The rows of the snapshots of a protected object
/// whose backup data was deleted on request go once storage no longer holds any of them.
/// </summary>
public sealed class GarbageCollector(NpgsqlDataSource dataSource, IBackupStorage storage, TenantKeyProvider keys, TimeProvider clock, GcOptions? options = null,
    IVaultControl? vault = null, IWorkflowHistory? workflows = null)
{
    private readonly GcOptions _options = options ?? new GcOptions();
    private readonly DatabasePurge _purge = new(dataSource, workflows);

    public async Task<GcReport> RunAsync(Guid organizationId, Guid tenantId, bool dryRun, CancellationToken cancellationToken = default, Action? heartbeat = null)
    {
        var runId = Guid.CreateVersion7();
        var now = clock.GetUtcNow();
        var store = await storage.TenantStoreAsync(tenantId, cancellationToken).ConfigureAwait(false);
        var readStore = await storage.TenantReadStoreAsync(tenantId, cancellationToken).ConfigureAwait(false);
        var onVault = vault is not null && await vault.IsVaultAsync(cancellationToken).ConfigureAwait(false);
        var tenantRow = await TenantRowAsync(organizationId, tenantId, cancellationToken).ConfigureAwait(false);
        if (tenantRow.PurgedAt is not null) return new GcReport(runId, dryRun, "succeeded", null, 0, 0, 0, 0, 0, 0, 0, 0, 0, []);
        if (tenantRow.ShreddedAt is not null)
        {
            // Nothing of a shredded tenant can be read; there is nothing left to collect but its database rows.
            if (dryRun || tenantRow.Held) return new GcReport(runId, dryRun, "succeeded", null, 0, 0, 0, 0, 0, 0, 0, 0, 0, [], PurgeDue: !tenantRow.Held);
            var purge = await _purge.PurgeTenantAsync(organizationId, tenantId, runId, heartbeat, cancellationToken).ConfigureAwait(false);
            return new GcReport(runId, dryRun, "succeeded", null, 0, 0, 0, 0, 0, 0, 0, 0, 0, [], Note: purge.Note, RowsPurged: purge.Rows, TenantPurged: purge.Purged);
        }
        await using (var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false))
        {
            DateTimeOffset reference;
            if (_options.ReferenceClock is { } referenceClock)
            {
                reference = await referenceClock(cancellationToken).ConfigureAwait(false);
            }
            else
            {
                var databaseNow = await session.Connection.ExecuteScalarAsync<DateTime>(new CommandDefinition("SELECT now()", transaction: session.Transaction,
                    cancellationToken: cancellationToken)).ConfigureAwait(false);
                reference = new DateTimeOffset(DateTime.SpecifyKind(databaseNow, DateTimeKind.Utc));
            }
            var skew = (now - reference).Duration();
            await session.Connection.ExecuteAsync(new CommandDefinition(
                "INSERT INTO vaulty.gc_runs (id, organization_id, tenant_id, dry_run, started_at) VALUES (@runId, @organizationId, @tenantId, @dryRun, @now)",
                new { runId, organizationId, tenantId, dryRun, now }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
            await session.CommitAsync(cancellationToken).ConfigureAwait(false);
            if (skew > _options.MaxClockSkew)
            {
                return await RefuseAsync(organizationId, runId, dryRun, $"The clock of this host differs {skew.TotalMinutes:F0} minutes from the database clock.",
                    cancellationToken).ConfigureAwait(false);
            }
        }

        var objectLock = await storage.ObjectLockAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyList<Vaulty.Vault.ReleaseDto> releases = [];
        var tenantReleasedNow = false;
        if (onVault)
        {
            releases = await vault!.ReleasesAsync(tenantId, cancellationToken).ConfigureAwait(false);
            if (tenantRow is { State: "deletion_requested", ReleaseId: { } releaseId } && releases.Any(r => r.Id == releaseId && r.Status == "applied"))
            {
                tenantReleasedNow = true;
                if (!dryRun) await RecordTenantReleasedAsync(organizationId, tenantId, releaseId, cancellationToken).ConfigureAwait(false);
                tenantRow = tenantRow with { State = "deleted", ReleasedAt = now.UtcDateTime };
            }
        }
        // A leaving tenant on a vault goes as a whole, once the vault has released it.
        var releasedTenant = onVault && tenantRow is { State: "deleted", ReleasedAt: not null, Held: false };
        var plan = await PlanAsync(readStore, organizationId, tenantId, now, releasedTenant, onVault ? releases : null, cancellationToken).ConfigureAwait(false);
        if (plan.RunningBackups > 0)
        {
            return await RefuseAsync(organizationId, runId, dryRun, "A backup of this tenant is running; garbage collection waits for it.", cancellationToken)
                .ConfigureAwait(false);
        }
        // On a vault the vault decides from its own claims (a deletion it refuses is counted as locked); the lock date in the
        // database is what the pack was written with, not what the vault knows now.
        var deletable = plan.DeadPacks.Where(p => !objectLock || onVault || p.LockUntil <= now).ToList();
        var deletableBytes = deletable.Sum(p => p.Size);
        if (!plan.TenantDeleted && plan.Purged.Count == 0 && plan.TenantBytes > 0 && (double)deletableBytes / plan.TenantBytes > _options.MaxDeleteFraction)
        {
            return await RefuseAsync(organizationId, runId, dryRun,
                $"This run would remove {100.0 * deletableBytes / plan.TenantBytes:F0}% of the tenant's data, more than the limit of {100 * _options.MaxDeleteFraction:F0}%.",
                cancellationToken).ConfigureAwait(false);
        }

        var packsDeleted = 0;
        var locked = 0;
        long bytesDeleted = 0;
        var manifestsDeleted = 0;
        var itemRows = 0;
        if (!dryRun)
        {
            foreach (var pack in deletable)
            {
                cancellationToken.ThrowIfCancellationRequested();
                heartbeat?.Invoke();
                try
                {
                    // The index file first: a pack without index file is found by a rebuild, an index file without pack is not.
                    await DeleteIfPresentAsync(store, readStore, RepositoryLayout.Index(tenantId, pack.Hash), cancellationToken).ConfigureAwait(false);
                    await DeleteIfPresentAsync(store, readStore, pack.ObjectKey, cancellationToken).ConfigureAwait(false);
                }
                catch (ObjectLockedException)
                {
                    // Object Lock disagrees with the database: the storage provider wins, nothing is removed.
                    locked++;
                    continue;
                }
                await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
                await session.Connection.ExecuteAsync(new CommandDefinition(
                    """
                    DELETE FROM vaulty.chunk_index WHERE tenant_id = @tenantId AND pack_id = @id;
                    UPDATE vaulty.packs SET state = 'deleted' WHERE id = @id;
                    """, new { tenantId, pack.Id }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
                await session.CommitAsync(cancellationToken).ConfigureAwait(false);
                packsDeleted++;
                bytesDeleted += pack.Size;
            }
            foreach (var key in plan.DeadManifestKeys.Concat(plan.ExpiredRootKeys))
            {
                try
                {
                    var head = await readStore.HeadAsync(key, cancellationToken).ConfigureAwait(false);
                    if (head is null || (objectLock && !releasedTenant && head.LockUntil > now)) continue;
                    await store.DeleteAsync(key, cancellationToken).ConfigureAwait(false);
                    if (plan.DeadManifestKeys.Contains(key)) manifestsDeleted++;
                }
                catch (ObjectLockedException)
                {
                    locked++;
                }
            }
            await using (var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false))
            {
                await session.Connection.ExecuteAsync(new CommandDefinition(
                    "UPDATE vaulty.snapshots SET state = 'expired' WHERE id = ANY(@ids) AND state IN ('committed', 'partial')",
                    new { ids = plan.ExpiredSnapshots.ToArray() }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
                // Item versions that only expired snapshots held, once none of their chunks remain in a pack that still exists.
                itemRows = await session.Connection.ExecuteAsync(new CommandDefinition(
                    """
                    DELETE FROM vaulty.items i USING unnest(@objects, @limits) AS l(object_id, live_from)
                     WHERE i.tenant_id = @tenantId AND i.protected_object_id = l.object_id AND i.state = 'committed'
                       AND i.deleted_sequence IS NOT NULL AND i.deleted_sequence <= l.live_from
                    """, new { tenantId, objects = plan.LiveFrom.Keys.ToArray(), limits = plan.LiveFrom.Values.ToArray() }, session.Transaction,
                    cancellationToken: cancellationToken)).ConfigureAwait(false);
                if (plan.Purged.Count > 0)
                {
                    // The snapshots are gone, so nothing may still point at the object's items: remove them all, with the
                    // failure records, and reset the object so a later backup is a full one.
                    var purged = plan.Purged.ToArray();
                    itemRows += await session.Connection.ExecuteAsync(new CommandDefinition(
                        "DELETE FROM vaulty.items WHERE tenant_id = @tenantId AND protected_object_id = ANY(@purged)",
                        new { tenantId, purged }, session.Transaction, commandTimeout: 600, cancellationToken: cancellationToken)).ConfigureAwait(false);
                    await session.Connection.ExecuteAsync(new CommandDefinition(
                        """
                        DELETE FROM vaulty.item_failures WHERE tenant_id = @tenantId AND protected_object_id = ANY(@purged);
                        UPDATE vaulty.protected_objects SET data_deleted_at = @now, delta_state = '{}', last_snapshot_id = NULL
                         WHERE tenant_id = @tenantId AND id = ANY(@purged) AND data_deleted_at IS NULL;
                        """, new { tenantId, purged, now }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
                    await BackupDataService.ResolveReleaseAlertAsync(session, tenantId, now, cancellationToken).ConfigureAwait(false);
                    foreach (var objectId in purged)
                    {
                        await AuditLog.WriteAsync(session, "system:gc", "backup.data_deleted", $"object:{objectId}",
                            new { run = runId, tenant = tenantId, object_lock = objectLock }, cancellationToken).ConfigureAwait(false);
                    }
                }
                await AuditLog.WriteAsync(session, "system:gc", "gc.completed", $"tenant:{tenantId}",
                    new { run = runId, packs = packsDeleted, bytes = bytesDeleted, snapshots = plan.ExpiredSnapshots.Count, locked }, cancellationToken).ConfigureAwait(false);
                await session.CommitAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        var shredded = false;
        string? note = null;
        var deletedTenant = tenantRow is { State: "deleted", Held: false };
        if (releasedTenant && !dryRun)
        {
            (shredded, note) = await PurgeAndShredAsync(store, organizationId, tenantId, runId, cancellationToken).ConfigureAwait(false);
        }
        else if (deletedTenant && !dryRun)
        {
            (shredded, note) = await ShredWhenEmptyAsync(store, readStore, onVault, organizationId, tenantId, runId, cancellationToken).ConfigureAwait(false);
        }
        PurgeResult rowPurge;
        if (shredded)
        {
            rowPurge = await _purge.PurgeTenantAsync(organizationId, tenantId, runId, heartbeat, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            heartbeat?.Invoke();
            rowPurge = await _purge.PurgeObjectsAsync(organizationId, tenantId, readStore, runId, dryRun, cancellationToken).ConfigureAwait(false);
        }
        if (rowPurge.Note is not null) note = note is null ? rowPurge.Note : $"{note} {rowPurge.Note}";
        // In a dry run the object purge only says whether it has rows to remove.
        var tenantPurged = !dryRun && rowPurge.Purged;
        var report = new GcReport(runId, dryRun, "succeeded", null, plan.ExpiredSnapshots.Count, plan.LiveSnapshots, dryRun ? deletable.Count : packsDeleted,
            dryRun ? deletableBytes : bytesDeleted, plan.DeadPacks.Count - deletable.Count, locked, dryRun ? plan.DeadManifestKeys.Count : manifestsDeleted, itemRows,
            plan.TenantBytes, deletable.Take(20).Select(p => p.ObjectKey).ToList(), plan.Purged.Count, tenantReleasedNow || releasedTenant, shredded, note,
            rowPurge.Rows, tenantPurged, dryRun && (deletedTenant || rowPurge.Purged));
        // A purged tenant has no run records left to finish.
        if (!tenantPurged) await FinishAsync(organizationId, report, cancellationToken).ConfigureAwait(false);
        return report;
    }

    /// <summary>
    /// A deleted tenant whose backup data has ended (no stored pack, no snapshot that can still be read): removes what
    /// storage still holds of it once its lock allows, then destroys its keys in the database, after which its rows are
    /// purged. Key files stay in storage until their own lock ends; without the database key they hold nothing that opens
    /// the data, which is gone anyway. On a vault that has not released the tenant nothing of it may be left at all, key
    /// files included: such a tenant never stored anything.
    /// </summary>
    private async Task<(bool Shredded, string? Note)> ShredWhenEmptyAsync(IObjectStore store, IObjectStore readStore, bool onVault, Guid organizationId,
        Guid tenantId, Guid runId, CancellationToken cancellationToken)
    {
        await using (var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false))
        {
            var left = await session.Connection.ExecuteScalarAsync<bool>(new CommandDefinition(
                """
                SELECT EXISTS (SELECT 1 FROM vaulty.packs WHERE tenant_id = @tenantId AND state <> 'deleted')
                    OR EXISTS (SELECT 1 FROM vaulty.snapshots WHERE tenant_id = @tenantId AND state IN ('staged', 'committed', 'partial'))
                """, new { tenantId }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
            if (left) return (false, null);
        }
        var keysPrefix = $"tenants/{tenantId:D}/keys/";
        var keyFiles = 0;
        var leftovers = new List<string>();
        await foreach (var info in readStore.ListAsync($"tenants/{tenantId:D}/", cancellationToken).ConfigureAwait(false))
        {
            if (info.Key.StartsWith(keysPrefix, StringComparison.Ordinal)) keyFiles++;
            else leftovers.Add(info.Key);
        }
        if (onVault && (keyFiles > 0 || leftovers.Count > 0))
        {
            return (false, "Objects of this tenant are still on the vault; they go once the vault releases the tenant.");
        }
        var remaining = 0;
        foreach (var key in leftovers)
        {
            try
            {
                await store.DeleteAsync(key, cancellationToken).ConfigureAwait(false);
            }
            catch (ObjectLockedException)
            {
                remaining++;
            }
        }
        if (remaining > 0) return (false, $"{Core.Text.Units.Count(remaining, "object")} of the tenant {(remaining == 1 ? "is" : "are")} still locked in storage; its database rows follow once they are gone.");

        await using (var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false))
        {
            var versions = await session.Connection.ExecuteScalarAsync<int>(new CommandDefinition(
                "SELECT vaulty.shred_tenant_keys(@tenantId)", new { tenantId }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
            await AuditLog.WriteAsync(session, "system:gc", "tenant.keys_shredded", $"tenant:{tenantId}",
                new { run = runId, key_versions = versions, key_files_left_in_storage = keyFiles }, cancellationToken).ConfigureAwait(false);
            await session.CommitAsync(cancellationToken).ConfigureAwait(false);
        }
        keys.Forget(tenantId);
        return (true, null);
    }

    private sealed record DeadPack(Guid Id, string Hash, string ObjectKey, long Size, DateTimeOffset LockUntil);

    private sealed record Plan(List<Guid> ExpiredSnapshots, int LiveSnapshots, Dictionary<Guid, long> LiveFrom, List<DeadPack> DeadPacks,
        HashSet<string> DeadManifestKeys, List<string> ExpiredRootKeys, long TenantBytes, int RunningBackups, bool TenantDeleted, HashSet<Guid> Purged);

    private async Task<Plan> PlanAsync(IObjectStore store, Guid organizationId, Guid tenantId, DateTimeOffset now, bool releasedTenant,
        IReadOnlyList<Vaulty.Vault.ReleaseDto>? vaultReleases, CancellationToken cancellationToken)
    {
        await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
        var tenant = await session.Connection.QuerySingleAsync<(string State, bool LegalHold)>(new CommandDefinition(
            "SELECT state, legal_hold FROM vaulty.tenants WHERE id = @tenantId", new { tenantId }, session.Transaction, cancellationToken: cancellationToken))
            .ConfigureAwait(false);
        var running = await session.Connection.ExecuteScalarAsync<int>(new CommandDefinition(
            "SELECT count(*) FROM vaulty.snapshots WHERE tenant_id = @tenantId AND state = 'staged' AND started_at > @since",
            new { tenantId, since = now - _options.FailedBackupGrace }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
        var objects = (await session.Connection.QueryAsync<(Guid Id, string State, bool LegalHold, bool DeletionDue, long? ReleaseId, DateTime? LockedUntil)>(
            new CommandDefinition(
            """
            SELECT o.id, o.state, o.legal_hold, (o.data_deletion_at IS NOT NULL AND o.data_deletion_at <= @now AND o.data_deleted_at IS NULL) AS deletion_due,
                   o.data_deletion_release_id,
                   (SELECT max(s.lock_until) FROM vaulty.snapshots s
                     WHERE s.protected_object_id = o.id AND s.state IN ('staged', 'committed', 'partial')) AS locked_until
              FROM vaulty.protected_objects o WHERE o.tenant_id = @tenantId
            """, new { tenantId, now }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false)).ToList();
        var snapshots = (await session.Connection.QueryAsync<(Guid Id, Guid ObjectId, long Sequence, DateTime StartedAt)>(new CommandDefinition(
            "SELECT id, protected_object_id, sequence, started_at FROM vaulty.snapshots WHERE tenant_id = @tenantId AND state IN ('committed', 'partial')",
            new { tenantId }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false)).ToList();

        var tenantDeleted = tenant.State == "deleted";
        var expired = new List<Guid>();
        var live = new List<(Guid Id, Guid ObjectId)>();
        var liveFrom = new Dictionary<Guid, long>();
        // Deleting on request needs the backups stopped and no legal hold; a hold placed after the request wins.
        // On a vault a requested deletion also waits for the vault: its release must have taken effect, or the object's
        // retention must have ended (then its claims on the vault have ended too).
        bool VaultAllows(Guid objectId, long? releaseId, DateTime? lockedUntil) =>
            vaultReleases is null || releaseId is null || vaultReleases.Any(r => r.Id == releaseId && r.ProtectedObjectId == objectId && r.Status == "applied")
            || lockedUntil is null || new DateTimeOffset(DateTime.SpecifyKind(lockedUntil.Value, DateTimeKind.Utc)) <= now;
        var purgedObjects = releasedTenant
            ? objects.Select(o => o.Id).ToHashSet()
            : objects.Where(o => o.DeletionDue && o.State != "active" && !o.LegalHold && !tenant.LegalHold && VaultAllows(o.Id, o.ReleaseId, o.LockedUntil))
                .Select(o => o.Id).ToHashSet();
        foreach (var o in objects)
        {
            var policy = await PolicyResolver.ForObjectAsync(dataSource, organizationId, tenantId, o.Id, cancellationToken).ConfigureAwait(false);
            var hold = o.LegalHold || tenant.LegalHold;
            var cutoff = now.AddDays(-policy.RetentionDays);
            var own = snapshots.Where(s => s.ObjectId == o.Id).OrderBy(s => s.Sequence).ToList();
            var newest = own.LastOrDefault();
            foreach (var s in own)
            {
                // The newest snapshot outlives retention while backups are meant to continue, so stopped backups never lose
                // the last copy. A deleted tenant, a vanished source and a deliberately excluded object have no next backup:
                // there every snapshot ends with its retention.
                var keep = !purgedObjects.Contains(o.Id)
                           && (hold || new DateTimeOffset(DateTime.SpecifyKind(s.StartedAt, DateTimeKind.Utc)) >= cutoff
                               || (!tenantDeleted && o.State is not ("source_deleted" or "excluded") && s.Id == newest.Id));
                if (keep) live.Add((s.Id, o.Id));
                else expired.Add(s.Id);
            }
            // Retention removes the oldest snapshots first, so the live ones are the newest; their lowest sequence is the boundary.
            var liveSequences = own.Where(s => live.Any(l => l.Id == s.Id)).Select(s => s.Sequence).ToList();
            liveFrom[o.Id] = liveSequences.Count == 0 ? long.MaxValue : liveSequences.Min();
        }

        // Live packs: every pack holding a chunk of an item version that a live snapshot contains (content or preview), and
        // every pack written by a backup that is still within its grace period. A split tenant's other vaults count too.
        var livePacks = (await session.Connection.QueryAsync<Guid>(new CommandDefinition(
            """
            WITH bounds AS (SELECT * FROM unnest(@objects, @limits) AS b(object_id, live_from)),
            versions AS (
                SELECT i.content_chunks AS chunks FROM vaulty.items i JOIN bounds b ON b.object_id = i.protected_object_id
                 WHERE i.tenant_id = @tenantId AND i.state = 'committed' AND b.live_from <> 9223372036854775807
                   AND (i.deleted_sequence IS NULL OR i.deleted_sequence > b.live_from) AND i.content_chunks IS NOT NULL
                UNION ALL
                SELECT i.preview_chunks FROM vaulty.items i JOIN bounds b ON b.object_id = i.protected_object_id
                 WHERE i.tenant_id = @tenantId AND i.state = 'committed' AND b.live_from <> 9223372036854775807
                   AND (i.deleted_sequence IS NULL OR i.deleted_sequence > b.live_from) AND i.preview_chunks IS NOT NULL
                UNION ALL
                SELECT coalesce(i.content_chunks, '') || coalesce(i.preview_chunks, '') FROM vaulty.items i
                 WHERE i.tenant_id = @tenantId AND i.state = 'staged' AND i.created_at > @grace AND NOT (i.protected_object_id = ANY(@purged))
            ),
            ids AS (SELECT DISTINCT substring(v.chunks FROM g * 32 + 1 FOR 32) AS chunk FROM versions v, generate_series(0, length(v.chunks) / 32 - 1) g)
            SELECT DISTINCT c.pack_id FROM ids JOIN vaulty.chunk_index c ON c.tenant_id = @tenantId AND c.chunk_hash = ids.chunk
            UNION
            SELECT DISTINCT v.pack_id FROM ids JOIN vaulty.vault_chunk_index v ON v.tenant_id = @tenantId AND v.chunk_hash = ids.chunk
            """, new { tenantId, objects = liveFrom.Keys.ToArray(), limits = liveFrom.Values.ToArray(), grace = now - _options.FailedBackupGrace,
                purged = purgedObjects.ToArray() },
            session.Transaction, commandTimeout: 600, cancellationToken: cancellationToken)).ConfigureAwait(false)).ToHashSet();
        var packs = (await session.Connection.QueryAsync<(Guid Id, string ObjectKey, long Size, DateTime LockUntil, string State, DateTime CreatedAt)>(new CommandDefinition(
            "SELECT id, object_key, size, lock_until, state, created_at FROM vaulty.packs WHERE tenant_id = @tenantId AND state <> 'deleted'",
            new { tenantId }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false)).ToList();
        var dead = packs.Where(p => !livePacks.Contains(p.Id) && (p.State == "committed" || p.CreatedAt < (now - _options.FailedBackupGrace).UtcDateTime))
            .Select(p => new DeadPack(p.Id, RepositoryLayout.PackHashFromKey(p.ObjectKey), p.ObjectKey, p.Size, new DateTimeOffset(DateTime.SpecifyKind(p.LockUntil, DateTimeKind.Utc))))
            .ToList();

        // Manifests are shared between snapshots: only those that no live snapshot lists are removed, with their expired roots.
        // A tenant without snapshots has nothing to read (and may have no key yet, which garbage collection cannot create).
        var deadManifests = new HashSet<string>(StringComparer.Ordinal);
        var expiredRoots = new List<string>();
        if (live.Count == 0 && expired.Count == 0)
        {
            return new Plan(expired, 0, liveFrom, dead, deadManifests, expiredRoots, packs.Where(p => p.State == "committed").Sum(p => p.Size), running,
                tenantDeleted, purgedObjects);
        }
        var repositoryKeys = await keys.GetAsync(organizationId, tenantId, cancellationToken).ConfigureAwait(false);
        var reader = new RepositoryReader(store, repositoryKeys, new PostgresChunkIndex(dataSource, organizationId, tenantId));
        var liveManifests = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (id, objectId) in live)
        {
            var root = await reader.ReadSnapshotAsync(objectId, id, cancellationToken).ConfigureAwait(false);
            foreach (var m in root.ManifestIds) liveManifests.Add(RepositoryLayout.Manifest(tenantId, Convert.ToHexStringLower(m)));
        }
        foreach (var id in expired)
        {
            var objectId = snapshots.Single(s => s.Id == id).ObjectId;
            try
            {
                var root = await reader.ReadSnapshotAsync(objectId, id, cancellationToken).ConfigureAwait(false);
                foreach (var m in root.ManifestIds)
                {
                    var key = RepositoryLayout.Manifest(tenantId, Convert.ToHexStringLower(m));
                    if (!liveManifests.Contains(key)) deadManifests.Add(key);
                }
            }
            catch (ObjectNotFoundException)
            {
                // Removed by an earlier run.
            }
            expiredRoots.Add(RepositoryLayout.Snapshot(tenantId, objectId, id));
        }
        return new Plan(expired, live.Count, liveFrom, dead, deadManifests, expiredRoots, packs.Where(p => p.State == "committed").Sum(p => p.Size), running,
            tenantDeleted, purgedObjects);
    }

    private static async Task DeleteIfPresentAsync(IObjectStore store, IObjectStore readStore, string key, CancellationToken cancellationToken)
    {
        if (await readStore.HeadAsync(key, cancellationToken).ConfigureAwait(false) is null) return;
        await store.DeleteAsync(key, cancellationToken).ConfigureAwait(false);
    }

    /// <param name="Held">A legal hold covers the tenant or one of its protected objects.</param>
    private sealed record TenantRow(string State, long? ReleaseId, DateTime? ReleasedAt, DateTime? ShreddedAt, bool Held, DateTime? PurgedAt);

    private async Task<TenantRow> TenantRowAsync(Guid organizationId, Guid tenantId, CancellationToken cancellationToken)
    {
        await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
        return await session.Connection.QuerySingleAsync<TenantRow>(new CommandDefinition(
            """
            SELECT t.state, t.deletion_release_id AS release_id, t.deletion_released_at AS released_at, t.keys_shredded_at AS shredded_at,
                   (t.legal_hold OR EXISTS (SELECT 1 FROM vaulty.protected_objects o WHERE o.tenant_id = t.id AND o.legal_hold)) AS held,
                   t.purged_at
              FROM vaulty.tenants t WHERE t.id = @tenantId
            """, new { tenantId }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
    }

    /// <summary>The vault released a leaving tenant: from now on it counts as deleted. Audited.</summary>
    private async Task RecordTenantReleasedAsync(Guid organizationId, Guid tenantId, long releaseId, CancellationToken cancellationToken)
    {
        await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
        var now = clock.GetUtcNow();
        await session.Connection.ExecuteAsync(new CommandDefinition(
            """
            UPDATE vaulty.tenants SET state = 'deleted', deletion_released_at = @now WHERE id = @tenantId AND state = 'deletion_requested';
            UPDATE vaulty.alerts SET resolved_at = @now WHERE tenant_id = @tenantId AND kind = 'tenant.deletion_pending' AND resolved_at IS NULL;
            """, new { tenantId, now }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
        await AuditLog.WriteAsync(session, "system:gc", "tenant.released", $"tenant:{tenantId}", new { vault_release = releaseId }, cancellationToken)
            .ConfigureAwait(false);
        await session.CommitAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// After the sweep of a released tenant: removes whatever of the tenant is still on the vault (pointers and leftovers of
    /// interrupted backups; the key files are left to the vault's shredding), then destroys the tenant's keys on the vault
    /// and in the database. Returns whether the keys are destroyed, and why not.
    /// </summary>
    private async Task<(bool Shredded, string? Note)> PurgeAndShredAsync(IObjectStore store, Guid organizationId, Guid tenantId, Guid runId,
        CancellationToken cancellationToken)
    {
        var keysPrefix = $"tenants/{tenantId:D}/keys/";
        var leftovers = new List<string>();
        await foreach (var info in store.ListAsync($"tenants/{tenantId:D}/", cancellationToken).ConfigureAwait(false))
        {
            if (!info.Key.StartsWith(keysPrefix, StringComparison.Ordinal)) leftovers.Add(info.Key);
        }
        var remaining = 0;
        foreach (var key in leftovers)
        {
            try
            {
                await store.DeleteAsync(key, cancellationToken).ConfigureAwait(false);
            }
            catch (ObjectLockedException)
            {
                remaining++;
            }
        }
        var refusal = await vault!.ShredAsync(tenantId, cancellationToken).ConfigureAwait(false);
        if (refusal is not null) return (false, $"The vault has not shredded the tenant yet ({refusal.Reason}): {refusal.Message}");

        await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
        // Only through the database function, which checks that the tenant was released and is not on legal hold.
        var versions = await session.Connection.ExecuteScalarAsync<int>(new CommandDefinition(
            "SELECT vaulty.shred_tenant_keys(@tenantId)", new { tenantId }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
        await AuditLog.WriteAsync(session, "system:gc", "tenant.keys_shredded", $"tenant:{tenantId}",
            new { run = runId, key_versions = versions, objects_left_on_vault = remaining }, cancellationToken).ConfigureAwait(false);
        await session.CommitAsync(cancellationToken).ConfigureAwait(false);
        keys.Forget(tenantId);
        return (true, remaining > 0 ? $"{Core.Text.Units.Count(remaining, "object")} of the tenant {(remaining == 1 ? "is" : "are")} still on the vault; they can no longer be decrypted." : null);
    }

    private async Task<GcReport> RefuseAsync(Guid organizationId, Guid runId, bool dryRun, string reason, CancellationToken cancellationToken)
    {
        var report = new GcReport(runId, dryRun, "refused", reason, 0, 0, 0, 0, 0, 0, 0, 0, 0, []);
        await FinishAsync(organizationId, report, cancellationToken).ConfigureAwait(false);
        return report;
    }

    private async Task FinishAsync(Guid organizationId, GcReport report, CancellationToken cancellationToken)
    {
        await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
        await session.Connection.ExecuteAsync(new CommandDefinition(
            """
            UPDATE vaulty.gc_runs SET finished_at = @now, state = @State, snapshots_expired = @SnapshotsExpired, packs_deleted = @PacksDeleted,
                   bytes_deleted = @BytesDeleted, report = @json::jsonb
             WHERE id = @RunId
            """, new { now = clock.GetUtcNow(), report.State, report.SnapshotsExpired, report.PacksDeleted, report.BytesDeleted, report.RunId,
                json = JsonSerializer.Serialize(report) }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
        await session.CommitAsync(cancellationToken).ConfigureAwait(false);
    }
}
