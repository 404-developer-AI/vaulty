using Dapper;
using Npgsql;
using Vaulty.Core.Security;
using Vaulty.Infrastructure.Access;
using Vaulty.Infrastructure.Audit;
using Vaulty.Infrastructure.Database;
using Vaulty.Infrastructure.Restore;
using Vaulty.Infrastructure.Storage;

namespace Vaulty.Infrastructure.Retention;

/// <summary>One tenant in the overview of stored backup data.</summary>
/// <param name="StoredBytes">Bytes of the tenant's packs in storage.</param>
/// <param name="Objects">Protected objects that hold backup data, are backed up, or wait for their data to be deleted.</param>
/// <param name="BackedUp">Protected objects whose backups run.</param>
/// <param name="WithData">Protected objects with at least one snapshot.</param>
/// <param name="DeletionsPending">Protected objects whose backup data is set to be deleted and is not deleted yet.</param>
public sealed record BackupDataTenant(Guid TenantId, Guid CustomerId, string CustomerCode, string CustomerName, string TenantName, string TenantState,
    long StoredBytes, int Objects, int BackedUp, int WithData, int DeletionsPending);

/// <summary>One protected object in the overview of stored backup data.</summary>
/// <param name="LockedUntil">The latest Object Lock of the object's snapshots (immutable storage).</param>
/// <param name="DeletionAt">From when its backup data is deleted, when an administrator asked for it.</param>
/// <param name="DeletedAt">When its backup data was deleted.</param>
public sealed record BackupDataObject(Guid Id, string Kind, string? SubKind, string DisplayName, string State, bool BackupRunning, int Snapshots,
    DateTimeOffset? OldestSnapshot, DateTimeOffset? NewestSnapshot, long? Items, DateTimeOffset? LockedUntil, bool LegalHold, DateTimeOffset? DeletionAt,
    DateTimeOffset? DeletedAt)
{
    /// <summary>Backups of the object run (it is selected for backup).</summary>
    public bool BackupActive => State == "active";

    public bool DeletionPending => DeletionAt is not null && DeletedAt is null;
}

/// <summary>What deleting the backup data of some protected objects would mean.</summary>
/// <param name="ObjectLock">Immutable storage: the data cannot be deleted before <paramref name="EarliestAt"/>.</param>
/// <param name="EarliestAt">The first moment the data of every object can be deleted; null when it can be deleted at once.</param>
public sealed record BackupDataDeletionInfo(bool ObjectLock, DateTimeOffset? EarliestAt);

/// <summary>
/// The overview of stored backup data per tenant and protected object, and deleting it on purpose. An administrator with
/// "Delete backup data" and a fresh step-up deletes the data of protected objects whose backups are stopped, at once or
/// from a chosen date; until that date the request can be withdrawn, and selecting an object for backup again withdraws
/// it too. A legal hold refuses the deletion. With immutable storage the date is never before the Object Lock of the
/// object's snapshots ends: nobody, Vaulty included, can delete locked data. The deletion itself is done by garbage
/// collection under its own identity, the only one that may delete. Every request and every withdrawal is audited.
/// </summary>
public sealed class BackupDataService(NpgsqlDataSource dataSource, PlatformSettings settings, TimeProvider clock)
{
    /// <summary>True for immutable storage; false when the organization chose deletable storage.</summary>
    public async Task<bool> ObjectLockAsync(CancellationToken cancellationToken = default) =>
        (await settings.GetAsync<StorageSettings>(StorageSettings.SettingKey, cancellationToken).ConfigureAwait(false))?.ObjectLock != false;

    public async Task<IReadOnlyList<BackupDataTenant>> TenantsAsync(UserAccess access, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(access);
        await using var session = await OrganizationSession.BeginAsync(dataSource, access, cancellationToken).ConfigureAwait(false);
        var rows = await session.Connection.QueryAsync<(Guid TenantId, Guid CustomerId, string Code, string CustomerName, string TenantName, string State,
            long Bytes, int Objects, int BackedUp, int WithData, int Pending)>(new CommandDefinition(
            """
            SELECT t.id, c.id, c.code, c.name, t.display_name, t.state,
                   coalesce((SELECT sum(p.size) FROM vaulty.packs p WHERE p.tenant_id = t.id AND p.state <> 'deleted'), 0)::bigint,
                   count(o.id) FILTER (WHERE o.state = 'active' OR k.snapshots > 0 OR (o.data_deletion_at IS NOT NULL AND o.data_deleted_at IS NULL))::int,
                   count(o.id) FILTER (WHERE o.state = 'active')::int,
                   count(o.id) FILTER (WHERE k.snapshots > 0)::int,
                   count(o.id) FILTER (WHERE o.data_deletion_at IS NOT NULL AND o.data_deleted_at IS NULL)::int
              FROM vaulty.tenants t JOIN vaulty.customers c ON c.id = t.customer_id
              LEFT JOIN vaulty.protected_objects o ON o.tenant_id = t.id
              LEFT JOIN LATERAL (SELECT count(*) AS snapshots FROM vaulty.snapshots s
                                  WHERE s.protected_object_id = o.id AND s.state IN ('committed', 'partial')) k ON true
             WHERE t.state <> 'deleted'
             GROUP BY t.id, c.id
             ORDER BY lower(c.name), lower(t.display_name)
            """, transaction: session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
        return rows.Where(r => access.AllowsTenant(Permissions.CustomersView, r.CustomerId, r.TenantId))
            .Select(r => new BackupDataTenant(r.TenantId, r.CustomerId, r.Code, r.CustomerName, r.TenantName, r.State, r.Bytes, r.Objects, r.BackedUp,
                r.WithData, r.Pending))
            .ToList();
    }

    /// <summary>The tenant (null when it does not exist or is not visible) and its protected objects that hold, or held, backup data.</summary>
    public async Task<(BackupDataTenant? Tenant, IReadOnlyList<BackupDataObject> Objects)> ObjectsAsync(UserAccess access, Guid tenantId,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(access);
        var tenant = (await TenantsAsync(access, cancellationToken).ConfigureAwait(false)).FirstOrDefault(t => t.TenantId == tenantId);
        if (tenant is null) return (null, []);
        await using var session = await OrganizationSession.BeginAsync(dataSource, access, cancellationToken).ConfigureAwait(false);
        var rows = await session.Connection.QueryAsync<ObjectDbRow>(new CommandDefinition(
            """
            SELECT o.id, o.kind, o.sub_kind, o.display_name, o.state, (o.legal_hold OR t.legal_hold) AS legal_hold,
                   o.data_deletion_at, o.data_deleted_at,
                   EXISTS (SELECT 1 FROM vaulty.jobs j WHERE j.protected_object_id = o.id AND j.kind = 'backup' AND j.state IN ('queued', 'running')) AS backup_running,
                   k.snapshots, k.oldest, k.newest, k.locked_until,
                   (SELECT (s.item_counts->>'items')::bigint FROM vaulty.snapshots s
                     WHERE s.protected_object_id = o.id AND s.state IN ('committed', 'partial') ORDER BY s.sequence DESC LIMIT 1) AS items
              FROM vaulty.protected_objects o JOIN vaulty.tenants t ON t.id = o.tenant_id
              LEFT JOIN LATERAL (SELECT count(*)::int AS snapshots, min(started_at) AS oldest, max(started_at) AS newest, max(lock_until) AS locked_until
                                   FROM vaulty.snapshots WHERE protected_object_id = o.id AND state IN ('committed', 'partial')) k ON true
             WHERE o.tenant_id = @tenantId
               AND (o.state = 'active' OR k.snapshots > 0 OR o.data_deletion_at IS NOT NULL)
             ORDER BY o.kind, lower(o.display_name)
            """, new { tenantId }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
        return (tenant, rows.Select(r => new BackupDataObject(r.Id, r.Kind, r.SubKind, r.DisplayName, r.State, r.BackupRunning, r.Snapshots, Utc(r.Oldest),
            Utc(r.Newest), r.Items, Utc(r.LockedUntil), r.LegalHold, Utc(r.DataDeletionAt), Utc(r.DataDeletedAt))).ToList());
    }

    /// <summary>When the backup data of these objects can be deleted: at once with deletable storage, else when their lock ends.</summary>
    public async Task<BackupDataDeletionInfo> DeletionInfoAsync(UserAccess access, Guid tenantId, IReadOnlyCollection<Guid> objectIds,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(access);
        ArgumentNullException.ThrowIfNull(objectIds);
        var objectLock = await ObjectLockAsync(cancellationToken).ConfigureAwait(false);
        await using var session = await OrganizationSession.BeginAsync(dataSource, access, cancellationToken).ConfigureAwait(false);
        await CustomerOfAsync(session, access, tenantId, Permissions.CustomersView, cancellationToken).ConfigureAwait(false);
        if (!objectLock) return new BackupDataDeletionInfo(false, null);
        var locked = await LockedUntilAsync(session, tenantId, objectIds.ToArray(), cancellationToken).ConfigureAwait(false);
        return new BackupDataDeletionInfo(true, locked is { } l && l > clock.GetUtcNow() ? l : null);
    }

    /// <summary>
    /// Deletes the backup data of these protected objects from <paramref name="deleteAt"/> (null: at once). Every object must
    /// have its backups stopped and no legal hold; with immutable storage the date must be on or after the end of the lock.
    /// Returns true when the deletion is due now, so the caller starts garbage collection of the tenant at once.
    /// </summary>
    public async Task<bool> RequestDeletionAsync(UserAccess access, bool stepUpFresh, Guid tenantId, IReadOnlyCollection<Guid> objectIds,
        DateTimeOffset? deleteAt, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(access);
        ArgumentNullException.ThrowIfNull(objectIds);
        if (objectIds.Count == 0) throw new InvalidOperationException("Choose the protected objects whose backup data to delete.");
        var objectLock = await ObjectLockAsync(cancellationToken).ConfigureAwait(false);
        await using var session = await OrganizationSession.BeginAsync(dataSource, access, cancellationToken).ConfigureAwait(false);
        var tenant = await CustomerOfAsync(session, access, tenantId, Permissions.BackupDataDelete, cancellationToken).ConfigureAwait(false);
        if (!stepUpFresh) throw new StepUpRequiredException();
        if (tenant.LegalHold) throw new InvalidOperationException("The tenant is on legal hold. Release the hold before deleting backup data.");
        var ids = objectIds.Distinct().ToArray();
        var objects = (await session.Connection.QueryAsync<(Guid Id, string DisplayName, string State, bool LegalHold, DateTime? DeletedAt)>(new CommandDefinition(
            "SELECT id, display_name, state, legal_hold, data_deleted_at FROM vaulty.protected_objects WHERE tenant_id = @tenantId AND id = ANY(@ids)",
            new { tenantId, ids }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false)).ToList();
        if (objects.Count != ids.Length) throw new AccessException("A protected object does not belong to this tenant.");
        if (objects.FirstOrDefault(o => o.State == "active") is { DisplayName: { } active })
        {
            throw new InvalidOperationException($"Backups of {active} still run. Exclude it from backup first.");
        }
        if (objects.FirstOrDefault(o => o.LegalHold) is { DisplayName: { } held })
        {
            throw new InvalidOperationException($"{held} is on legal hold. Release the hold before deleting its backup data.");
        }
        var now = clock.GetUtcNow();
        var at = deleteAt is { } requested && requested > now ? requested : now;
        if (objectLock && await LockedUntilAsync(session, tenantId, ids, cancellationToken).ConfigureAwait(false) is { } lockedUntil && at < lockedUntil)
        {
            throw new InvalidOperationException(
                $"The storage is immutable: this backup data is locked until {lockedUntil:d MMM yyyy, HH:mm} (UTC) and can be deleted from then on.");
        }
        var changed = (await session.Connection.QueryAsync<Guid>(new CommandDefinition(
            """
            UPDATE vaulty.protected_objects
               SET data_deletion_at = @at, data_deletion_requested_at = @now, data_deletion_requested_by = @user, data_deleted_at = NULL
             WHERE tenant_id = @tenantId AND id = ANY(@ids) AND state <> 'active' AND NOT legal_hold
             RETURNING id
            """, new { tenantId, ids, at, now, user = access.UserId }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false)).ToList();
        if (changed.Count != ids.Length) throw new InvalidOperationException("A protected object changed meanwhile. Load the page again and retry.");
        await AuditLog.WriteAsync(session, $"user:{access.UserId}", "backup.data_deletion_requested", $"tenant:{tenantId}",
            new { objects = changed, delete_at = at, object_lock = objectLock }, cancellationToken).ConfigureAwait(false);
        await session.CommitAsync(cancellationToken).ConfigureAwait(false);
        return at <= now;
    }

    /// <summary>Withdraws a deletion that has not happened yet. Returns how many objects keep their data.</summary>
    public async Task<int> WithdrawDeletionAsync(UserAccess access, Guid tenantId, IReadOnlyCollection<Guid> objectIds, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(access);
        ArgumentNullException.ThrowIfNull(objectIds);
        await using var session = await OrganizationSession.BeginAsync(dataSource, access, cancellationToken).ConfigureAwait(false);
        await CustomerOfAsync(session, access, tenantId, Permissions.BackupDataDelete, cancellationToken).ConfigureAwait(false);
        var changed = (await session.Connection.QueryAsync<Guid>(new CommandDefinition(
            """
            UPDATE vaulty.protected_objects
               SET data_deletion_at = NULL, data_deletion_requested_at = NULL, data_deletion_requested_by = NULL
             WHERE tenant_id = @tenantId AND id = ANY(@ids) AND data_deletion_at IS NOT NULL AND data_deleted_at IS NULL
             RETURNING id
            """, new { tenantId, ids = objectIds.Distinct().ToArray() }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false)).ToList();
        if (changed.Count == 0) return 0;
        await AuditLog.WriteAsync(session, $"user:{access.UserId}", "backup.data_deletion_withdrawn", $"tenant:{tenantId}", new { objects = changed },
            cancellationToken).ConfigureAwait(false);
        await session.CommitAsync(cancellationToken).ConfigureAwait(false);
        return changed.Count;
    }

    /// <summary>The latest Object Lock of the snapshots of these objects.</summary>
    private static async Task<DateTimeOffset?> LockedUntilAsync(OrganizationSession session, Guid tenantId, Guid[] ids, CancellationToken cancellationToken) =>
        Utc(await session.Connection.ExecuteScalarAsync<DateTime?>(new CommandDefinition(
            """
            SELECT max(lock_until) FROM vaulty.snapshots
             WHERE tenant_id = @tenantId AND protected_object_id = ANY(@ids) AND state IN ('staged', 'committed', 'partial')
            """, new { tenantId, ids }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false));

    private sealed record TenantRow(Guid CustomerId, bool LegalHold);

    private static async Task<TenantRow> CustomerOfAsync(OrganizationSession session, UserAccess access, Guid tenantId, string permission,
        CancellationToken cancellationToken)
    {
        var row = await session.Connection.QuerySingleOrDefaultAsync<TenantRow>(new CommandDefinition(
            "SELECT customer_id, legal_hold FROM vaulty.tenants WHERE id = @tenantId AND state <> 'deleted'", new { tenantId }, session.Transaction,
            cancellationToken: cancellationToken)).ConfigureAwait(false);
        if (row is null || !access.AllowsTenant(Permissions.CustomersView, row.CustomerId, tenantId) || !access.AllowsTenant(permission, row.CustomerId, tenantId))
        {
            throw new AccessException("You cannot delete backup data of this tenant.");
        }
        return row;
    }

    private static DateTimeOffset? Utc(DateTime? value) => value is { } v ? new DateTimeOffset(DateTime.SpecifyKind(v, DateTimeKind.Utc)) : null;

    private sealed class ObjectDbRow
    {
        public Guid Id { get; set; }
        public string Kind { get; set; } = "";
        public string? SubKind { get; set; }
        public string DisplayName { get; set; } = "";
        public string State { get; set; } = "";
        public bool LegalHold { get; set; }
        public DateTime? DataDeletionAt { get; set; }
        public DateTime? DataDeletedAt { get; set; }
        public bool BackupRunning { get; set; }
        public int Snapshots { get; set; }
        public DateTime? Oldest { get; set; }
        public DateTime? Newest { get; set; }
        public DateTime? LockedUntil { get; set; }
        public long? Items { get; set; }
    }
}
