using System.Globalization;
using System.Security.Cryptography;
using Microsoft.Data.Sqlite;

namespace Vaulty.Vault;

public enum MoveDirection
{
    /// <summary>This vault is the source: it lets its copy go only for a valid receipt.</summary>
    Out,

    /// <summary>This vault receives: it fetches, checks and signs a receipt.</summary>
    In,
}

public enum MoveStatus
{
    /// <summary>Data is being copied; the source serves the tenant as before.</summary>
    Copying,

    /// <summary>Source only: the receiver caught up; writes in the move's scope wait until the move ends.</summary>
    Frozen,

    /// <summary>Receiver only: everything is here and checked; the receipt is issued and on its way to the source.</summary>
    Receipted,

    Completed,
    Cancelled,

    /// <summary>Receiver only: a check failed (content differs, the source refused the receipt). Nothing moved.</summary>
    Failed,
}

/// <summary>A move of a whole tenant (no protected object) or of one protected object between this vault and a peer.</summary>
public sealed record VaultMove(string Id, MoveDirection Direction, Guid Tenant, Guid? ProtectedObject, string Peer, MoveStatus Status,
    DateTimeOffset CreatedAt, DateTimeOffset? FrozenAt, DateTimeOffset? ClosedAt, long Objects, long Bytes, string? Digest, string? Receipt,
    string? Error, string RequestedBy)
{
    public bool Active => Status is MoveStatus.Copying or MoveStatus.Frozen or MoveStatus.Receipted;

    public string? ReceiptHash => MoveReceipts.Deserialize(Receipt) is { } r ? MoveReceipts.Hash(r) : null;
}

/// <summary>Why a move could not start or take a step.</summary>
public sealed record MoveRefusal(string Error, string Message);

/// <summary>Moves between vaults: the records, what a move covers, and the import on the receiving side.</summary>
public sealed partial class MetadataStore
{
    private const string MoveColumns =
        "id, direction, tenant, protected_object, peer, status, created_ms, frozen_ms, closed_ms, objects, bytes, digest, receipt, error, requested_by";

    private const string ActiveMoveSql = "status IN ('copying', 'frozen', 'receipted')";

    public static string Name(MoveStatus status) => status.ToString().ToLowerInvariant();

    public static string Name(MoveDirection direction) => direction == MoveDirection.Out ? "out" : "in";

    private static VaultMove ReadMove(SqliteDataReader reader) => new(
        reader.GetString(0), reader.GetString(1) == "out" ? MoveDirection.Out : MoveDirection.In, Guid.Parse(reader.GetString(2)),
        reader.IsDBNull(3) ? null : Guid.Parse(reader.GetString(3)), reader.GetString(4), Enum.Parse<MoveStatus>(reader.GetString(5), ignoreCase: true),
        DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(6)), reader.IsDBNull(7) ? null : DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(7)),
        reader.IsDBNull(8) ? null : DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(8)), reader.GetInt64(9), reader.GetInt64(10),
        reader.IsDBNull(11) ? null : reader.GetString(11), reader.IsDBNull(12) ? null : reader.GetString(12), reader.IsDBNull(13) ? null : reader.GetString(13),
        reader.GetString(14));

    public VaultMove? FindMove(string id)
    {
        using var connection = Open();
        return FindMove(connection, null, id);
    }

    private static VaultMove? FindMove(SqliteConnection connection, SqliteTransaction? transaction, string id)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = $"SELECT {MoveColumns} FROM moves WHERE id = $id";
        command.Parameters.AddWithValue("$id", id);
        using var reader = command.ExecuteReader();
        return reader.Read() ? ReadMove(reader) : null;
    }

    public IReadOnlyList<VaultMove> ListMoves(bool activeOnly = false)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {MoveColumns} FROM moves {(activeOnly ? $"WHERE {ActiveMoveSql}" : "")} ORDER BY created_ms, id";
        using var reader = command.ExecuteReader();
        var list = new List<VaultMove>();
        while (reader.Read()) list.Add(ReadMove(reader));
        return list;
    }

    /// <summary>The move of a tenant (or of one of its protected objects) under way on this vault, if any.</summary>
    public VaultMove? ActiveMove(Guid tenant)
    {
        using var connection = Open();
        return ActiveMove(connection, null, tenant);
    }

    private static VaultMove? ActiveMove(SqliteConnection connection, SqliteTransaction? transaction, Guid tenant)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = $"SELECT {MoveColumns} FROM moves WHERE tenant = $tenant AND {ActiveMoveSql} ORDER BY created_ms LIMIT 1";
        command.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
        using var reader = command.ExecuteReader();
        return reader.Read() ? ReadMove(reader) : null;
    }

    /// <summary>Starts a move away from this vault. The checks and the record happen in one transaction.</summary>
    public (MoveRefusal? Refusal, VaultMove? Move) StartMoveOut(Guid tenant, Guid? protectedObject, string peer, DateTimeOffset at, string by)
    {
        using var connection = Open();
        using var transaction = BeginWrite(connection);
        var known = FindTenant(connection, transaction, tenant);
        if (known is not { State: VaultTenantState.Admitted }) return (new MoveRefusal("unknown-tenant", "This vault does not hold the tenant."), null);
        if (ActiveMove(connection, transaction, tenant) is { } active)
        {
            return (new MoveRefusal("move-active", $"A move of this tenant is already under way ({active.Id})."), null);
        }
        if (Exists(connection, transaction, "SELECT EXISTS (SELECT 1 FROM releases WHERE kind = 'tenant' AND status = 'applied' AND tenant = $tenant)", tenant))
        {
            return (new MoveRefusal("tenant-released", "The tenant was released on this vault; it is not moved any more."), null);
        }
        if (protectedObject is { } objectId)
        {
            if (!HoldsObject(tenant, objectId)) return (new MoveRefusal("unknown-object", "This vault does not hold the protected object."), null);
        }
        else if (known.Partial || Exists(connection, transaction, """
                     SELECT EXISTS (SELECT 1 FROM moves WHERE tenant = $tenant AND protected_object IS NOT NULL AND status = 'completed')
                     """, tenant))
        {
            return (new MoveRefusal("tenant-split", "Protected objects of this tenant live on other vaults; move protected objects one by one."), null);
        }
        var id = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        Insert(connection, transaction, id, MoveDirection.Out, tenant, protectedObject, peer, at, by);
        transaction.Commit();
        return (null, FindMove(id));
    }

    /// <summary>
    /// Starts receiving a move a peer started. For a whole tenant, the vault must not hold it (a tenant that moved away may
    /// come back); for a protected object it may hold the tenant already. Until the move completes, the tenant stays
    /// "receiving" here: nobody is served for it.
    /// </summary>
    public (MoveRefusal? Refusal, VaultMove? Move) ReceiveMove(string id, Guid tenant, Guid? protectedObject, string peer, DateTimeOffset at, string by)
    {
        using var connection = Open();
        using var transaction = BeginWrite(connection);
        if (FindMove(connection, transaction, id) is not null) return (new MoveRefusal("move-exists", "This vault already knows a move with this id."), null);
        if (ActiveMove(connection, transaction, tenant) is { } active)
        {
            return (new MoveRefusal("move-active", $"A move of this tenant is already under way ({active.Id})."), null);
        }
        var known = FindTenant(connection, transaction, tenant);
        switch (known?.State)
        {
            case VaultTenantState.Left:
                return (new MoveRefusal("tenant-left", "The tenant left this vault and never comes back."), null);
            case VaultTenantState.Admitted when protectedObject is null:
                return (new MoveRefusal("tenant-present", "This vault holds the tenant already."), null);
            case VaultTenantState.Admitted when HoldsObject(tenant, protectedObject!.Value):
                return (new MoveRefusal("object-present", "This vault holds the protected object already."), null);
            case VaultTenantState.Admitted:
                break;
            default:
                using (var command = connection.CreateCommand())
                {
                    command.Transaction = transaction;
                    command.CommandText = """
                        INSERT INTO tenants (tenant, state, admitted_ms, admitted_by, scope) VALUES ($tenant, 'receiving', $at, $by, $scope)
                        ON CONFLICT (tenant) DO UPDATE SET state = 'receiving', admitted_ms = excluded.admitted_ms, admitted_by = excluded.admitted_by,
                            scope = excluded.scope, closed_ms = NULL
                        """;
                    command.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
                    command.Parameters.AddWithValue("$at", at.ToUnixTimeMilliseconds());
                    command.Parameters.AddWithValue("$by", $"move {id}");
                    command.Parameters.AddWithValue("$scope", protectedObject is null ? "full" : "partial");
                    command.ExecuteNonQuery();
                }
                break;
        }
        Insert(connection, transaction, id, MoveDirection.In, tenant, protectedObject, peer, at, by);
        transaction.Commit();
        return (null, FindMove(id));
    }

    private static void Insert(SqliteConnection connection, SqliteTransaction transaction, string id, MoveDirection direction, Guid tenant,
        Guid? protectedObject, string peer, DateTimeOffset at, string by)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO moves (id, direction, tenant, protected_object, peer, status, created_ms, requested_by)
            VALUES ($id, $direction, $tenant, $object, $peer, 'copying', $at, $by)
            """;
        command.Parameters.AddWithValue("$id", id);
        command.Parameters.AddWithValue("$direction", Name(direction));
        command.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
        command.Parameters.AddWithValue("$object", (object?)protectedObject?.ToString("D") ?? DBNull.Value);
        command.Parameters.AddWithValue("$peer", peer);
        command.Parameters.AddWithValue("$at", at.ToUnixTimeMilliseconds());
        command.Parameters.AddWithValue("$by", by);
        command.ExecuteNonQuery();
    }

    private static VaultTenant? FindTenant(SqliteConnection connection, SqliteTransaction transaction, Guid tenant)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = $"SELECT {TenantColumns} FROM tenants WHERE tenant = $tenant";
        command.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
        using var reader = command.ExecuteReader();
        return reader.Read() ? ReadTenant(reader) : null;
    }

    private static bool Exists(SqliteConnection connection, SqliteTransaction transaction, string sql, Guid tenant)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        command.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
        return Convert.ToInt64(command.ExecuteScalar(), CultureInfo.InvariantCulture) == 1;
    }

    /// <summary>Source: the receiver caught up; writes in the move's scope wait from now on. False when the move is not copying.</summary>
    public bool FreezeMove(string id, DateTimeOffset at) =>
        Update("UPDATE moves SET status = 'frozen', frozen_ms = $at WHERE id = $id AND direction = 'out' AND status = 'copying'", id, at);

    /// <summary>Records the last problem of a move that keeps trying.</summary>
    public void SetMoveError(string id, string? error)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "UPDATE moves SET error = $error WHERE id = $id";
        command.Parameters.AddWithValue("$id", id);
        command.Parameters.AddWithValue("$error", (object?)error ?? DBNull.Value);
        command.ExecuteNonQuery();
    }

    private bool Update(string sql, string id, DateTimeOffset at)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.Parameters.AddWithValue("$id", id);
        command.Parameters.AddWithValue("$at", at.ToUnixTimeMilliseconds());
        return command.ExecuteNonQuery() == 1;
    }

    /// <summary>
    /// Ends a move without moving anything (<paramref name="status"/>: cancelled or failed). A source move can end until it
    /// completes; a receiving move only while it copies: once it issued its receipt, the source decides. On the receiving
    /// side the tenant goes back to what it was: unknown, or moved away.
    /// </summary>
    /// <param name="sourceEnded">Receiver only: the source reports the move cancelled, so it never takes the receipt this
    /// vault issued; the receiving move may end even though it is receipted.</param>
    public bool EndMove(string id, MoveStatus status, DateTimeOffset at, string? error, bool sourceEnded = false)
    {
        if (status is not (MoveStatus.Cancelled or MoveStatus.Failed)) throw new ArgumentOutOfRangeException(nameof(status));
        using var connection = Open();
        using var transaction = BeginWrite(connection);
        if (FindMove(connection, transaction, id) is not { } move) return false;
        var allowed = move.Direction == MoveDirection.Out
            ? move.Status is MoveStatus.Copying or MoveStatus.Frozen
            : move.Status == MoveStatus.Copying || (sourceEnded && move.Status == MoveStatus.Receipted);
        if (!allowed) return false;
        using (var command = connection.CreateCommand())
        {
            command.Transaction = transaction;
            command.CommandText = "UPDATE moves SET status = $status, closed_ms = $at, error = coalesce($error, error) WHERE id = $id";
            command.Parameters.AddWithValue("$status", Name(status));
            command.Parameters.AddWithValue("$at", at.ToUnixTimeMilliseconds());
            command.Parameters.AddWithValue("$error", (object?)error ?? DBNull.Value);
            command.Parameters.AddWithValue("$id", id);
            command.ExecuteNonQuery();
        }
        if (move.Direction == MoveDirection.In && FindTenant(connection, transaction, move.Tenant) is { State: VaultTenantState.Receiving })
        {
            var movedAway = Exists(connection, transaction,
                "SELECT EXISTS (SELECT 1 FROM moves WHERE tenant = $tenant AND direction = 'out' AND protected_object IS NULL AND status = 'completed')", move.Tenant);
            Run(connection, transaction, movedAway
                ? $"UPDATE tenants SET state = 'moved' WHERE tenant = '{move.Tenant:D}'"
                : $"DELETE FROM tenants WHERE tenant = '{move.Tenant:D}'");
        }
        transaction.Commit();
        return true;
    }

    // ---- what a move covers (listed by the source, in a fixed order)

    /// <summary>The scope of a move as SQL over <c>objects o</c>: the whole tenant, or one protected object with its snapshots and the tenant's key files.</summary>
    private static string ObjectScopeSql(VaultMove move) => move.ProtectedObject is null
        ? "o.key >= $prefix AND o.key < $prefixEnd"
        : """
          o.key >= $prefix AND o.key < $prefixEnd
          AND (EXISTS (SELECT 1 FROM claims c WHERE c.key = o.key AND c.protected_object = $object)
               OR substr(o.key, 1, length($snapshots)) = $snapshots OR substr(o.key, 1, length($keys)) = $keys)
          """;

    private static void ScopeParameters(SqliteCommand command, VaultMove move)
    {
        var prefix = ObjectKeys.TenantPrefix(move.Tenant);
        command.Parameters.AddWithValue("$tenant", move.Tenant.ToString("D"));
        command.Parameters.AddWithValue("$prefix", prefix);
        command.Parameters.AddWithValue("$prefixEnd", prefix[..^1] + "0");
        command.Parameters.AddWithValue("$object", (object?)move.ProtectedObject?.ToString("D") ?? DBNull.Value);
        command.Parameters.AddWithValue("$snapshots", move.ProtectedObject is { } o ? $"{prefix}snapshots/{o:D}/" : "-");
        command.Parameters.AddWithValue("$keys", ObjectKeys.KeyPrefix(move.Tenant));
    }

    /// <summary>True when an object key is part of what the move covers.</summary>
    public bool InScope(VaultMove move, string key)
    {
        ArgumentNullException.ThrowIfNull(move);
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT EXISTS (SELECT 1 FROM objects o WHERE o.key = $key AND o.deleting = 0 AND {ObjectScopeSql(move)})";
        command.Parameters.AddWithValue("$key", key);
        ScopeParameters(command, move);
        return Convert.ToInt64(command.ExecuteScalar(), CultureInfo.InvariantCulture) == 1;
    }

    public IReadOnlyList<MoveObjectDto> ScopeObjects(VaultMove move, string? after, int limit)
    {
        ArgumentNullException.ThrowIfNull(move);
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"""
            SELECT o.key, o.size, o.sha256 FROM objects o
            WHERE o.deleting = 0 AND ($after IS NULL OR o.key > $after) AND {ObjectScopeSql(move)}
            ORDER BY o.key LIMIT $limit
            """;
        ScopeParameters(command, move);
        command.Parameters.AddWithValue("$after", (object?)after ?? DBNull.Value);
        command.Parameters.AddWithValue("$limit", limit);
        using var reader = command.ExecuteReader();
        var list = new List<MoveObjectDto>();
        while (reader.Read()) list.Add(new MoveObjectDto(reader.GetString(0), reader.GetInt64(1), Convert.ToHexStringLower((byte[])reader[2])));
        return list;
    }

    /// <summary>The claims a move covers, by key and protected object; <paramref name="after"/> is "key|object" of the last one.</summary>
    public IReadOnlyList<MoveClaimDto> ScopeClaims(VaultMove move, string? after, int limit)
    {
        ArgumentNullException.ThrowIfNull(move);
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT key, protected_object, retain_until_ms FROM claims
            WHERE tenant = $tenant AND ($object IS NULL OR protected_object = $object)
              AND ($afterKey IS NULL OR key > $afterKey OR (key = $afterKey AND protected_object > $afterObject))
            ORDER BY key, protected_object LIMIT $limit
            """;
        ScopeParameters(command, move);
        var split = after?.Split('|');
        command.Parameters.AddWithValue("$afterKey", (object?)split?[0] ?? DBNull.Value);
        command.Parameters.AddWithValue("$afterObject", split is { Length: 2 } ? split[1] : "");
        command.Parameters.AddWithValue("$limit", limit);
        using var reader = command.ExecuteReader();
        var list = new List<MoveClaimDto>();
        while (reader.Read()) list.Add(new MoveClaimDto(reader.GetString(0), Guid.Parse(reader.GetString(1)), reader.GetInt64(2)));
        return list;
    }

    public IReadOnlyList<MoveSnapshotDto> ScopeSnapshots(VaultMove move, string? after, int limit)
    {
        ArgumentNullException.ThrowIfNull(move);
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT snapshot, protected_object, retain_until_ms, committed_ms FROM snapshots
            WHERE tenant = $tenant AND ($object IS NULL OR protected_object = $object) AND ($after IS NULL OR snapshot > $after)
            ORDER BY snapshot LIMIT $limit
            """;
        ScopeParameters(command, move);
        command.Parameters.AddWithValue("$after", (object?)after ?? DBNull.Value);
        command.Parameters.AddWithValue("$limit", limit);
        using var reader = command.ExecuteReader();
        var list = new List<MoveSnapshotDto>();
        while (reader.Read()) list.Add(new MoveSnapshotDto(Guid.Parse(reader.GetString(0)), Guid.Parse(reader.GetString(1)), reader.GetInt64(2), reader.GetInt64(3)));
        return list;
    }

    /// <summary>
    /// The pending releases and legal holds a move takes along: for a whole tenant all of them; for a protected object its
    /// own and those of the whole tenant (they cover the object wherever it lives).
    /// </summary>
    public MoveStateDto ScopeState(VaultMove move)
    {
        ArgumentNullException.ThrowIfNull(move);
        using var connection = Open();
        var releases = new List<MoveReleaseDto>();
        using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                SELECT kind, protected_object, shorten_by_ms, requested_ms, effective_ms, requested_by FROM releases
                WHERE status = 'pending' AND tenant = $tenant AND ($object IS NULL OR protected_object IS NULL OR protected_object = $object)
                ORDER BY kind, coalesce(protected_object, ''), requested_ms, coalesce(shorten_by_ms, -1)
                """;
            ScopeParameters(command, move);
            using var reader = command.ExecuteReader();
            while (reader.Read())
            {
                releases.Add(new MoveReleaseDto(reader.GetString(0), reader.IsDBNull(1) ? null : Guid.Parse(reader.GetString(1)),
                    reader.IsDBNull(2) ? null : reader.GetInt64(2), reader.GetInt64(3), reader.GetInt64(4), reader.GetString(5)));
            }
        }
        var holds = new List<MoveHoldDto>();
        using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                SELECT protected_object, placed_ms, placed_by FROM legal_holds
                WHERE tenant = $tenant AND ($object IS NULL OR protected_object = '' OR protected_object = $object)
                ORDER BY protected_object
                """;
            ScopeParameters(command, move);
            using var reader = command.ExecuteReader();
            while (reader.Read())
            {
                var o = reader.GetString(0);
                holds.Add(new MoveHoldDto(o.Length == 0 ? null : Guid.Parse(o), reader.GetInt64(1), reader.GetString(2)));
            }
        }
        return new MoveStateDto(releases, holds);
    }

    /// <summary>The digest of what a move covers on this vault now (see <see cref="MoveDigest"/>).</summary>
    public (string Digest, long Objects, long Bytes) ComputeDigest(VaultMove move, int page = 5000)
    {
        ArgumentNullException.ThrowIfNull(move);
        using var digest = new MoveDigest(move.Id, move.Tenant, move.ProtectedObject);
        string? after = null;
        while (true)
        {
            var objects = ScopeObjects(move, after, page);
            foreach (var o in objects) digest.Object(o.Key, o.Size, o.Sha256);
            if (objects.Count < page) break;
            after = objects[^1].Key;
        }
        after = null;
        while (true)
        {
            var claims = ScopeClaims(move, after, page);
            foreach (var c in claims) digest.Claim(c.Key, c.ProtectedObjectId, c.RetainUntilMs);
            if (claims.Count < page) break;
            after = $"{claims[^1].Key}|{claims[^1].ProtectedObjectId:D}";
        }
        after = null;
        while (true)
        {
            var snapshots = ScopeSnapshots(move, after, page);
            foreach (var s in snapshots) digest.Snapshot(s.SnapshotId, s.ProtectedObjectId, s.RetainUntilMs, s.CommittedMs);
            if (snapshots.Count < page) break;
            after = snapshots[^1].SnapshotId.ToString("D");
        }
        var state = ScopeState(move);
        foreach (var r in state.Releases) digest.Release(r.Kind, r.ProtectedObjectId, r.ShortenByMs, r.RequestedMs, r.EffectiveMs);
        foreach (var h in state.Holds) digest.Hold(h.ProtectedObjectId);
        return (digest.Finish(), digest.Objects, digest.Bytes);
    }

    /// <summary>
    /// Source: completes a frozen move for a receipt that was checked, in one transaction. A whole tenant is "moved" from
    /// here on (served no more; its copy may go); for a protected object its claims and snapshot end dates end now, so what
    /// only it used may go. Legal holds and pending releases in scope went along and close here. False when the move is not frozen.
    /// </summary>
    public bool CompleteMoveOut(string id, string receipt, string digest, long objects, long bytes, DateTimeOffset at)
    {
        using var connection = Open();
        using var transaction = BeginWrite(connection);
        if (FindMove(connection, transaction, id) is not { Direction: MoveDirection.Out, Status: MoveStatus.Frozen } move) return false;
        var atMs = at.ToUnixTimeMilliseconds();
        using (var command = connection.CreateCommand())
        {
            command.Transaction = transaction;
            command.CommandText = """
                UPDATE moves SET status = 'completed', closed_ms = $at, receipt = $receipt, digest = $digest, objects = $objects, bytes = $bytes, error = NULL
                WHERE id = $id
                """;
            command.Parameters.AddWithValue("$at", atMs);
            command.Parameters.AddWithValue("$receipt", receipt);
            command.Parameters.AddWithValue("$digest", digest);
            command.Parameters.AddWithValue("$objects", objects);
            command.Parameters.AddWithValue("$bytes", bytes);
            command.Parameters.AddWithValue("$id", id);
            command.ExecuteNonQuery();
        }
        var statements = move.ProtectedObject is null
            ? new[]
            {
                "UPDATE tenants SET state = 'moved', closed_ms = $at WHERE tenant = $tenant",
                "DELETE FROM legal_holds WHERE tenant = $tenant",
                "UPDATE releases SET status = 'cancelled', closed_ms = $at WHERE tenant = $tenant AND status = 'pending'",
            }
            : new[]
            {
                "UPDATE claims SET retain_until_ms = min(retain_until_ms, $at) WHERE tenant = $tenant AND protected_object = $object",
                "UPDATE snapshots SET retain_until_ms = min(retain_until_ms, $at) WHERE tenant = $tenant AND protected_object = $object",
                "DELETE FROM legal_holds WHERE tenant = $tenant AND protected_object = $object",
                "UPDATE releases SET status = 'cancelled', closed_ms = $at WHERE tenant = $tenant AND protected_object = $object AND status = 'pending'",
            };
        foreach (var sql in statements)
        {
            using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = sql;
            command.Parameters.AddWithValue("$at", atMs);
            command.Parameters.AddWithValue("$tenant", move.Tenant.ToString("D"));
            command.Parameters.AddWithValue("$object", (object?)move.ProtectedObject?.ToString("D") ?? DBNull.Value);
            command.ExecuteNonQuery();
        }
        transaction.Commit();
        return true;
    }

    /// <summary>Receiver: records the issued receipt; from now on only the source's answer ends the move.</summary>
    public bool SetReceipted(string id, string receipt, string digest, long objects, long bytes)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE moves SET status = 'receipted', receipt = $receipt, digest = $digest, objects = $objects, bytes = $bytes, error = NULL
            WHERE id = $id AND direction = 'in' AND status = 'copying'
            """;
        command.Parameters.AddWithValue("$id", id);
        command.Parameters.AddWithValue("$receipt", receipt);
        command.Parameters.AddWithValue("$digest", digest);
        command.Parameters.AddWithValue("$objects", objects);
        command.Parameters.AddWithValue("$bytes", bytes);
        return command.ExecuteNonQuery() == 1;
    }

    /// <summary>Receiver: the source accepted the receipt. The tenant (or the protected object) is served here from now on.</summary>
    public bool CompleteMoveIn(string id, DateTimeOffset at)
    {
        using var connection = Open();
        using var transaction = BeginWrite(connection);
        if (FindMove(connection, transaction, id) is not { Direction: MoveDirection.In, Status: MoveStatus.Receipted } move) return false;
        using (var command = connection.CreateCommand())
        {
            command.Transaction = transaction;
            command.CommandText = """
                UPDATE moves SET status = 'completed', closed_ms = $at WHERE id = $id;
                UPDATE tenants SET state = 'admitted', admitted_ms = $at, closed_ms = NULL WHERE tenant = $tenant AND state = 'receiving';
                """;
            command.Parameters.AddWithValue("$at", at.ToUnixTimeMilliseconds());
            command.Parameters.AddWithValue("$id", id);
            command.Parameters.AddWithValue("$tenant", move.Tenant.ToString("D"));
            command.ExecuteNonQuery();
        }
        transaction.Commit();
        return true;
    }

    // ---- import on the receiving side

    /// <summary>Records claims as the source had them; an existing claim keeps the later date. Returns the keys that are not stored here.</summary>
    public IReadOnlyList<string> ImportClaims(Guid tenant, IReadOnlyList<MoveClaimDto> claims)
    {
        ArgumentNullException.ThrowIfNull(claims);
        using var connection = Open();
        using var transaction = BeginWrite(connection);
        var missing = new List<string>();
        using var exists = connection.CreateCommand();
        exists.Transaction = transaction;
        exists.CommandText = "SELECT EXISTS (SELECT 1 FROM objects WHERE key = $key AND deleting = 0)";
        var existsKey = exists.Parameters.Add("$key", SqliteType.Text);
        using var insert = connection.CreateCommand();
        insert.Transaction = transaction;
        insert.CommandText = """
            INSERT INTO claims (key, protected_object, tenant, retain_until_ms) VALUES ($key, $object, $tenant, $until)
            ON CONFLICT (key, protected_object) DO UPDATE SET retain_until_ms = max(retain_until_ms, excluded.retain_until_ms)
            """;
        var key = insert.Parameters.Add("$key", SqliteType.Text);
        var objectId = insert.Parameters.Add("$object", SqliteType.Text);
        insert.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
        var until = insert.Parameters.Add("$until", SqliteType.Integer);
        var prefix = ObjectKeys.TenantPrefix(tenant);
        foreach (var claim in claims)
        {
            existsKey.Value = claim.Key;
            if (!claim.Key.StartsWith(prefix, StringComparison.Ordinal) || Convert.ToInt64(exists.ExecuteScalar(), CultureInfo.InvariantCulture) != 1)
            {
                missing.Add(claim.Key);
                continue;
            }
            key.Value = claim.Key;
            objectId.Value = claim.ProtectedObjectId.ToString("D");
            until.Value = claim.RetainUntilMs;
            insert.ExecuteNonQuery();
        }
        if (missing.Count > 0)
        {
            transaction.Rollback();
            return missing;
        }
        transaction.Commit();
        return [];
    }

    public void ImportSnapshots(Guid tenant, IReadOnlyList<MoveSnapshotDto> snapshots)
    {
        ArgumentNullException.ThrowIfNull(snapshots);
        using var connection = Open();
        using var transaction = BeginWrite(connection);
        using var insert = connection.CreateCommand();
        insert.Transaction = transaction;
        insert.CommandText = """
            INSERT INTO snapshots (snapshot, tenant, protected_object, retain_until_ms, committed_ms) VALUES ($snapshot, $tenant, $object, $until, $committed)
            ON CONFLICT (snapshot) DO UPDATE SET retain_until_ms = max(retain_until_ms, excluded.retain_until_ms)
            WHERE tenant = excluded.tenant AND protected_object = excluded.protected_object
            """;
        insert.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
        var snapshot = insert.Parameters.Add("$snapshot", SqliteType.Text);
        var objectId = insert.Parameters.Add("$object", SqliteType.Text);
        var until = insert.Parameters.Add("$until", SqliteType.Integer);
        var committed = insert.Parameters.Add("$committed", SqliteType.Integer);
        foreach (var s in snapshots)
        {
            snapshot.Value = s.SnapshotId.ToString("D");
            objectId.Value = s.ProtectedObjectId.ToString("D");
            until.Value = s.RetainUntilMs;
            committed.Value = s.CommittedMs;
            insert.ExecuteNonQuery();
        }
        transaction.Commit();
    }

    /// <summary>
    /// Takes over pending releases with their original dates (the waiting period keeps running, it does not start again)
    /// and legal holds. A release with the same scope that is already pending here is kept.
    /// </summary>
    public void ImportState(Guid tenant, MoveStateDto state, string from)
    {
        ArgumentNullException.ThrowIfNull(state);
        using var connection = Open();
        using var transaction = BeginWrite(connection);
        foreach (var r in state.Releases)
        {
            using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = """
                INSERT INTO releases (kind, tenant, protected_object, shorten_by_ms, requested_ms, effective_ms, status, requested_by)
                SELECT $kind, $tenant, $object, $shorten, $requested, $effective, 'pending', $by
                WHERE NOT EXISTS (SELECT 1 FROM releases WHERE status = 'pending' AND kind = $kind AND tenant = $tenant
                                  AND protected_object IS $object AND shorten_by_ms IS $shorten)
                """;
            command.Parameters.AddWithValue("$kind", r.Kind);
            command.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
            command.Parameters.AddWithValue("$object", (object?)r.ProtectedObjectId?.ToString("D") ?? DBNull.Value);
            command.Parameters.AddWithValue("$shorten", (object?)r.ShortenByMs ?? DBNull.Value);
            command.Parameters.AddWithValue("$requested", r.RequestedMs);
            command.Parameters.AddWithValue("$effective", r.EffectiveMs);
            command.Parameters.AddWithValue("$by", $"{r.RequestedBy} (moved from {from})");
            command.ExecuteNonQuery();
        }
        foreach (var h in state.Holds)
        {
            using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = """
                INSERT INTO legal_holds (tenant, protected_object, placed_ms, placed_by) VALUES ($tenant, $object, $at, $by)
                ON CONFLICT (tenant, protected_object) DO NOTHING
                """;
            command.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
            command.Parameters.AddWithValue("$object", h.ProtectedObjectId?.ToString("D") ?? "");
            command.Parameters.AddWithValue("$at", h.PlacedMs);
            command.Parameters.AddWithValue("$by", $"{h.PlacedBy} (moved from {from})");
            command.ExecuteNonQuery();
        }
        transaction.Commit();
    }

    /// <summary>
    /// Source, after a completed move: the keys of what moved that may go now. For a whole tenant everything of it; for a
    /// protected object only what nothing else here still claims. Null when the move is not the last completed move of its
    /// scope (the data came back since, or it is not completed).
    /// </summary>
    public IReadOnlyList<string>? MovedDeletable(VaultMove move, string? after, int limit, DateTimeOffset now, TimeSpan unclaimedGrace)
    {
        ArgumentNullException.ThrowIfNull(move);
        if (move is not { Direction: MoveDirection.Out, Status: MoveStatus.Completed }) return null;
        if (move.ProtectedObject is null)
        {
            if (FindTenant(move.Tenant) is not { State: VaultTenantState.Moved }) return null;
            return ListDeletable(ObjectKeys.TenantPrefix(move.Tenant), after, limit, now, unclaimedGrace);
        }
        if (HoldsObject(move.Tenant, move.ProtectedObject.Value) || !ObjectsMoved(move.Tenant, "out").Contains(move.ProtectedObject.Value)) return null;
        var result = new List<string>();
        var cursor = after;
        // The deletable keys of the tenant, kept when the moved object claims them or they are its snapshots.
        while (result.Count < limit)
        {
            var page = ListDeletable(ObjectKeys.TenantPrefix(move.Tenant), cursor, 1000, now, unclaimedGrace);
            if (page.Count == 0) break;
            using (var connection = Open())
            using (var command = connection.CreateCommand())
            {
                command.CommandText = """
                    SELECT EXISTS (SELECT 1 FROM claims WHERE key = $key AND protected_object = $object) OR substr($key, 1, length($snapshots)) = $snapshots
                    """;
                var key = command.Parameters.Add("$key", SqliteType.Text);
                command.Parameters.AddWithValue("$object", move.ProtectedObject.Value.ToString("D"));
                command.Parameters.AddWithValue("$snapshots", $"{ObjectKeys.TenantPrefix(move.Tenant)}snapshots/{move.ProtectedObject.Value:D}/");
                foreach (var k in page)
                {
                    key.Value = k;
                    if (Convert.ToInt64(command.ExecuteScalar(), CultureInfo.InvariantCulture) == 1) result.Add(k);
                    if (result.Count >= limit) break;
                }
            }
            if (page.Count < 1000) break;
            cursor = page[^1];
        }
        return result;
    }
}
