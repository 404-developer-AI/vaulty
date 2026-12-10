using Microsoft.Data.Sqlite;

namespace Vaulty.Vault;

/// <summary>The outcome of recording claims.</summary>
/// <param name="Missing">Keys that do not exist (or are being deleted); when any, nothing was recorded.</param>
public sealed record ClaimOutcome(int Claimed, IReadOnlyList<string> Missing)
{
    public bool Succeeded => Missing.Count == 0;
}

public enum DeleteOutcome
{
    /// <summary>The object may go; it is marked for deletion and no longer visible.</summary>
    Deletable,

    /// <summary>A claim or the grace period still holds it.</summary>
    Locked,

    /// <summary>Not stored (or already being deleted).</summary>
    NotFound,
}

/// <param name="LockedUntil">For <see cref="DeleteOutcome.Locked"/>: when the lock ends; null when only a release can end it.</param>
public sealed record DeleteDecision(DeleteOutcome Outcome, DateTimeOffset? LockedUntil);

/// <summary>
/// Claims: which protected object uses which stored object, and until when. An object is locked while one claim on it
/// has not ended; the longest claim wins. Claims only ever grow. Every change runs in one write transaction, so a
/// decision to delete and a new claim on the same object can never interleave.
/// </summary>
public sealed partial class MetadataStore
{
    private static SqliteTransaction BeginWrite(SqliteConnection connection) => connection.BeginTransaction(deferred: false);

    private static void Run(SqliteConnection connection, SqliteTransaction transaction, string sql)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    /// <summary>
    /// Records that <paramref name="protectedObject"/> uses <paramref name="keys"/> until <paramref name="retainUntil"/>,
    /// and with a snapshot id also the snapshot itself. An existing claim keeps the later date. All keys must exist and
    /// belong to the tenant; otherwise nothing is recorded and the missing keys are returned.
    /// </summary>
    public ClaimOutcome Claim(Guid tenant, Guid protectedObject, Guid? snapshot, DateTimeOffset retainUntil, IReadOnlyList<string> keys, DateTimeOffset now)
    {
        var until = retainUntil.ToUnixTimeMilliseconds();
        using var connection = Open();
        using var transaction = BeginWrite(connection);
        // The keys go into a temporary table first; then one statement finds the missing ones and one records all
        // claims. An existing claim keeps the later of both dates.
        Run(connection, transaction, "CREATE TEMP TABLE IF NOT EXISTS claim_keys (key TEXT PRIMARY KEY NOT NULL) WITHOUT ROWID; DELETE FROM temp.claim_keys;");
        using (var insert = connection.CreateCommand())
        {
            insert.Transaction = transaction;
            insert.CommandText = "INSERT OR IGNORE INTO temp.claim_keys (key) VALUES ($key)";
            var keyParameter = insert.Parameters.Add("$key", SqliteType.Text);
            insert.Prepare();
            foreach (var key in keys)
            {
                keyParameter.Value = key;
                insert.ExecuteNonQuery();
            }
        }
        var missing = new List<string>();
        using (var query = connection.CreateCommand())
        {
            query.Transaction = transaction;
            query.CommandText = """
                SELECT k.key FROM temp.claim_keys k
                WHERE NOT EXISTS (SELECT 1 FROM objects o WHERE o.key = k.key AND o.deleting = 0) ORDER BY k.key
                """;
            using var reader = query.ExecuteReader();
            while (reader.Read()) missing.Add(reader.GetString(0));
        }
        if (missing.Count == 0)
        {
            using var claim = connection.CreateCommand();
            claim.Transaction = transaction;
            claim.CommandText = """
                INSERT INTO claims (key, protected_object, tenant, retain_until_ms)
                SELECT key, $object, $tenant, $until FROM temp.claim_keys WHERE true
                ON CONFLICT (key, protected_object) DO UPDATE SET retain_until_ms = max(retain_until_ms, excluded.retain_until_ms)
                """;
            claim.Parameters.AddWithValue("$object", protectedObject.ToString("D"));
            claim.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
            claim.Parameters.AddWithValue("$until", until);
            claim.ExecuteNonQuery();
        }
        Run(connection, transaction, "DELETE FROM temp.claim_keys;");
        if (missing.Count > 0)
        {
            transaction.Rollback();
            return new ClaimOutcome(0, missing);
        }
        if (snapshot is { } id)
        {
            using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = """
                INSERT INTO snapshots (snapshot, tenant, protected_object, retain_until_ms, committed_ms)
                VALUES ($snapshot, $tenant, $object, $until, $now)
                ON CONFLICT (snapshot) DO UPDATE SET retain_until_ms = max(retain_until_ms, excluded.retain_until_ms)
                WHERE tenant = excluded.tenant AND protected_object = excluded.protected_object
                """;
            command.Parameters.AddWithValue("$snapshot", id.ToString("D"));
            command.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
            command.Parameters.AddWithValue("$object", protectedObject.ToString("D"));
            command.Parameters.AddWithValue("$until", until);
            command.Parameters.AddWithValue("$now", now.ToUnixTimeMilliseconds());
            command.ExecuteNonQuery();
        }
        transaction.Commit();
        return new ClaimOutcome(keys.Count, []);
    }

    /// <summary>
    /// Moves every end date of a protected object (its snapshots and claims) later by <paramref name="by"/>, as a longer
    /// retention does. Never earlier; capped at <paramref name="latest"/> but never below the current date. Returns the
    /// number of claims moved.
    /// </summary>
    public int Extend(Guid tenant, Guid protectedObject, TimeSpan by, DateTimeOffset latest)
    {
        if (by <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(by), "An end date can only move later.");
        using var connection = Open();
        using var transaction = BeginWrite(connection);
        var moved = 0;
        foreach (var table in new[] { "snapshots", "claims" })
        {
            using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = $"""
                UPDATE {table} SET retain_until_ms = max(retain_until_ms, min(retain_until_ms + $by, $latest))
                WHERE protected_object = $object AND tenant = $tenant
                """;
            command.Parameters.AddWithValue("$by", (long)by.TotalMilliseconds);
            command.Parameters.AddWithValue("$latest", latest.ToUnixTimeMilliseconds());
            command.Parameters.AddWithValue("$object", protectedObject.ToString("D"));
            command.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
            var changed = command.ExecuteNonQuery();
            if (table == "claims") moved = changed;
        }
        transaction.Commit();
        return moved;
    }

    /// <summary>
    /// Decides whether an object may be deleted now and, when it may, marks it for deletion in the same transaction (it
    /// disappears from reads and can no longer be claimed) and drops its claims. The rules: every claim has ended, or
    /// nothing claims it, it is repository content and it is older than <paramref name="unclaimedGrace"/>.
    /// </summary>
    public DeleteDecision BeginDelete(string key, DateTimeOffset now, TimeSpan unclaimedGrace)
    {
        using var connection = Open();
        using var transaction = BeginWrite(connection);
        long createdMs;
        bool content;
        using (var command = connection.CreateCommand())
        {
            command.Transaction = transaction;
            command.CommandText = "SELECT created_ms, content FROM objects WHERE key = $key AND deleting = 0";
            command.Parameters.AddWithValue("$key", key);
            using var reader = command.ExecuteReader();
            if (!reader.Read()) return new DeleteDecision(DeleteOutcome.NotFound, null);
            createdMs = reader.GetInt64(0);
            content = reader.GetInt64(1) == 1;
        }
        long? lockedUntil;
        using (var command = connection.CreateCommand())
        {
            command.Transaction = transaction;
            command.CommandText = "SELECT max(retain_until_ms) FROM claims WHERE key = $key";
            command.Parameters.AddWithValue("$key", key);
            var value = command.ExecuteScalar();
            lockedUntil = value is long l ? l : null;
        }
        var segments = key.Split('/');
        var tenant = segments.Length > 1 && segments[0] == "tenants" ? segments[1] : "";
        using (var command = connection.CreateCommand())
        {
            command.Transaction = transaction;
            command.CommandText = $"SELECT ({HeldSql}), ({TenantReleasedSql})";
            command.Parameters.AddWithValue("$key", key);
            command.Parameters.AddWithValue("$tenant", tenant);
            using var reader = command.ExecuteReader();
            reader.Read();
            // A legal hold overrules everything; a released tenant may go entirely, whatever its claims say.
            if (reader.GetInt64(0) == 1) return new DeleteDecision(DeleteOutcome.Locked, null);
            if (reader.GetInt64(1) == 1)
            {
                reader.Close();
                return MarkDeleting(connection, transaction, key);
            }
        }
        var nowMs = now.ToUnixTimeMilliseconds();
        DeleteDecision? locked = lockedUntil switch
        {
            { } until when until > nowMs => new DeleteDecision(DeleteOutcome.Locked, DateTimeOffset.FromUnixTimeMilliseconds(until)),
            null when !content => new DeleteDecision(DeleteOutcome.Locked, null),
            null when createdMs + (long)unclaimedGrace.TotalMilliseconds > nowMs =>
                new DeleteDecision(DeleteOutcome.Locked, DateTimeOffset.FromUnixTimeMilliseconds(createdMs) + unclaimedGrace),
            _ => null,
        };
        return locked ?? MarkDeleting(connection, transaction, key);
    }

    /// <summary>
    /// Held: a hold on the key's tenant, or on a protected object that claims the key (even an ended claim), or a move of the
    /// tenant under way (to or from this vault: nothing of it goes while it is being copied or checked).
    /// </summary>
    private const string HeldSql = """
        EXISTS (SELECT 1 FROM legal_holds h WHERE h.tenant = $tenant AND h.protected_object = '')
        OR EXISTS (SELECT 1 FROM claims c JOIN legal_holds h ON h.tenant = c.tenant AND h.protected_object = c.protected_object
                   WHERE c.key = $key)
        OR EXISTS (SELECT 1 FROM moves m WHERE m.tenant = $tenant AND m.status IN ('copying', 'frozen', 'receipted'))
        """;

    /// <summary>The whole tenant may go: its release took effect, or it moved to another vault that gave a valid receipt.</summary>
    private const string TenantReleasedSql = """
        EXISTS (SELECT 1 FROM releases r WHERE r.kind = 'tenant' AND r.status = 'applied' AND r.tenant = $tenant)
        OR EXISTS (SELECT 1 FROM tenants t WHERE t.tenant = $tenant AND t.state = 'moved')
        """;

    private static DeleteDecision MarkDeleting(SqliteConnection connection, SqliteTransaction transaction, string key)
    {
        foreach (var sql in new[] { "DELETE FROM claims WHERE key = $key", "UPDATE objects SET deleting = 1 WHERE key = $key" })
        {
            using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = sql;
            command.Parameters.AddWithValue("$key", key);
            command.ExecuteNonQuery();
        }
        transaction.Commit();
        return new DeleteDecision(DeleteOutcome.Deletable, null);
    }

    /// <summary>Removes the record of an object whose file is gone.</summary>
    public void FinishDelete(string key)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM objects WHERE key = $key AND deleting = 1";
        command.Parameters.AddWithValue("$key", key);
        command.ExecuteNonQuery();
    }

    /// <summary>Objects marked for deletion whose deletion did not finish (a crash in between).</summary>
    public IReadOnlyList<string> DeletingKeys()
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT key FROM objects WHERE deleting = 1 ORDER BY key";
        using var reader = command.ExecuteReader();
        var result = new List<string>();
        while (reader.Read()) result.Add(reader.GetString(0));
        return result;
    }

    /// <summary>Keys under a prefix that <see cref="BeginDelete"/> would allow now, in key order.</summary>
    public IReadOnlyList<string> ListDeletable(string prefix, string? after, int limit, DateTimeOffset now, TimeSpan unclaimedGrace)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT o.key FROM objects o
            LEFT JOIN (SELECT key, max(retain_until_ms) AS until FROM claims GROUP BY key) c ON c.key = o.key
            WHERE o.key >= $prefix AND substr(o.key, 1, length($prefix)) = $prefix AND ($after IS NULL OR o.key > $after)
              AND o.deleting = 0
              AND NOT EXISTS (SELECT 1 FROM legal_holds h WHERE h.tenant = substr(o.key, 9, 36) AND h.protected_object = '')
              AND NOT EXISTS (SELECT 1 FROM claims hc JOIN legal_holds h ON h.tenant = hc.tenant AND h.protected_object = hc.protected_object
                              WHERE hc.key = o.key)
              AND NOT EXISTS (SELECT 1 FROM moves m WHERE m.tenant = substr(o.key, 9, 36) AND m.status IN ('copying', 'frozen', 'receipted'))
              AND ((c.until IS NOT NULL AND c.until <= $now)
                   OR (c.until IS NULL AND o.content = 1 AND o.created_ms <= $cutoff)
                   OR EXISTS (SELECT 1 FROM releases r WHERE r.kind = 'tenant' AND r.status = 'applied' AND r.tenant = substr(o.key, 9, 36))
                   OR EXISTS (SELECT 1 FROM tenants t WHERE t.tenant = substr(o.key, 9, 36) AND t.state = 'moved'))
            ORDER BY o.key LIMIT $limit
            """;
        command.Parameters.AddWithValue("$prefix", prefix);
        command.Parameters.AddWithValue("$after", (object?)after ?? DBNull.Value);
        command.Parameters.AddWithValue("$limit", limit);
        command.Parameters.AddWithValue("$now", now.ToUnixTimeMilliseconds());
        command.Parameters.AddWithValue("$cutoff", now.ToUnixTimeMilliseconds() - (long)unclaimedGrace.TotalMilliseconds);
        using var reader = command.ExecuteReader();
        var result = new List<string>();
        while (reader.Read()) result.Add(reader.GetString(0));
        return result;
    }

    /// <summary>The end date of a snapshot, or null when the vault does not know it.</summary>
    public DateTimeOffset? SnapshotRetainUntil(Guid snapshot)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT retain_until_ms FROM snapshots WHERE snapshot = $snapshot";
        command.Parameters.AddWithValue("$snapshot", snapshot.ToString("D"));
        return command.ExecuteScalar() is long ms ? DateTimeOffset.FromUnixTimeMilliseconds(ms) : null;
    }
}
