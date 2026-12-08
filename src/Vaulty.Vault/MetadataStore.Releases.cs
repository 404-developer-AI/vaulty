using System.Globalization;
using Microsoft.Data.Sqlite;

namespace Vaulty.Vault;

/// <summary>What a release frees once its waiting period has passed.</summary>
public enum ReleaseKind
{
    /// <summary>A shorter retention: end dates move earlier by a duration, for one protected object or a whole tenant.</summary>
    Retention,

    /// <summary>A whole protected object leaves the backup: its claims end.</summary>
    ProtectedObject,

    /// <summary>A customer leaves: everything of the tenant may go.</summary>
    Tenant,
}

public enum ReleaseStatus
{
    Pending,
    Cancelled,

    /// <summary>A legal hold stopped it; a new request is needed after the hold is lifted.</summary>
    Stopped,
    Applied,
}

public sealed record Release(
    long Id, ReleaseKind Kind, Guid Tenant, Guid? ProtectedObject, TimeSpan? ShortenBy, DateTimeOffset RequestedAt,
    DateTimeOffset EffectiveAt, ReleaseStatus Status, DateTimeOffset? ClosedAt, string RequestedBy);

public sealed record LegalHold(Guid Tenant, Guid? ProtectedObject, DateTimeOffset PlacedAt, string PlacedBy);

public sealed record VaultEvent(long Id, DateTimeOffset At, string Severity, string Kind, string Message, bool Alarm, DateTimeOffset? SentAt);

/// <summary>Releases, legal holds, local settings and the vault's own log.</summary>
public sealed partial class MetadataStore
{
    private static string Name(ReleaseKind kind) => kind switch
    {
        ReleaseKind.Retention => "retention",
        ReleaseKind.ProtectedObject => "protected-object",
        _ => "tenant",
    };

    private static ReleaseKind ParseKind(string value) => value switch
    {
        "retention" => ReleaseKind.Retention,
        "protected-object" => ReleaseKind.ProtectedObject,
        _ => ReleaseKind.Tenant,
    };

    private static string Name(ReleaseStatus status) => status.ToString().ToLowerInvariant();

    private static ReleaseStatus ParseStatus(string value) => Enum.Parse<ReleaseStatus>(value, ignoreCase: true);

    // ---- settings (written on the vault's console only)

    public string? GetSetting(string name)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT value FROM settings WHERE name = $name";
        command.Parameters.AddWithValue("$name", name);
        return command.ExecuteScalar() as string;
    }

    public void SetSetting(string name, string value)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "INSERT INTO settings (name, value) VALUES ($name, $value) ON CONFLICT (name) DO UPDATE SET value = excluded.value";
        command.Parameters.AddWithValue("$name", name);
        command.Parameters.AddWithValue("$value", value);
        command.ExecuteNonQuery();
    }

    // ---- the vault's own log

    public long AddEvent(DateTimeOffset at, string severity, string kind, string message, bool alarm)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO events (at_ms, severity, kind, message, alarm) VALUES ($at, $severity, $kind, $message, $alarm) RETURNING id
            """;
        command.Parameters.AddWithValue("$at", at.ToUnixTimeMilliseconds());
        command.Parameters.AddWithValue("$severity", severity);
        command.Parameters.AddWithValue("$kind", kind);
        command.Parameters.AddWithValue("$message", message);
        command.Parameters.AddWithValue("$alarm", alarm ? 1 : 0);
        return (long)command.ExecuteScalar()!;
    }

    public IReadOnlyList<VaultEvent> Events(int limit, bool unsentAlarmsOnly = false)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = unsentAlarmsOnly
            ? "SELECT id, at_ms, severity, kind, message, alarm, sent_ms FROM events WHERE alarm = 1 AND sent_ms IS NULL ORDER BY id LIMIT $limit"
            : "SELECT id, at_ms, severity, kind, message, alarm, sent_ms FROM events ORDER BY id DESC LIMIT $limit";
        command.Parameters.AddWithValue("$limit", limit);
        using var reader = command.ExecuteReader();
        var result = new List<VaultEvent>();
        while (reader.Read())
        {
            result.Add(new VaultEvent(reader.GetInt64(0), DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(1)), reader.GetString(2),
                reader.GetString(3), reader.GetString(4), reader.GetInt64(5) == 1,
                reader.IsDBNull(6) ? null : DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(6))));
        }
        return result;
    }

    public void MarkEventsSent(IEnumerable<long> ids, DateTimeOffset at)
    {
        using var connection = Open();
        using var transaction = BeginWrite(connection);
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "UPDATE events SET sent_ms = $at WHERE id = $id";
        var id = command.Parameters.Add("$id", SqliteType.Integer);
        command.Parameters.AddWithValue("$at", at.ToUnixTimeMilliseconds());
        foreach (var value in ids)
        {
            id.Value = value;
            command.ExecuteNonQuery();
        }
        transaction.Commit();
    }

    // ---- releases

    /// <summary>
    /// Starts a release, or returns the pending one with the same scope: requests never stack, asking again keeps the
    /// first date. Returns null when a legal hold covers the scope.
    /// </summary>
    public (Release? Release, bool Created) RequestRelease(ReleaseKind kind, Guid tenant, Guid? protectedObject, TimeSpan? shortenBy,
        DateTimeOffset now, TimeSpan wait, string requestedBy)
    {
        using var connection = Open();
        using var transaction = BeginWrite(connection);
        if (IsHeld(connection, transaction, tenant, protectedObject)) return (null, false);
        var shortenMs = shortenBy is { } by ? (long)by.TotalMilliseconds : (long?)null;
        using (var find = connection.CreateCommand())
        {
            find.Transaction = transaction;
            find.CommandText = $"""
                SELECT {ReleaseColumns} FROM releases
                WHERE status = 'pending' AND kind = $kind AND tenant = $tenant AND protected_object IS $object AND shorten_by_ms IS $shorten
                ORDER BY id LIMIT 1
                """;
            find.Parameters.AddWithValue("$kind", Name(kind));
            find.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
            find.Parameters.AddWithValue("$object", (object?)protectedObject?.ToString("D") ?? DBNull.Value);
            find.Parameters.AddWithValue("$shorten", (object?)shortenMs ?? DBNull.Value);
            using var reader = find.ExecuteReader();
            if (reader.Read()) return (ReadRelease(reader), false);
        }
        long id;
        using (var insert = connection.CreateCommand())
        {
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO releases (kind, tenant, protected_object, shorten_by_ms, requested_ms, effective_ms, status, requested_by)
                VALUES ($kind, $tenant, $object, $shorten, $now, $effective, 'pending', $by) RETURNING id
                """;
            insert.Parameters.AddWithValue("$kind", Name(kind));
            insert.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
            insert.Parameters.AddWithValue("$object", (object?)protectedObject?.ToString("D") ?? DBNull.Value);
            insert.Parameters.AddWithValue("$shorten", (object?)shortenMs ?? DBNull.Value);
            insert.Parameters.AddWithValue("$now", now.ToUnixTimeMilliseconds());
            insert.Parameters.AddWithValue("$effective", (now + wait).ToUnixTimeMilliseconds());
            insert.Parameters.AddWithValue("$by", requestedBy);
            id = (long)insert.ExecuteScalar()!;
        }
        transaction.Commit();
        return (FindRelease(id), true);
    }

    private const string ReleaseColumns =
        "id, kind, tenant, protected_object, shorten_by_ms, requested_ms, effective_ms, status, closed_ms, requested_by";

    private static Release ReadRelease(SqliteDataReader reader) => new(
        reader.GetInt64(0), ParseKind(reader.GetString(1)), Guid.Parse(reader.GetString(2)),
        reader.IsDBNull(3) ? null : Guid.Parse(reader.GetString(3)),
        reader.IsDBNull(4) ? null : TimeSpan.FromMilliseconds(reader.GetInt64(4)),
        DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(5)), DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(6)),
        ParseStatus(reader.GetString(7)), reader.IsDBNull(8) ? null : DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(8)),
        reader.GetString(9));

    public Release? FindRelease(long id)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {ReleaseColumns} FROM releases WHERE id = $id";
        command.Parameters.AddWithValue("$id", id);
        using var reader = command.ExecuteReader();
        return reader.Read() ? ReadRelease(reader) : null;
    }

    public IReadOnlyList<Release> ListReleases(bool pendingOnly)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {ReleaseColumns} FROM releases {(pendingOnly ? "WHERE status = 'pending'" : "")} ORDER BY id";
        using var reader = command.ExecuteReader();
        var result = new List<Release>();
        while (reader.Read()) result.Add(ReadRelease(reader));
        return result;
    }

    /// <summary>Closes a pending release as cancelled or stopped; false when it is not pending.</summary>
    public bool CloseRelease(long id, ReleaseStatus status, DateTimeOffset at)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "UPDATE releases SET status = $status, closed_ms = $at WHERE id = $id AND status = 'pending'";
        command.Parameters.AddWithValue("$status", Name(status));
        command.Parameters.AddWithValue("$at", at.ToUnixTimeMilliseconds());
        command.Parameters.AddWithValue("$id", id);
        return command.ExecuteNonQuery() == 1;
    }

    /// <summary>
    /// Applies a pending release whose waiting period has ended, in one transaction: end dates move to at most
    /// <paramref name="at"/> (never later than they were), and the release is marked applied. False when it is no longer
    /// pending, not yet due, or a legal hold covers it.
    /// </summary>
    public bool ApplyRelease(long id, DateTimeOffset at)
    {
        using var connection = Open();
        using var transaction = BeginWrite(connection);
        Release release;
        using (var find = connection.CreateCommand())
        {
            find.Transaction = transaction;
            find.CommandText = $"SELECT {ReleaseColumns} FROM releases WHERE id = $id AND status = 'pending'";
            find.Parameters.AddWithValue("$id", id);
            using var reader = find.ExecuteReader();
            if (!reader.Read()) return false;
            release = ReadRelease(reader);
        }
        if (release.EffectiveAt > at || IsHeld(connection, transaction, release.Tenant, release.ProtectedObject)) return false;

        var atMs = at.ToUnixTimeMilliseconds();
        // A shorter retention moves end dates earlier by the duration, but never before the end of the waiting period
        // and never later than they were. The other kinds end every claim in scope now.
        var newEnd = release.Kind == ReleaseKind.Retention
            ? "min(retain_until_ms, max(retain_until_ms - $shorten, $at))"
            : "min(retain_until_ms, $at)";
        foreach (var table in new[] { "claims", "snapshots" })
        {
            using var update = connection.CreateCommand();
            update.Transaction = transaction;
            update.CommandText = $"UPDATE {table} SET retain_until_ms = {newEnd} WHERE tenant = $tenant AND ($object IS NULL OR protected_object = $object)";
            update.Parameters.AddWithValue("$at", atMs);
            update.Parameters.AddWithValue("$shorten", (long)(release.ShortenBy ?? TimeSpan.Zero).TotalMilliseconds);
            update.Parameters.AddWithValue("$tenant", release.Tenant.ToString("D"));
            update.Parameters.AddWithValue("$object", (object?)release.ProtectedObject?.ToString("D") ?? DBNull.Value);
            update.ExecuteNonQuery();
        }
        using (var close = connection.CreateCommand())
        {
            close.Transaction = transaction;
            close.CommandText = "UPDATE releases SET status = 'applied', closed_ms = $at WHERE id = $id";
            close.Parameters.AddWithValue("$at", atMs);
            close.Parameters.AddWithValue("$id", id);
            close.ExecuteNonQuery();
        }
        transaction.Commit();
        return true;
    }

    /// <summary>Whether a tenant release took effect, and whether a legal hold covers the tenant or any of its protected objects.</summary>
    public (bool Released, bool Held) TenantState(Guid tenant)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT EXISTS (SELECT 1 FROM releases WHERE kind = 'tenant' AND status = 'applied' AND tenant = $tenant),
                   EXISTS (SELECT 1 FROM legal_holds WHERE tenant = $tenant)
            """;
        command.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
        using var reader = command.ExecuteReader();
        reader.Read();
        return (reader.GetInt64(0) == 1, reader.GetInt64(1) == 1);
    }

    // ---- legal holds

    /// <summary>
    /// Places a legal hold on a tenant (no protected object) or one protected object, and stops every pending release it
    /// covers. Returns the stopped releases.
    /// </summary>
    public IReadOnlyList<Release> PlaceLegalHold(Guid tenant, Guid? protectedObject, DateTimeOffset at, string placedBy)
    {
        using var connection = Open();
        using var transaction = BeginWrite(connection);
        using (var insert = connection.CreateCommand())
        {
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO legal_holds (tenant, protected_object, placed_ms, placed_by) VALUES ($tenant, $object, $at, $by)
                ON CONFLICT (tenant, protected_object) DO NOTHING
                """;
            insert.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
            insert.Parameters.AddWithValue("$object", protectedObject?.ToString("D") ?? "");
            insert.Parameters.AddWithValue("$at", at.ToUnixTimeMilliseconds());
            insert.Parameters.AddWithValue("$by", placedBy);
            insert.ExecuteNonQuery();
        }
        var stopped = new List<Release>();
        using (var find = connection.CreateCommand())
        {
            find.Transaction = transaction;
            // A hold on a tenant covers all its releases; a hold on an object covers that object's releases and the
            // releases of the whole tenant (they would free the object too).
            find.CommandText = $"""
                SELECT {ReleaseColumns} FROM releases
                WHERE status = 'pending' AND tenant = $tenant AND ($object IS NULL OR protected_object IS NULL OR protected_object = $object)
                """;
            find.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
            find.Parameters.AddWithValue("$object", (object?)protectedObject?.ToString("D") ?? DBNull.Value);
            using var reader = find.ExecuteReader();
            while (reader.Read()) stopped.Add(ReadRelease(reader));
        }
        foreach (var release in stopped)
        {
            using var close = connection.CreateCommand();
            close.Transaction = transaction;
            close.CommandText = "UPDATE releases SET status = 'stopped', closed_ms = $at WHERE id = $id";
            close.Parameters.AddWithValue("$at", at.ToUnixTimeMilliseconds());
            close.Parameters.AddWithValue("$id", release.Id);
            close.ExecuteNonQuery();
        }
        transaction.Commit();
        return stopped;
    }

    public bool LiftLegalHold(Guid tenant, Guid? protectedObject)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM legal_holds WHERE tenant = $tenant AND protected_object = $object";
        command.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
        command.Parameters.AddWithValue("$object", protectedObject?.ToString("D") ?? "");
        return command.ExecuteNonQuery() == 1;
    }

    public IReadOnlyList<LegalHold> ListLegalHolds()
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT tenant, protected_object, placed_ms, placed_by FROM legal_holds ORDER BY placed_ms";
        using var reader = command.ExecuteReader();
        var result = new List<LegalHold>();
        while (reader.Read())
        {
            var objectId = reader.GetString(1);
            result.Add(new LegalHold(Guid.Parse(reader.GetString(0)), objectId.Length == 0 ? null : Guid.Parse(objectId),
                DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(2)), reader.GetString(3)));
        }
        return result;
    }

    /// <summary>
    /// True when a hold covers the scope: a hold on the tenant, or for a whole-tenant scope a hold on any of its objects,
    /// or a hold on the protected object itself.
    /// </summary>
    private static bool IsHeld(SqliteConnection connection, SqliteTransaction transaction, Guid tenant, Guid? protectedObject)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT EXISTS (SELECT 1 FROM legal_holds WHERE tenant = $tenant
                AND (protected_object = '' OR $object IS NULL OR protected_object = $object))
            """;
        command.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
        command.Parameters.AddWithValue("$object", (object?)protectedObject?.ToString("D") ?? DBNull.Value);
        return Convert.ToInt64(command.ExecuteScalar(), CultureInfo.InvariantCulture) == 1;
    }
}
