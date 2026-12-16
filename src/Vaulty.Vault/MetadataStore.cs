using System.Globalization;
using Microsoft.Data.Sqlite;

namespace Vaulty.Vault;

/// <summary>What the vault knows about one stored object.</summary>
/// <param name="LockedUntil">The latest end date of the claims on the object; null when nothing claims it.</param>
public sealed record VaultObject(string Key, long Size, byte[] Sha256, DateTimeOffset CreatedAt, bool Sealed, DateTimeOffset? LockedUntil = null);

/// <summary>A client certificate the vault trusts, by the SHA-256 of the certificate.</summary>
public sealed record VaultClient(string Thumbprint, VaultRole Role, string Name, DateTimeOffset AddedAt, DateTimeOffset? RevokedAt);

/// <summary>
/// The vault's own metadata in SQLite, on the vault itself and never in Vaulty's database: a compromised Vaulty host
/// cannot change it. The object files are the truth about what exists; this database describes them and is rebuilt from
/// the files after a crash (<see cref="FileObjectStore.RecoverAsync"/>).
/// </summary>
public sealed partial class MetadataStore
{
    private readonly string _connectionString;

    public MetadataStore(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        _connectionString = new SqliteConnectionStringBuilder { DataSource = path, Pooling = true }.ToString();
        using var connection = Open();
        Execute(connection, "PRAGMA journal_mode = WAL;");
        var version = Scalar(connection, "PRAGMA user_version");
        if (version > SchemaVersion)
        {
            throw new InvalidOperationException($"The metadata database has schema version {version}; this vault knows up to {SchemaVersion}.");
        }
        if (version == 0)
        {
            Execute(connection, $"""
                BEGIN;
                CREATE TABLE objects (
                    key        TEXT PRIMARY KEY NOT NULL,
                    size       INTEGER NOT NULL,
                    sha256     BLOB NOT NULL,
                    created_ms INTEGER NOT NULL,
                    sealed     INTEGER NOT NULL DEFAULT 0,
                    content    INTEGER NOT NULL DEFAULT 0,
                    deleting   INTEGER NOT NULL DEFAULT 0
                ) WITHOUT ROWID;
                CREATE TABLE clients (
                    thumbprint TEXT PRIMARY KEY NOT NULL,
                    role       TEXT NOT NULL,
                    name       TEXT NOT NULL,
                    added_at   TEXT NOT NULL,
                    revoked_at TEXT NULL
                ) WITHOUT ROWID;
                CREATE TABLE claims (
                    key              TEXT NOT NULL,
                    protected_object TEXT NOT NULL,
                    tenant           TEXT NOT NULL,
                    retain_until_ms  INTEGER NOT NULL,
                    PRIMARY KEY (key, protected_object)
                ) WITHOUT ROWID;
                CREATE INDEX claims_by_object ON claims (protected_object);
                CREATE TABLE snapshots (
                    snapshot         TEXT PRIMARY KEY NOT NULL,
                    tenant           TEXT NOT NULL,
                    protected_object TEXT NOT NULL,
                    retain_until_ms  INTEGER NOT NULL,
                    committed_ms     INTEGER NOT NULL
                ) WITHOUT ROWID;
                CREATE INDEX snapshots_by_object ON snapshots (protected_object);
                PRAGMA user_version = 1;
                COMMIT;
                """);
            version = 1;
        }
        if (version == 1)
        {
            // Version 2: releases with a waiting period, legal holds, local settings and the vault's own log.
            Execute(connection, """
                BEGIN;
                CREATE TABLE releases (
                    id               INTEGER PRIMARY KEY,
                    kind             TEXT NOT NULL,
                    tenant           TEXT NOT NULL,
                    protected_object TEXT NULL,
                    shorten_by_ms    INTEGER NULL,
                    requested_ms     INTEGER NOT NULL,
                    effective_ms     INTEGER NOT NULL,
                    status           TEXT NOT NULL,
                    closed_ms        INTEGER NULL,
                    requested_by     TEXT NOT NULL
                );
                CREATE INDEX releases_pending ON releases (status, effective_ms);
                CREATE TABLE legal_holds (
                    tenant           TEXT NOT NULL,
                    protected_object TEXT NOT NULL DEFAULT '',
                    placed_ms        INTEGER NOT NULL,
                    placed_by        TEXT NOT NULL,
                    PRIMARY KEY (tenant, protected_object)
                ) WITHOUT ROWID;
                CREATE TABLE settings (
                    name  TEXT PRIMARY KEY NOT NULL,
                    value TEXT NOT NULL
                ) WITHOUT ROWID;
                CREATE TABLE events (
                    id       INTEGER PRIMARY KEY,
                    at_ms    INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    kind     TEXT NOT NULL,
                    message  TEXT NOT NULL,
                    alarm    INTEGER NOT NULL,
                    sent_ms  INTEGER NULL
                );
                CREATE INDEX events_unsent ON events (alarm, sent_ms);
                PRAGMA user_version = 2;
                COMMIT;
                """);
            version = 2;
        }
        if (version == 2)
        {
            // Version 3: the tenants this vault holds. Every tenant that already has objects here is one of them.
            Execute(connection, """
                BEGIN;
                CREATE TABLE tenants (
                    tenant      TEXT PRIMARY KEY NOT NULL,
                    state       TEXT NOT NULL,
                    admitted_ms INTEGER NOT NULL,
                    admitted_by TEXT NOT NULL,
                    closed_ms   INTEGER NULL
                ) WITHOUT ROWID;
                INSERT INTO tenants (tenant, state, admitted_ms, admitted_by)
                SELECT DISTINCT substr(key, 9, 36), 'admitted', CAST(strftime('%s', 'now') AS INTEGER) * 1000, 'existing data'
                  FROM objects WHERE key LIKE 'tenants/%' AND length(key) > 45 AND substr(key, 45, 1) = '/';
                PRAGMA user_version = 3;
                COMMIT;
                """);
            version = 3;
        }
        if (version == 3)
        {
            // Version 4: other vaults confirmed as peers on the console, and moves of tenants or protected objects between
            // vaults. A tenant's scope says whether this vault holds all of it or only the protected objects moved here.
            Execute(connection, """
                BEGIN;
                CREATE TABLE peers (
                    thumbprint        TEXT PRIMARY KEY NOT NULL,
                    name              TEXT NOT NULL,
                    address           TEXT NOT NULL,
                    server_thumbprint TEXT NOT NULL,
                    certificate       BLOB NOT NULL,
                    state             TEXT NOT NULL,
                    proposed_ms       INTEGER NOT NULL,
                    proposed_by       TEXT NOT NULL,
                    confirmed_ms      INTEGER NULL
                ) WITHOUT ROWID;
                CREATE TABLE moves (
                    id               TEXT PRIMARY KEY NOT NULL,
                    direction        TEXT NOT NULL,
                    tenant           TEXT NOT NULL,
                    protected_object TEXT NULL,
                    peer             TEXT NOT NULL,
                    status           TEXT NOT NULL,
                    created_ms       INTEGER NOT NULL,
                    frozen_ms        INTEGER NULL,
                    closed_ms        INTEGER NULL,
                    objects          INTEGER NOT NULL DEFAULT 0,
                    bytes            INTEGER NOT NULL DEFAULT 0,
                    digest           TEXT NULL,
                    receipt          TEXT NULL,
                    error            TEXT NULL,
                    requested_by     TEXT NOT NULL
                ) WITHOUT ROWID;
                CREATE INDEX moves_by_tenant ON moves (tenant, status);
                ALTER TABLE tenants ADD COLUMN scope TEXT NOT NULL DEFAULT 'full';
                PRAGMA user_version = 4;
                COMMIT;
                """);
            version = 4;
        }
        if (version == 4)
        {
            // Version 5: alarm webhooks added from the Vaulty portal (a removal waits like a release), and per alarm channel
            // the last delivery and the last error, so a channel that fails is visible in the portal and not only in the log.
            Execute(connection, """
                BEGIN;
                CREATE TABLE alarm_channels (
                    id                   TEXT PRIMARY KEY NOT NULL,
                    name                 TEXT NOT NULL,
                    url                  TEXT NOT NULL,
                    format               TEXT NOT NULL,
                    secret               BLOB NOT NULL,
                    added_ms             INTEGER NOT NULL,
                    added_by             TEXT NOT NULL,
                    removal_requested_ms INTEGER NULL,
                    removal_effective_ms INTEGER NULL,
                    removal_requested_by TEXT NULL
                ) WITHOUT ROWID;
                CREATE TABLE alarm_channel_status (
                    channel       TEXT PRIMARY KEY NOT NULL,
                    last_sent_ms  INTEGER NULL,
                    last_error    TEXT NULL,
                    last_error_ms INTEGER NULL
                ) WITHOUT ROWID;
                PRAGMA user_version = 5;
                COMMIT;
                """);
        }
    }

    public const int SchemaVersion = 5;

    private static long Scalar(SqliteConnection connection, string sql)
    {
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        return Convert.ToInt64(command.ExecuteScalar(), CultureInfo.InvariantCulture);
    }

    /// <summary>Writes a consistent copy of the database to <paramref name="path"/> (SQLite's backup, then a rename over the old copy).</summary>
    public void CopyTo(string path)
    {
        var partial = path + ".partial";
        File.Delete(partial);
        using (var source = Open())
        using (var target = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = partial, Pooling = false }.ToString()))
        {
            target.Open();
            source.BackupDatabase(target);
        }
        File.Move(partial, path, overwrite: true);
    }

    private SqliteConnection Open()
    {
        var connection = new SqliteConnection(_connectionString);
        connection.Open();
        // Every commit reaches the disk before it is acknowledged.
        Execute(connection, "PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;");
        return connection;
    }

    private static void Execute(SqliteConnection connection, string sql)
    {
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    private static string Time(DateTimeOffset value) => value.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);

    private static DateTimeOffset ParseTime(string value) =>
        DateTimeOffset.Parse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);

    // ---- objects

    /// <summary>Records an object; a second record for the same key is ignored (the first write won).</summary>
    public void AddObject(VaultObject value)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO objects (key, size, sha256, created_ms, sealed, content) VALUES ($key, $size, $sha, $created, $sealed, $content)
            ON CONFLICT (key) DO NOTHING
            """;
        command.Parameters.AddWithValue("$key", value.Key);
        command.Parameters.AddWithValue("$size", value.Size);
        command.Parameters.AddWithValue("$sha", value.Sha256);
        command.Parameters.AddWithValue("$created", value.CreatedAt.ToUnixTimeMilliseconds());
        command.Parameters.AddWithValue("$sealed", value.Sealed ? 1 : 0);
        command.Parameters.AddWithValue("$content", ObjectKeys.IsContent(value.Key) ? 1 : 0);
        command.ExecuteNonQuery();
    }

    /// <summary>Records or replaces a pointer; pointers stay unsealed.</summary>
    public void PutPointer(VaultObject value)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO objects (key, size, sha256, created_ms, sealed, content) VALUES ($key, $size, $sha, $created, 0, 0)
            ON CONFLICT (key) DO UPDATE SET size = excluded.size, sha256 = excluded.sha256, created_ms = excluded.created_ms
            """;
        command.Parameters.AddWithValue("$key", value.Key);
        command.Parameters.AddWithValue("$size", value.Size);
        command.Parameters.AddWithValue("$sha", value.Sha256);
        command.Parameters.AddWithValue("$created", value.CreatedAt.ToUnixTimeMilliseconds());
        command.ExecuteNonQuery();
    }

    public void MarkSealed(string key)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "UPDATE objects SET sealed = 1 WHERE key = $key";
        command.Parameters.AddWithValue("$key", key);
        command.ExecuteNonQuery();
    }

    public VaultObject? FindObject(string key)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {ObjectColumns} FROM objects o WHERE o.key = $key AND o.deleting = 0";
        command.Parameters.AddWithValue("$key", key);
        using var reader = command.ExecuteReader();
        return reader.Read() ? ReadObject(reader) : null;
    }

    /// <summary>Objects whose key starts with <paramref name="prefix"/>, in ordinal key order, after <paramref name="after"/>.</summary>
    public IReadOnlyList<VaultObject> ListObjects(string prefix, string? after, int limit)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"""
            SELECT {ObjectColumns} FROM objects o
            WHERE o.key >= $prefix AND substr(o.key, 1, length($prefix)) = $prefix AND ($after IS NULL OR o.key > $after)
              AND o.deleting = 0
            ORDER BY o.key LIMIT $limit
            """;
        command.Parameters.AddWithValue("$prefix", prefix);
        command.Parameters.AddWithValue("$after", (object?)after ?? DBNull.Value);
        command.Parameters.AddWithValue("$limit", limit);
        using var reader = command.ExecuteReader();
        var result = new List<VaultObject>();
        while (reader.Read()) result.Add(ReadObject(reader));
        return result;
    }

    public IReadOnlyList<string> UnsealedKeys()
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT key FROM objects WHERE sealed = 0 AND deleting = 0 AND key NOT LIKE '%/LATEST' ORDER BY key";
        using var reader = command.ExecuteReader();
        var result = new List<string>();
        while (reader.Read()) result.Add(reader.GetString(0));
        return result;
    }

    public (long Objects, long Bytes, long Unsealed) Totals()
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT count(*), coalesce(sum(size), 0), coalesce(sum(CASE WHEN sealed = 0 AND key NOT LIKE '%/LATEST' THEN 1 ELSE 0 END), 0)
              FROM objects WHERE deleting = 0
            """;
        using var reader = command.ExecuteReader();
        reader.Read();
        return (reader.GetInt64(0), reader.GetInt64(1), reader.GetInt64(2));
    }

    /// <summary>The columns <see cref="ReadObject"/> reads; the lock is the latest end date of the object's claims.</summary>
    private const string ObjectColumns =
        "o.key, o.size, o.sha256, o.created_ms, o.sealed, (SELECT max(c.retain_until_ms) FROM claims c WHERE c.key = o.key)";

    private static VaultObject ReadObject(SqliteDataReader reader) =>
        new(reader.GetString(0), reader.GetInt64(1), (byte[])reader[2], DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(3)),
            reader.GetInt64(4) == 1, reader.IsDBNull(5) ? null : DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(5)));

    // ---- clients

    public void AddClient(VaultClient client)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO clients (thumbprint, role, name, added_at, revoked_at) VALUES ($thumbprint, $role, $name, $added, NULL)
            """;
        command.Parameters.AddWithValue("$thumbprint", client.Thumbprint);
        command.Parameters.AddWithValue("$role", VaultPermissions.Name(client.Role));
        command.Parameters.AddWithValue("$name", client.Name);
        command.Parameters.AddWithValue("$added", Time(client.AddedAt));
        command.ExecuteNonQuery();
    }

    /// <summary>Revokes a client; returns false when the thumbprint is unknown or already revoked.</summary>
    public bool RevokeClient(string thumbprint, DateTimeOffset at)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "UPDATE clients SET revoked_at = $at WHERE thumbprint = $thumbprint AND revoked_at IS NULL";
        command.Parameters.AddWithValue("$thumbprint", thumbprint);
        command.Parameters.AddWithValue("$at", Time(at));
        return command.ExecuteNonQuery() == 1;
    }

    public VaultClient? FindClient(string thumbprint)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT thumbprint, role, name, added_at, revoked_at FROM clients WHERE thumbprint = $thumbprint";
        command.Parameters.AddWithValue("$thumbprint", thumbprint);
        using var reader = command.ExecuteReader();
        return reader.Read() ? ReadClient(reader) : null;
    }

    public IReadOnlyList<VaultClient> ListClients()
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT thumbprint, role, name, added_at, revoked_at FROM clients ORDER BY added_at";
        using var reader = command.ExecuteReader();
        var result = new List<VaultClient>();
        while (reader.Read()) result.Add(ReadClient(reader));
        return result;
    }

    private static VaultClient ReadClient(SqliteDataReader reader)
    {
        // An unknown role in the table (written by hand) never grants anything: it reads as revoked. So does "peer": peers
        // come from the console's peer list, never from the client table.
        var known = VaultPermissions.TryParse(reader.GetString(1), out var role);
        var revoked = reader.IsDBNull(4) ? (DateTimeOffset?)null : ParseTime(reader.GetString(4));
        return new VaultClient(reader.GetString(0), role, reader.GetString(2), ParseTime(reader.GetString(3)),
            known ? revoked : revoked ?? DateTimeOffset.MinValue);
    }
}
