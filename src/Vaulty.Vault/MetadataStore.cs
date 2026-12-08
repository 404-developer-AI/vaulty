using System.Globalization;
using Microsoft.Data.Sqlite;

namespace Vaulty.Vault;

/// <summary>What the vault knows about one stored object.</summary>
public sealed record VaultObject(string Key, long Size, byte[] Sha256, DateTimeOffset CreatedAt, bool Sealed);

/// <summary>A client certificate the vault trusts, by the SHA-256 of the certificate.</summary>
public sealed record VaultClient(string Thumbprint, VaultRole Role, string Name, DateTimeOffset AddedAt, DateTimeOffset? RevokedAt);

/// <summary>
/// The vault's own metadata in SQLite, on the vault itself and never in Vaulty's database: a compromised Vaulty host
/// cannot change it. The object files are the truth about what exists; this database describes them and is rebuilt from
/// the files after a crash (<see cref="FileObjectStore.RecoverAsync"/>).
/// </summary>
public sealed class MetadataStore
{
    private readonly string _connectionString;

    public MetadataStore(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        _connectionString = new SqliteConnectionStringBuilder { DataSource = path, Pooling = true }.ToString();
        using var connection = Open();
        Execute(connection, """
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS objects (
                key        TEXT PRIMARY KEY NOT NULL,
                size       INTEGER NOT NULL,
                sha256     BLOB NOT NULL,
                created_at TEXT NOT NULL,
                sealed     INTEGER NOT NULL DEFAULT 0
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS clients (
                thumbprint TEXT PRIMARY KEY NOT NULL,
                role       TEXT NOT NULL,
                name       TEXT NOT NULL,
                added_at   TEXT NOT NULL,
                revoked_at TEXT NULL
            ) WITHOUT ROWID;
            """);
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
            INSERT INTO objects (key, size, sha256, created_at, sealed) VALUES ($key, $size, $sha, $created, $sealed)
            ON CONFLICT (key) DO NOTHING
            """;
        command.Parameters.AddWithValue("$key", value.Key);
        command.Parameters.AddWithValue("$size", value.Size);
        command.Parameters.AddWithValue("$sha", value.Sha256);
        command.Parameters.AddWithValue("$created", Time(value.CreatedAt));
        command.Parameters.AddWithValue("$sealed", value.Sealed ? 1 : 0);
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
        command.CommandText = "SELECT key, size, sha256, created_at, sealed FROM objects WHERE key = $key";
        command.Parameters.AddWithValue("$key", key);
        using var reader = command.ExecuteReader();
        return reader.Read() ? ReadObject(reader) : null;
    }

    /// <summary>Objects whose key starts with <paramref name="prefix"/>, in ordinal key order, after <paramref name="after"/>.</summary>
    public IReadOnlyList<VaultObject> ListObjects(string prefix, string? after, int limit)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT key, size, sha256, created_at, sealed FROM objects
            WHERE key >= $prefix AND substr(key, 1, length($prefix)) = $prefix AND ($after IS NULL OR key > $after)
            ORDER BY key LIMIT $limit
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
        command.CommandText = "SELECT key FROM objects WHERE sealed = 0 ORDER BY key";
        using var reader = command.ExecuteReader();
        var result = new List<string>();
        while (reader.Read()) result.Add(reader.GetString(0));
        return result;
    }

    public (long Objects, long Bytes, long Unsealed) Totals()
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT count(*), coalesce(sum(size), 0), coalesce(sum(1 - sealed), 0) FROM objects";
        using var reader = command.ExecuteReader();
        reader.Read();
        return (reader.GetInt64(0), reader.GetInt64(1), reader.GetInt64(2));
    }

    private static VaultObject ReadObject(SqliteDataReader reader) =>
        new(reader.GetString(0), reader.GetInt64(1), (byte[])reader[2], ParseTime(reader.GetString(3)), reader.GetInt64(4) == 1);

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
        // An unknown role in the table (written by hand) never grants anything: it reads as revoked.
        var known = VaultPermissions.TryParse(reader.GetString(1), out var role);
        var revoked = reader.IsDBNull(4) ? (DateTimeOffset?)null : ParseTime(reader.GetString(4));
        return new VaultClient(reader.GetString(0), role, reader.GetString(2), ParseTime(reader.GetString(3)),
            known ? revoked : revoked ?? DateTimeOffset.MinValue);
    }
}
