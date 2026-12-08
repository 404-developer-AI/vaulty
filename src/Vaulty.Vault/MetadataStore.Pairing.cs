using System.Globalization;
using Microsoft.Data.Sqlite;

namespace Vaulty.Vault;

/// <summary>An open pairing: the key derived from the code shown on the console (never the code), until when, and failed tries.</summary>
public sealed record PendingPairing(byte[] Key, DateTimeOffset ExpiresAt, int Failures);

public sealed partial class MetadataStore
{
    private const string PairingKey = "pairing.key";
    private const string PairingExpires = "pairing.expires_ms";
    private const string PairingFailures = "pairing.failures";

    /// <summary>Opens a pairing; an earlier open one is replaced.</summary>
    public void OpenPairing(byte[] key, DateTimeOffset expiresAt)
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction();
        Set(connection, transaction, PairingKey, Convert.ToBase64String(key));
        Set(connection, transaction, PairingExpires, expiresAt.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture));
        Set(connection, transaction, PairingFailures, "0");
        transaction.Commit();
    }

    public PendingPairing? CurrentPairing()
    {
        var key = GetSetting(PairingKey);
        var expires = GetSetting(PairingExpires);
        if (string.IsNullOrEmpty(key) || expires is null) return null;
        return new PendingPairing(Convert.FromBase64String(key), DateTimeOffset.FromUnixTimeMilliseconds(long.Parse(expires, CultureInfo.InvariantCulture)),
            int.Parse(GetSetting(PairingFailures) ?? "0", CultureInfo.InvariantCulture));
    }

    /// <summary>Counts a failed try; at <paramref name="max"/> failures the pairing closes. Returns the failures so far.</summary>
    public int RecordPairingFailure(int max)
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction();
        var failures = int.Parse(Get(connection, transaction, PairingFailures) ?? "0", CultureInfo.InvariantCulture) + 1;
        if (failures >= max) Close(connection, transaction);
        else Set(connection, transaction, PairingFailures, failures.ToString(CultureInfo.InvariantCulture));
        transaction.Commit();
        return failures;
    }

    public void ClosePairing()
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction();
        Close(connection, transaction);
        transaction.Commit();
    }

    /// <summary>
    /// Records the paired clients and closes the pairing in one transaction: all of them or none, and a code works once.
    /// False when the pairing was closed in the meantime.
    /// </summary>
    public bool CompletePairing(byte[] key, IReadOnlyList<VaultClient> clients)
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction();
        if (Get(connection, transaction, PairingKey) != Convert.ToBase64String(key)) return false;
        foreach (var client in clients)
        {
            using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = """
                INSERT INTO clients (thumbprint, role, name, added_at, revoked_at) VALUES ($thumbprint, $role, $name, $added, NULL)
                ON CONFLICT (thumbprint) DO NOTHING
                """;
            command.Parameters.AddWithValue("$thumbprint", client.Thumbprint);
            command.Parameters.AddWithValue("$role", VaultPermissions.Name(client.Role));
            command.Parameters.AddWithValue("$name", client.Name);
            command.Parameters.AddWithValue("$added", Time(client.AddedAt));
            command.ExecuteNonQuery();
        }
        Close(connection, transaction);
        transaction.Commit();
        return true;
    }

    private static void Close(SqliteConnection connection, SqliteTransaction transaction)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "DELETE FROM settings WHERE name IN ($a, $b, $c)";
        command.Parameters.AddWithValue("$a", PairingKey);
        command.Parameters.AddWithValue("$b", PairingExpires);
        command.Parameters.AddWithValue("$c", PairingFailures);
        command.ExecuteNonQuery();
    }

    private static string? Get(SqliteConnection connection, SqliteTransaction transaction, string name)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "SELECT value FROM settings WHERE name = $name";
        command.Parameters.AddWithValue("$name", name);
        return command.ExecuteScalar() as string;
    }

    private static void Set(SqliteConnection connection, SqliteTransaction transaction, string name, string value)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "INSERT INTO settings (name, value) VALUES ($name, $value) ON CONFLICT (name) DO UPDATE SET value = excluded.value";
        command.Parameters.AddWithValue("$name", name);
        command.Parameters.AddWithValue("$value", value);
        command.ExecuteNonQuery();
    }
}
