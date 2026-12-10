using Microsoft.Data.Sqlite;

namespace Vaulty.Vault;

public enum PeerState
{
    /// <summary>Vaulty proposed it; it is trusted for nothing until the console confirms it.</summary>
    Proposed,

    /// <summary>Confirmed on this vault's console: may fetch what a move to it covers, and its receipts count.</summary>
    Confirmed,

    /// <summary>Removed on the console; a new proposal starts over.</summary>
    Removed,
}

/// <summary>Another vault, by the SHA-256 of its identity certificate.</summary>
/// <param name="Address">https://host:port of the other vault.</param>
/// <param name="ServerThumbprint">Its TLS certificate, pinned when this vault connects to it.</param>
/// <param name="Certificate">Its identity certificate (DER): authenticates it as a client and verifies its receipts.</param>
public sealed record VaultPeer(string Thumbprint, string Name, string Address, string ServerThumbprint, byte[] Certificate, PeerState State,
    DateTimeOffset ProposedAt, string ProposedBy, DateTimeOffset? ConfirmedAt)
{
    public string Fingerprint => PeerIdentity.FingerprintOf(Thumbprint);
}

public sealed partial class MetadataStore
{
    /// <summary>
    /// Records a proposed peer. A confirmed peer with the same certificate stays confirmed (proposing again changes nothing);
    /// a removed one becomes proposed again, with the new address.
    /// </summary>
    public VaultPeer ProposePeer(VaultPeer peer)
    {
        ArgumentNullException.ThrowIfNull(peer);
        using (var connection = Open())
        using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                INSERT INTO peers (thumbprint, name, address, server_thumbprint, certificate, state, proposed_ms, proposed_by, confirmed_ms)
                VALUES ($thumbprint, $name, $address, $server, $certificate, 'proposed', $at, $by, NULL)
                ON CONFLICT (thumbprint) DO UPDATE SET name = excluded.name, address = excluded.address, server_thumbprint = excluded.server_thumbprint,
                    state = 'proposed', proposed_ms = excluded.proposed_ms, proposed_by = excluded.proposed_by, confirmed_ms = NULL
                WHERE peers.state <> 'confirmed'
                """;
            command.Parameters.AddWithValue("$thumbprint", peer.Thumbprint);
            command.Parameters.AddWithValue("$name", peer.Name);
            command.Parameters.AddWithValue("$address", peer.Address);
            command.Parameters.AddWithValue("$server", peer.ServerThumbprint);
            command.Parameters.AddWithValue("$certificate", peer.Certificate);
            command.Parameters.AddWithValue("$at", peer.ProposedAt.ToUnixTimeMilliseconds());
            command.Parameters.AddWithValue("$by", peer.ProposedBy);
            command.ExecuteNonQuery();
        }
        return FindPeer(peer.Thumbprint)!;
    }

    /// <summary>Confirms a proposed peer (on the console). False when no proposed peer has that thumbprint.</summary>
    public bool ConfirmPeer(string thumbprint, DateTimeOffset at) => SetPeerState(thumbprint, "confirmed", "proposed", at);

    /// <summary>Removes a peer (on the console): it is trusted for nothing from now on.</summary>
    public bool RemovePeer(string thumbprint, DateTimeOffset at) => SetPeerState(thumbprint, "removed", null, at);

    private bool SetPeerState(string thumbprint, string state, string? from, DateTimeOffset at)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"""
            UPDATE peers SET state = $state, confirmed_ms = CASE WHEN $state = 'confirmed' THEN $at ELSE NULL END
            WHERE thumbprint = $thumbprint AND state <> $state {(from is null ? "" : "AND state = $from")}
            """;
        command.Parameters.AddWithValue("$state", state);
        command.Parameters.AddWithValue("$at", at.ToUnixTimeMilliseconds());
        command.Parameters.AddWithValue("$thumbprint", thumbprint);
        if (from is not null) command.Parameters.AddWithValue("$from", from);
        return command.ExecuteNonQuery() == 1;
    }

    public VaultPeer? FindPeer(string thumbprint)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {PeerColumns} FROM peers WHERE thumbprint = $thumbprint";
        command.Parameters.AddWithValue("$thumbprint", thumbprint);
        using var reader = command.ExecuteReader();
        return reader.Read() ? ReadPeer(reader) : null;
    }

    /// <summary>The confirmed peer with this thumbprint, or null (unknown, only proposed, or removed).</summary>
    public VaultPeer? ConfirmedPeer(string thumbprint) => FindPeer(thumbprint) is { State: PeerState.Confirmed } peer ? peer : null;

    public IReadOnlyList<VaultPeer> ListPeers()
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {PeerColumns} FROM peers ORDER BY proposed_ms";
        using var reader = command.ExecuteReader();
        var list = new List<VaultPeer>();
        while (reader.Read()) list.Add(ReadPeer(reader));
        return list;
    }

    private const string PeerColumns = "thumbprint, name, address, server_thumbprint, certificate, state, proposed_ms, proposed_by, confirmed_ms";

    private static VaultPeer ReadPeer(SqliteDataReader reader) => new(
        reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), (byte[])reader[4],
        reader.GetString(5) switch { "confirmed" => PeerState.Confirmed, "proposed" => PeerState.Proposed, _ => PeerState.Removed },
        DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(6)), reader.GetString(7),
        reader.IsDBNull(8) ? null : DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(8)));
}
