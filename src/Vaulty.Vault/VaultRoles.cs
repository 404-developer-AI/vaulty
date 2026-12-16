namespace Vaulty.Vault;

/// <summary>Who a client certificate belongs to. One certificate per role; a client never holds two roles.</summary>
public enum VaultRole
{
    /// <summary>Backup workers: add objects and read them back.</summary>
    Worker,

    /// <summary>Restore and the API: read only, plus the status for the portal.</summary>
    Reader,

    /// <summary>Garbage collection: may delete, and only what the vault has released.</summary>
    Gc,

    /// <summary>Administration: start or withdraw a release (retention shortened, object or tenant removed).</summary>
    Admin,

    /// <summary>The recovery tool: read only, without the database.</summary>
    Recover,

    /// <summary>
    /// Another vault, confirmed as a peer on this vault's console (never by Vaulty and never through pairing). It may only
    /// fetch what a move to it covers, ask this vault to hold writes for that move, and deliver its receipt.
    /// </summary>
    Peer,
}

/// <summary>Everything a client can ask a vault. Not every operation exists yet; the table below is complete.</summary>
public enum VaultOperation
{
    Put,
    Get,
    Head,
    List,
    Status,
    CommitSnapshot,
    Touch,
    Extend,
    RequestRelease,
    CancelRelease,

    /// <summary>Place or lift a legal hold. Placing stops pending releases; lifting never restarts one.</summary>
    LegalHold,
    Delete,

    /// <summary>Destroy the key files and key volume of a tenant whose release has taken effect (crypto-shredding).</summary>
    Shred,

    /// <summary>
    /// Take on a new tenant. Until then the vault refuses every request for it. Admitting never moves or removes anything,
    /// and a tenant that left the vault is never admitted again.
    /// </summary>
    AdmitTenant,

    /// <summary>Record another vault as a proposed peer. Only the console can confirm it.</summary>
    ProposePeer,

    /// <summary>Start, receive or cancel a move of a tenant or protected object between this vault and a confirmed peer.</summary>
    Move,

    /// <summary>A peer fetches what a move to it covers, holds the source's writes for it and delivers its receipt.</summary>
    MovePeer,

    /// <summary>
    /// Add an alarm webhook, ask for the removal of one (it waits as long as a release), withdraw that, and send a test
    /// alarm. Channels set on the console are out of reach.
    /// </summary>
    AlarmChannels,
}

/// <summary>The fixed permission table of a vault. It is code, not configuration: nobody can widen it at run time.</summary>
public static class VaultPermissions
{
    private static readonly Dictionary<VaultRole, HashSet<VaultOperation>> Table = new()
    {
        [VaultRole.Worker] =
        [
            VaultOperation.Put, VaultOperation.Get, VaultOperation.Head, VaultOperation.List,
            VaultOperation.CommitSnapshot, VaultOperation.Touch, VaultOperation.Extend,
        ],
        [VaultRole.Reader] = [VaultOperation.Get, VaultOperation.Head, VaultOperation.List, VaultOperation.Status],
        [VaultRole.Gc] = [VaultOperation.List, VaultOperation.Delete, VaultOperation.Shred],
        [VaultRole.Admin] =
        [
            VaultOperation.RequestRelease, VaultOperation.CancelRelease, VaultOperation.LegalHold, VaultOperation.AdmitTenant,
            VaultOperation.ProposePeer, VaultOperation.Move, VaultOperation.AlarmChannels,
        ],
        [VaultRole.Recover] = [VaultOperation.Get, VaultOperation.Head, VaultOperation.List],
        [VaultRole.Peer] = [VaultOperation.MovePeer],
    };

    public static bool Allows(VaultRole role, VaultOperation operation) =>
        Table.TryGetValue(role, out var operations) && operations.Contains(operation);

    public static string Name(VaultRole role) => role.ToString().ToLowerInvariant();

    /// <summary>A role a client certificate can hold. Peers are never clients: they come from the console's peer list.</summary>
    public static bool TryParse(string? value, out VaultRole role) =>
        Enum.TryParse(value, ignoreCase: true, out role) && Enum.IsDefined(role) && role != VaultRole.Peer;
}
