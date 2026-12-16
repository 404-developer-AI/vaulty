namespace Vaulty.Vault;

// The messages between Vaulty and a vault (HTTP API /v1). JSON with camelCase names.

/// <summary>One stored object.</summary>
/// <param name="LockedUntil">The latest end date of the claims on the object; null when nothing claims it.</param>
public sealed record ObjectDto(string Key, long Size, string Sha256, DateTimeOffset CreatedAt, DateTimeOffset? LockedUntil);

public sealed record ListDto(IReadOnlyList<ObjectDto> Items, string? Next);

/// <summary>Health and size of the storage pool.</summary>
public sealed record PoolInfo(string Name, string Health, long SizeBytes, long AllocatedBytes, long FreeBytes);

public sealed record StatusDto(string Version, long Objects, long Bytes, long Unsealed, bool Sealing, long FreeBytes, long TotalBytes,
    DateTimeOffset TrustedTime, DateTimeOffset SystemTime, string? ClockSuspicion, int PendingReleases, int LegalHolds, bool AlarmChannel,
    PoolInfo? Pool = null, int ReleaseWaitDays = 30, bool KeyVolumes = false, int Tenants = 0);

public sealed record EventDto(long Id, DateTimeOffset At, string Severity, string Kind, string Message, bool Alarm, DateTimeOffset? SentAt);

// ---- the vault's own alarm channels

/// <summary>One alarm channel of a vault.</summary>
/// <param name="Id">For a channel from the portal its id; for one set on the console a fixed key (console:webhook, console:mail, ...).</param>
/// <param name="Source">console (set in vault.json, out of the portal's reach) or portal.</param>
/// <param name="Format">json, slack or teams for a webhook from the portal.</param>
/// <param name="Target">Where it goes, without the path that may hold the receiver's token.</param>
/// <param name="RemovalEffectiveAt">When a removal asked for takes effect; it keeps receiving alarms until then.</param>
public sealed record AlarmChannelDto(string Id, string Name, string Source, string? Format, string? Target, DateTimeOffset? AddedAt, string? AddedBy,
    DateTimeOffset? RemovalEffectiveAt, DateTimeOffset? LastSentAt, string? LastError, DateTimeOffset? LastErrorAt);

/// <param name="RemovalWaitDays">How long a removal waits: the waiting period for releases.</param>
public sealed record AlarmChannelsDto(IReadOnlyList<AlarmChannelDto> Channels, int RemovalWaitDays);

/// <param name="Format">json, slack or teams.</param>
public sealed record AddAlarmChannelRequest(string Name, string Url, string Format);

/// <param name="Secret">The key the vault signs JSON alarms with (base64), returned only here.</param>
public sealed record AddedAlarmChannelDto(AlarmChannelDto Channel, string Secret);

public sealed record AlarmTestResultDto(string Id, string Name, bool Delivered, string? Error);

/// <summary>Why the vault refused an alarm channel.</summary>
public sealed record AlarmChannelRefusalDto(string Error, string Message);

public sealed record CommitSnapshotRequest(Guid SnapshotId, DateTimeOffset RetainUntil, IReadOnlyList<string> Keys);

public sealed record TouchRequest(DateTimeOffset RetainUntil, IReadOnlyList<string> Keys);

public sealed record ExtendRequest(long BySeconds);

public sealed record ClaimResponse(int Claimed, IReadOnlyList<string> Missing);

public sealed record ExtendResponse(int Moved);

public sealed record DeletableDto(IReadOnlyList<string> Keys, string? Next);

/// <summary>A request to release data sooner than its retention. Note what is missing: there is no waiting period.</summary>
/// <param name="Kind">retention, protected-object or tenant.</param>
public sealed record ReleaseRequest(string Kind, Guid TenantId, Guid? ProtectedObjectId, long? ShortenBySeconds);

public sealed record ReleaseDto(long Id, string Kind, Guid TenantId, Guid? ProtectedObjectId, long? ShortenBySeconds,
    DateTimeOffset RequestedAt, DateTimeOffset EffectiveAt, string Status, DateTimeOffset? ClosedAt);

public sealed record LegalHoldRequest(Guid TenantId, Guid? ProtectedObjectId);

/// <param name="Reason">not-released, legal-hold or waiting (the key helper's own waiting period has not passed).</param>
public sealed record ShredRefusalDto(string Reason, string Message);

/// <summary>A client certificate Vaulty offers when pairing, for one role.</summary>
/// <param name="Certificate">DER, base64.</param>
public sealed record PairCertificate(string Role, string Certificate);

/// <param name="Nonce">32 random bytes, base64.</param>
/// <param name="Mac">Proof that the sender knows the pairing code, bound to the vault's certificate (base64).</param>
public sealed record PairRequest(string Nonce, IReadOnlyList<PairCertificate> Certificates, string Mac);

/// <param name="Mac">Proof that the vault knows the pairing code (base64).</param>
public sealed record PairResponse(string Mac, string ServerName, string Version);

/// <summary>The answer of a vault to a request for a tenant it does not hold (status 421).</summary>
public sealed record UnknownTenantDto(string Error, Guid Tenant);

/// <summary>A tenant a vault holds, with what it stores of it.</summary>
/// <param name="State">admitted, left, receiving (a move to this vault is under way) or moved (it moved to another vault).</param>
/// <param name="Partial">True when the vault holds only some protected objects of the tenant (<paramref name="ProtectedObjects"/>):
/// the tenant is split over several vaults.</param>
/// <param name="ProtectedObjects">For a partial tenant: the protected objects this vault holds.</param>
/// <param name="MovedObjects">Protected objects of the tenant that moved from this vault to another one.</param>
public sealed record VaultTenantDto(Guid Tenant, string State, DateTimeOffset AdmittedAt, DateTimeOffset? ClosedAt, long Objects, long Bytes,
    bool Partial = false, IReadOnlyList<Guid>? ProtectedObjects = null, IReadOnlyList<Guid>? MovedObjects = null);

// ---- moving between vaults

/// <summary>
/// Who a vault is towards other vaults: its own identity certificate (separate from its TLS certificate) signs receipts
/// and authenticates it when it fetches data from another vault.
/// </summary>
/// <param name="PeerCertificate">DER, base64.</param>
/// <param name="Fingerprint">The short form of <paramref name="PeerThumbprint"/> that operators compare on the consoles.</param>
public sealed record VaultIdentityDto(string ServerName, string ServerThumbprint, string PeerThumbprint, string PeerCertificate, string Fingerprint);

/// <summary>Vaulty proposes another vault as a peer. The vault records it as proposed; only its console can confirm it.</summary>
/// <param name="Address">https://host:port of the other vault.</param>
public sealed record PeerProposalDto(string Name, string Address, string ServerThumbprint, string PeerCertificate);

/// <param name="State">proposed, confirmed or removed.</param>
public sealed record PeerDto(string Thumbprint, string Fingerprint, string Name, string Address, string State, DateTimeOffset ProposedAt, DateTimeOffset? ConfirmedAt);

/// <summary>Starts moving a tenant (or one protected object) from this vault to a confirmed peer.</summary>
public sealed record StartMoveRequest(Guid TenantId, Guid? ProtectedObjectId, string PeerThumbprint);

/// <summary>Has this vault receive a move that the source vault started (with the source's move id).</summary>
public sealed record ReceiveMoveRequest(string MoveId, Guid TenantId, Guid? ProtectedObjectId, string PeerThumbprint);

/// <param name="Direction">out (this vault is the source) or in (this vault receives).</param>
/// <param name="Status">copying, frozen (source: writes wait), receipted (receiver: receipt issued), completed, cancelled or failed.</param>
/// <param name="ReceiptSha256">SHA-256 of the receipt that completed the move (source) or that was issued (receiver).</param>
public sealed record MoveDto(string Id, string Direction, Guid TenantId, Guid? ProtectedObjectId, string Peer, string PeerName, string Status,
    DateTimeOffset CreatedAt, DateTimeOffset? FrozenAt, DateTimeOffset? ClosedAt, long Objects, long Bytes, string? Error, string? ReceiptSha256);

public sealed record MoveObjectDto(string Key, long Size, string Sha256);

public sealed record MoveObjectsPage(IReadOnlyList<MoveObjectDto> Items, string? Next);

public sealed record MoveClaimDto(string Key, Guid ProtectedObjectId, long RetainUntilMs);

public sealed record MoveClaimsPage(IReadOnlyList<MoveClaimDto> Items, string? Next);

public sealed record MoveSnapshotDto(Guid SnapshotId, Guid ProtectedObjectId, long RetainUntilMs, long CommittedMs);

public sealed record MoveSnapshotsPage(IReadOnlyList<MoveSnapshotDto> Items, string? Next);

/// <summary>A pending release that moves along with its original dates: the waiting period keeps running.</summary>
public sealed record MoveReleaseDto(string Kind, Guid? ProtectedObjectId, long? ShortenByMs, long RequestedMs, long EffectiveMs, string RequestedBy);

public sealed record MoveHoldDto(Guid? ProtectedObjectId, long PlacedMs, string PlacedBy);

public sealed record MoveStateDto(IReadOnlyList<MoveReleaseDto> Releases, IReadOnlyList<MoveHoldDto> Holds);

/// <summary>A receipt: the receiving vault's statement (payload, UTF-8 JSON, base64) and its signature over those bytes (base64).</summary>
public sealed record MoveReceiptDto(string Payload, string Signature);

/// <summary>Why a vault refused a move step, a write during a move or a receipt.</summary>
public sealed record MoveRefusalDto(string Error, string Message);
