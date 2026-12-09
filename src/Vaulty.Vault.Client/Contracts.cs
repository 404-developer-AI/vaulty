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
/// <param name="State">admitted or left.</param>
public sealed record VaultTenantDto(Guid Tenant, string State, DateTimeOffset AdmittedAt, DateTimeOffset? ClosedAt, long Objects, long Bytes);
