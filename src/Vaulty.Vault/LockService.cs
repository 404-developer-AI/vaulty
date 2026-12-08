namespace Vaulty.Vault;

public sealed record CommitSnapshotRequest(Guid SnapshotId, DateTimeOffset RetainUntil, IReadOnlyList<string> Keys);

public sealed record TouchRequest(DateTimeOffset RetainUntil, IReadOnlyList<string> Keys);

public sealed record ExtendRequest(long BySeconds);

public sealed record ClaimResponse(int Claimed, IReadOnlyList<string> Missing);

public sealed record ExtendResponse(int Moved);

public sealed record DeletableDto(IReadOnlyList<string> Keys, string? Next);

/// <summary>Why a claim request is refused before it touches the database.</summary>
public enum ClaimRefusal
{
    None,
    NoKeys,
    TooManyKeys,
    InvalidKey,
    OtherTenant,
    EndDateNotInFuture,
    EndDateTooFar,
}

/// <summary>Checks claim and extend requests against the fixed rules, then records them.</summary>
public sealed class LockService(MetadataStore metadata, TimeProvider clock)
{
    public (ClaimRefusal Refusal, ClaimOutcome? Outcome) Claim(Guid tenant, Guid protectedObject, Guid? snapshot, DateTimeOffset retainUntil, IReadOnlyList<string>? keys)
    {
        var now = clock.GetUtcNow();
        var refusal = Check(tenant, retainUntil, keys, now);
        if (refusal != ClaimRefusal.None) return (refusal, null);
        return (ClaimRefusal.None, metadata.Claim(tenant, protectedObject, snapshot, retainUntil, keys!, now));
    }

    private static ClaimRefusal Check(Guid tenant, DateTimeOffset retainUntil, IReadOnlyList<string>? keys, DateTimeOffset now)
    {
        if (keys is null || keys.Count == 0) return ClaimRefusal.NoKeys;
        if (keys.Count > LockRules.MaxKeysPerCall) return ClaimRefusal.TooManyKeys;
        if (retainUntil <= now) return ClaimRefusal.EndDateNotInFuture;
        if (retainUntil > now + LockRules.MaxRetention) return ClaimRefusal.EndDateTooFar;
        var prefix = ObjectKeys.TenantPrefix(tenant);
        foreach (var key in keys)
        {
            if (!ObjectKeys.IsValid(key)) return ClaimRefusal.InvalidKey;
            if (!key.StartsWith(prefix, StringComparison.Ordinal)) return ClaimRefusal.OtherTenant;
        }
        return ClaimRefusal.None;
    }

    /// <summary>Moves the end dates of a protected object later; null when <paramref name="bySeconds"/> would not.</summary>
    public int? Extend(Guid tenant, Guid protectedObject, long bySeconds)
    {
        if (bySeconds <= 0 || bySeconds > (long)LockRules.MaxRetention.TotalSeconds) return null;
        return metadata.Extend(tenant, protectedObject, TimeSpan.FromSeconds(bySeconds), clock.GetUtcNow() + LockRules.MaxRetention);
    }

    public static string Explain(ClaimRefusal refusal) => refusal switch
    {
        ClaimRefusal.NoKeys => "No keys.",
        ClaimRefusal.TooManyKeys => $"More than {LockRules.MaxKeysPerCall} keys in one call.",
        ClaimRefusal.InvalidKey => "Invalid object key.",
        ClaimRefusal.OtherTenant => "A key does not belong to the tenant.",
        ClaimRefusal.EndDateNotInFuture => "The end date is not in the future.",
        ClaimRefusal.EndDateTooFar => "The end date is too far in the future.",
        _ => "Refused.",
    };
}
