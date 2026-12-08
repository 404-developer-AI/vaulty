namespace Vaulty.Vault;

/// <summary>
/// The fixed rules of the lock model. They are code, not configuration and not API parameters: a client that can talk
/// to the vault cannot change them.
/// </summary>
public static class LockRules
{
    /// <summary>Most keys one claim call (commit-snapshot or touch) may carry.</summary>
    public const int MaxKeysPerCall = 100_000;

    /// <summary>
    /// How long repository content that no snapshot claims is kept: what an interrupted backup wrote. Long enough for the
    /// largest first backup to finish and claim what it wrote.
    /// </summary>
    public static readonly TimeSpan UnclaimedGrace = TimeSpan.FromDays(30);

    /// <summary>The latest end date a claim can get, counted from now. Guards against locking data forever by mistake.</summary>
    public static readonly TimeSpan MaxRetention = TimeSpan.FromDays(366 * 30);
}
