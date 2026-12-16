using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Vaulty.Core.Notifications;

/// <summary>
/// Webhook signatures. Every delivery carries <c>Vaulty-Signature: t=&lt;unix seconds&gt;,v1=&lt;hex&gt;</c>, where v1 is
/// HMAC-SHA256 with the webhook's secret over <c>"&lt;t&gt;." + body</c>. A receiver recomputes it over the raw body, compares in
/// constant time, rejects a timestamp outside its tolerance (five minutes by default) and remembers the
/// <c>Vaulty-Delivery</c> id to drop a replayed delivery. During a secret rotation the header holds one v1 per secret.
/// </summary>
public static class WebhookSignature
{
    public const string SignatureHeader = "Vaulty-Signature";
    public const string DeliveryHeader = "Vaulty-Delivery";
    public const string EventHeader = "Vaulty-Event";
    public static readonly TimeSpan DefaultTolerance = TimeSpan.FromMinutes(5);

    public static string Sign(ReadOnlySpan<byte> secret, long timestamp, ReadOnlySpan<byte> body) =>
        $"t={timestamp.ToString(CultureInfo.InvariantCulture)},v1={Convert.ToHexStringLower(Mac(secret, timestamp, body))}";

    /// <summary>True when the header is well formed, its timestamp lies within <paramref name="tolerance"/> of now and one v1 matches.</summary>
    public static bool Verify(ReadOnlySpan<byte> secret, string? header, ReadOnlySpan<byte> body, DateTimeOffset now, TimeSpan? tolerance = null)
    {
        if (string.IsNullOrWhiteSpace(header)) return false;
        long? timestamp = null;
        var candidates = new List<byte[]>();
        foreach (var part in header.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var eq = part.IndexOf('=', StringComparison.Ordinal);
            if (eq <= 0) return false;
            var (key, value) = (part[..eq], part[(eq + 1)..]);
            if (key == "t" && long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var t)) timestamp = t;
            else if (key == "v1" && value.Length == 64)
            {
                try
                {
                    candidates.Add(Convert.FromHexString(value));
                }
                catch (FormatException)
                {
                    return false;
                }
            }
        }
        if (timestamp is not { } ts || candidates.Count == 0) return false;
        var age = now - DateTimeOffset.FromUnixTimeSeconds(ts);
        if (age.Duration() > (tolerance ?? DefaultTolerance)) return false;
        var expected = Mac(secret, ts, body);
        var match = false;
        foreach (var candidate in candidates) match |= CryptographicOperations.FixedTimeEquals(candidate, expected);
        return match;
    }

    private static byte[] Mac(ReadOnlySpan<byte> secret, long timestamp, ReadOnlySpan<byte> body)
    {
        var prefix = Encoding.ASCII.GetBytes(timestamp.ToString(CultureInfo.InvariantCulture) + ".");
        var data = new byte[prefix.Length + body.Length];
        prefix.CopyTo(data, 0);
        body.CopyTo(data.AsSpan(prefix.Length));
        return HMACSHA256.HashData(secret, data);
    }
}

/// <summary>The events a webhook can subscribe to.</summary>
public static class NotificationKinds
{
    public const string BackupFailed = "backup.failed";
    public const string BackupPartial = "backup.partial";
    public const string BackupMissed = "backup.missed";
    public const string BackupDrift = "backup.drift";
    public const string ConsentLost = "tenant.consent_lost";
    public const string VerificationFailed = "verification.failed";
    public const string RestoreCompleted = "restore.completed";
    public const string TenantDeletionPending = "tenant.deletion_pending";
    public const string HostDisk = "host.disk";
    public const string NewObjects = "tenant.new_objects";
    public const string VaultAlarm = "vault.alarm";
    public const string VaultDaily = "vault.daily";
    public const string VaultUnreachable = "vault.unreachable";
    public const string VaultTestFailed = "storage.vault_test";

    /// <summary>A group of events on the webhooks page.</summary>
    public const string Backups = "Backups and restores";
    public const string Tenants = "Tenants";
    public const string Platform = "Vaulty host and vaults";

    public static readonly IReadOnlyList<(string Kind, string Description)> All =
    [
        (BackupFailed, "A backup could not commit a snapshot"),
        (BackupPartial, "A snapshot was committed with missing items"),
        (BackupMissed, "A scheduled backup did not start"),
        (BackupDrift, "A snapshot holds far fewer items than the previous one"),
        (VerificationFailed, "Verification found a problem in stored data"),
        (RestoreCompleted, "A restore or export finished"),
        (ConsentLost, "Vaulty lost access to a tenant"),
        (NewObjects, "New mailboxes or drives were found that are not backed up"),
        (TenantDeletionPending, "Deletion of a tenant was requested"),
        (HostDisk, "A disk of the Vaulty host needs to be enlarged"),
        (VaultAlarm, "A vault raised an alarm: releases, legal holds, clock, immutable flag, pool, disks, sign-ins on its console"),
        (VaultDaily, "The daily status of a vault: all is well, or what needs attention"),
        (VaultUnreachable, "Vaulty cannot reach a vault"),
        (VaultTestFailed, "The daily test of the vaults failed a check"),
    ];

    public static bool Exists(string kind) => All.Any(k => k.Kind == kind);

    public static string Group(string kind) => kind switch
    {
        ConsentLost or NewObjects or TenantDeletionPending => Tenants,
        HostDisk or VaultAlarm or VaultDaily or VaultUnreachable or VaultTestFailed => Platform,
        _ => Backups,
    };

    /// <summary>Events about the platform rather than one customer: only webhooks for every customer receive them.</summary>
    public static bool IsPlatform(string kind) => Group(kind) == Platform;

    /// <summary>The severity of an event whose payload does not say it.</summary>
    public static string DefaultSeverity(string kind) => kind switch
    {
        BackupFailed or ConsentLost or VerificationFailed or VaultUnreachable or VaultTestFailed => NotificationSeverity.Critical,
        RestoreCompleted or NewObjects or VaultDaily => NotificationSeverity.Info,
        _ => NotificationSeverity.Warning,
    };
}
