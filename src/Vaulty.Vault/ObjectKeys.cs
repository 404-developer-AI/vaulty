namespace Vaulty.Vault;

/// <summary>
/// The keys a vault accepts and where they live on disk. A key is the same string Vaulty uses in object storage, such as
/// <c>tenants/{tenant}/packs/ab/{hash}.pack</c>. Shared with the seal helper, so both refuse the same keys.
/// </summary>
public static class ObjectKeys
{
    public const int MaxLength = 512;

    /// <summary>
    /// True for a key of 1 to 512 characters made of letters, digits, '-', '_', '.' and '/', with non-empty segments
    /// that do not start with a dot (no "..", no hidden names, nothing that could leave the data directory).
    /// </summary>
    public static bool IsValid(string? key)
    {
        if (string.IsNullOrEmpty(key) || key.Length > MaxLength) return false;
        foreach (var c in key)
        {
            var ok = c is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '-' or '_' or '.' or '/';
            if (!ok) return false;
        }
        foreach (var segment in key.Split('/'))
        {
            if (segment.Length == 0 || segment[0] == '.') return false;
        }
        return true;
    }

    /// <summary>True for a prefix that is empty or a valid key followed by an optional '/'.</summary>
    public static bool IsValidPrefix(string? prefix) =>
        string.IsNullOrEmpty(prefix) || IsValid(prefix.EndsWith('/') ? prefix[..^1] : prefix);

    /// <summary>
    /// True for repository content written by backups (packs, indexes, manifests) of a tenant. Content that no snapshot
    /// claims may go after a grace period: it is what an interrupted backup left. Everything else (snapshots, keys) is
    /// only ever removed by its claims or by releasing the tenant.
    /// </summary>
    public static bool IsContent(string key)
    {
        var segments = key.Split('/');
        return segments.Length >= 4 && segments[0] == "tenants" && segments[2] is "packs" or "indexes" or "manifests";
    }

    /// <summary>The prefix of a tenant's objects.</summary>
    public static string TenantPrefix(Guid tenantId) => $"tenants/{tenantId:D}/";

    /// <summary>The file of a valid key under the data root.</summary>
    public static string PathOf(string dataRoot, string key)
    {
        if (!IsValid(key)) throw new ArgumentException("Invalid object key.", nameof(key));
        return Path.Combine(dataRoot, key.Replace('/', Path.DirectorySeparatorChar));
    }
}
