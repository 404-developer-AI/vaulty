using System.Text.Json;
using System.Text.Json.Serialization;
using Dapper;
using Npgsql;
using Vaulty.Core.Abstractions;

namespace Vaulty.Infrastructure.Storage;

/// <summary>The three storage identities: least privilege per service.</summary>
public enum StorageRole
{
    /// <summary>Web and API: read backup data for restores, write tenant key files, read and write exports.</summary>
    Api,
    /// <summary>Workers: write with Object Lock, read; never delete, never change a lock.</summary>
    Worker,
    /// <summary>Garbage collection: delete objects whose lock expired, on the backup bucket only.</summary>
    Gc,
}

public sealed record StorageIdentity(
    [property: JsonPropertyName("user_name")] string? UserName,
    [property: JsonPropertyName("access_key_id")] string AccessKeyId);

public sealed record StorageCheck(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("passed")] bool Passed,
    [property: JsonPropertyName("detail")] string Detail);

public sealed record StorageTestResult(
    [property: JsonPropertyName("tested_at")] DateTimeOffset TestedAt,
    [property: JsonPropertyName("checks")] IReadOnlyList<StorageCheck> Checks,
    [property: JsonPropertyName("throttled_responses")] int ThrottledResponses)
{
    [JsonIgnore] public bool Passed => Checks.Count > 0 && Checks.All(c => c.Passed);
}

/// <summary>
/// Where Vaulty stores data: the provider endpoint, the two buckets and the access key ids per identity. Not secret: the
/// secret keys are in the secrets store under <see cref="SecretName"/>.
/// </summary>
public sealed record StorageSettings(
    [property: JsonPropertyName("provider")] string Provider,
    [property: JsonPropertyName("region")] string Region,
    [property: JsonPropertyName("service_url")] string ServiceUrl,
    [property: JsonPropertyName("backup_bucket")] string BackupBucket,
    [property: JsonPropertyName("export_bucket")] string ExportBucket,
    [property: JsonPropertyName("mode")] string Mode,
    [property: JsonPropertyName("identities")] IReadOnlyDictionary<StorageRole, StorageIdentity> Identities,
    [property: JsonPropertyName("last_test")] StorageTestResult? LastTest)
{
    public const string SettingKey = "storage";

    /// <summary>
    /// True (the default, also for settings saved before the choice existed): the backup bucket has Object Lock in compliance
    /// mode and versioning, and nothing can delete backup data before its lock expires. False: the organization chose
    /// deletable storage, a backup bucket without Object Lock and without versioning, so backup data can be deleted from
    /// the portal at any time. The choice is made when the buckets are created and follows the bucket.
    /// </summary>
    [JsonPropertyName("object_lock")] public bool ObjectLock { get; init; } = true;

    public static string SecretName(StorageRole role) => $"storage.{role.ToString().ToLowerInvariant()}.secret_key";

    /// <summary>
    /// The one vault paired before several vaults were possible (<see cref="Provider"/> "vault"). Read for those
    /// installations; new settings keep every vault in <see cref="Vaults"/>.
    /// </summary>
    [JsonPropertyName("vault")] public VaultSettings? Vault { get; init; }

    /// <summary>The paired vaults, in the order they were paired. Every tenant lives on one of them.</summary>
    [JsonPropertyName("vaults")] public IReadOnlyList<VaultSettings>? Vaults { get; init; }

    /// <summary>Every paired vault, also the one of settings saved before several vaults were possible.</summary>
    [JsonIgnore] public IReadOnlyList<VaultSettings> AllVaults => Vaults is { Count: > 0 } list ? list : Vault is { } one ? [one] : [];

    [JsonIgnore] public bool IsVault => Provider == VaultSettings.ProviderName && AllVaults.Count > 0;

    /// <summary>The paired vault with this id, or null.</summary>
    public VaultSettings? FindVault(Guid id) => AllVaults.FirstOrDefault(v => v.Id == id);

    /// <summary>A first backup can only be planned when every connection check passed.</summary>
    [JsonIgnore] public bool Ready => LastTest is { Passed: true };

    public string ServiceUrlFor(string region) => WasabiRegions.ServiceUrl(region);
}

/// <summary>
/// A paired vault: its address, the thumbprint of its certificate (pinned) and the thumbprint of Vaulty's client
/// certificate per vault role. The certificates with their private keys are in the secrets store under
/// <see cref="SecretName"/>.
/// </summary>
public sealed record VaultSettings(
    [property: JsonPropertyName("address")] string Address,
    [property: JsonPropertyName("server_thumbprint")] string ServerThumbprint,
    [property: JsonPropertyName("server_name")] string ServerName,
    [property: JsonPropertyName("paired_at")] DateTimeOffset PairedAt,
    [property: JsonPropertyName("certificates")] IReadOnlyDictionary<string, string> Certificates)
{
    public const string ProviderName = "vault";

    /// <summary>
    /// Identifies the vault in Vaulty (the placement of tenants refers to it). All zeroes for the one vault paired before
    /// several vaults were possible; every later pairing gets its own id.
    /// </summary>
    [JsonPropertyName("id")] public Guid Id { get; init; }

    /// <summary>The name of the secret with Vaulty's client certificate for one vault role on this vault.</summary>
    public string SecretName(string vaultRole) => Id == Guid.Empty ? $"vault.{vaultRole}.certificate" : $"vault.{Id:N}.{vaultRole}.certificate";

    /// <summary>A short label for the portal: the vault's own name and its address.</summary>
    [JsonIgnore] public string Label => $"{ServerName} ({Address.TrimEnd('/')})";

    /// <summary>The vault role behind each storage identity: restores and the API read, workers write, gc deletes.</summary>
    public static string RoleOf(StorageRole role) => role switch
    {
        StorageRole.Api => Vaulty.Vault.VaultRoleNames.Reader,
        StorageRole.Worker => Vaulty.Vault.VaultRoleNames.Worker,
        _ => Vaulty.Vault.VaultRoleNames.Gc,
    };
}

public static class WasabiRegions
{
    /// <summary>Wasabi regions in the EU.</summary>
    public static readonly IReadOnlyDictionary<string, string> Eu = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["eu-central-1"] = "Amsterdam",
        ["eu-central-2"] = "Frankfurt",
        ["eu-west-1"] = "London",
        ["eu-west-2"] = "Paris",
        ["eu-south-1"] = "Milan",
    };

    public static string ServiceUrl(string region) => $"https://s3.{region}.wasabisys.com";

    public const string IamUrl = "https://iam.wasabisys.com";
}

/// <summary>Reads and writes rows of vaulty.platform_settings.</summary>
public sealed class PlatformSettings(NpgsqlDataSource dataSource)
{
    private static readonly JsonSerializerOptions Json = new() { Converters = { new JsonStringEnumConverter(JsonNamingPolicy.SnakeCaseLower) } };

    public async Task<T?> GetAsync<T>(string key, CancellationToken cancellationToken = default)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        var json = await connection.ExecuteScalarAsync<string?>(new CommandDefinition(
            "SELECT value::text FROM vaulty.platform_settings WHERE key = @key", new { key }, cancellationToken: cancellationToken))
            .ConfigureAwait(false);
        return json is null ? default : JsonSerializer.Deserialize<T>(json, Json);
    }

    public async Task SetAsync<T>(string key, T value, string actor, CancellationToken cancellationToken = default)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await connection.ExecuteAsync(new CommandDefinition(
            """
            INSERT INTO vaulty.platform_settings (key, value, updated_by) VALUES (@key, @value::jsonb, @actor)
            ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = now(), updated_by = excluded.updated_by
            """, new { key, value = JsonSerializer.Serialize(value, Json), actor }, cancellationToken: cancellationToken)).ConfigureAwait(false);
    }

    public static string Serialize<T>(T value) => JsonSerializer.Serialize(value, Json);
}

/// <summary>Builds the object store of one storage identity from the settings and the secrets store.</summary>
public sealed class StorageClientFactory(PlatformSettings settings, ISecretStore secrets, TimeProvider clock)
{
    public async Task<StorageSettings?> SettingsAsync(CancellationToken cancellationToken = default) =>
        await settings.GetAsync<StorageSettings>(StorageSettings.SettingKey, cancellationToken).ConfigureAwait(false);

    /// <summary>The backup store of one identity: the S3 backup bucket, or the vault as the matching vault role.</summary>
    public async Task<IObjectStore> CreateAsync(StorageRole role, CancellationToken cancellationToken = default)
    {
        var current = await SettingsAsync(cancellationToken).ConfigureAwait(false)
                      ?? throw new InvalidOperationException("Object storage is not configured yet (Settings → Storage).");
        if (current.IsVault)
        {
            throw new InvalidOperationException("With vaults, every tenant has its own vault: ask for the store of a tenant (IBackupStorage.TenantStoreAsync).");
        }
        return await CreateS3Async(role, exportBucket: false, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The vault as one vault role, with the client certificate from the secrets store and the pinned server certificate.</summary>
    public async Task<Vaulty.Vault.VaultObjectStore> CreateVaultStoreAsync(VaultSettings vault, string vaultRole, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(vault);
        return new Vaulty.Vault.VaultObjectStore(await VaultConnectionAsync(vault, vaultRole, cancellationToken).ConfigureAwait(false));
    }

    public async Task<Vaulty.Vault.VaultConnection> VaultConnectionAsync(VaultSettings vault, string vaultRole, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(vault);
        using var secret = await secrets.GetAsync(vault.SecretName(vaultRole), cancellationToken).ConfigureAwait(false)
                           ?? throw new InvalidOperationException($"The {vaultRole} certificate for the vault {vault.Label} is missing; pair the vault again.");
        var certificate = Vaulty.Vault.VaultClientCertificates.Import(secret.Reveal());
        return new Vaulty.Vault.VaultConnection(new Uri(vault.Address), vault.ServerThumbprint, certificate);
    }

    /// <summary>An S3 store; the export bucket only exists on S3 storage.</summary>
    public async Task<S3ObjectStore> CreateS3Async(StorageRole role, bool exportBucket = false, CancellationToken cancellationToken = default)
    {
        var current = await SettingsAsync(cancellationToken).ConfigureAwait(false)
                      ?? throw new InvalidOperationException("Object storage is not configured yet (Settings → Storage).");
        using var secret = await secrets.GetAsync(StorageSettings.SecretName(role), cancellationToken).ConfigureAwait(false)
                           ?? throw new InvalidOperationException($"The {role} storage key is missing.");
        return new S3ObjectStore(new S3StoreSettings(current.ServiceUrl, current.Region, exportBucket ? current.ExportBucket : current.BackupBucket,
            current.Identities[role].AccessKeyId) { ObjectLock = !exportBucket && current.ObjectLock }, secret, clock);
    }
}
