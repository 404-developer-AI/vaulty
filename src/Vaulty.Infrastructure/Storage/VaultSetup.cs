using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using Vaulty.Core.Abstractions;
using Vaulty.Vault;

namespace Vaulty.Infrastructure.Storage;

/// <summary>What the portal shows of a paired vault: its own status and its recent log.</summary>
public sealed record VaultOverview(StatusDto Status, IReadOnlyList<EventDto> Events);

/// <summary>
/// Pairing a vault from the portal, testing every role and reading the vault's status. Vaulty creates one client
/// certificate per vault role; they are stored only after the vault proved that it knows the pairing code, so a wrong or
/// expired code, or a wrong address, leaves nothing behind.
/// </summary>
public sealed class VaultSetup(PlatformSettings settings, ISecretStore secrets, StorageClientFactory factory, TimeProvider clock, ILogger<VaultSetup> logger)
{
    public const int DefaultPort = 8475;

    /// <summary>Accepts "host", "host:port" or "https://host:port/"; only https.</summary>
    public static Uri ParseAddress(string? address)
    {
        var text = (address ?? "").Trim();
        if (text.Length == 0) throw new StorageSetupException("Enter the address of the vault.");
        if (!text.Contains("://", StringComparison.Ordinal)) text = "https://" + text;
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps || uri.Host.Length == 0
            || !string.IsNullOrEmpty(uri.Query) || uri.AbsolutePath != "/")
        {
            throw new StorageSetupException("The address of the vault is a host name or IP address with an optional port, for example vault.example.com:8475.");
        }
        return new UriBuilder(Uri.UriSchemeHttps, uri.Host, uri.IsDefaultPort && !text.Contains($":{uri.Port}", StringComparison.Ordinal) ? DefaultPort : uri.Port).Uri;
    }

    /// <summary>
    /// Pairs a vault. The first vault makes the vaults this installation's storage; every next one is added to them (a vault
    /// that is already paired is refused). Existing tenants stay where they are; new tenants go to the vault with the most
    /// free space.
    /// </summary>
    public async Task<StorageSettings> PairAsync(string? address, string? code, string actor, CancellationToken cancellationToken = default)
    {
        var uri = ParseAddress(address);
        if (PairingProtocol.Normalize(code) is null) throw new StorageSetupException("The pairing code has 16 letters and digits, as shown on the vault console.");
        var current = await settings.GetAsync<StorageSettings>(StorageSettings.SettingKey, cancellationToken).ConfigureAwait(false);
        var existing = current is { IsVault: true } ? current.AllVaults : [];
        if (existing.Any(v => string.Equals(new Uri(v.Address).Authority, uri.Authority, StringComparison.OrdinalIgnoreCase)))
        {
            throw new StorageSetupException($"The vault at {uri.Authority} is already paired.");
        }
        var now = clock.GetUtcNow();
        var certificates = VaultRoleNames.All.ToDictionary(r => r, r => VaultClientCertificates.Create(r, Environment.MachineName, now));
        try
        {
            PairingResult paired;
            try
            {
                paired = await VaultPairing.PairAsync(uri, code!, certificates, cancellationToken).ConfigureAwait(false);
            }
            catch (PairingException ex)
            {
                logger.LogWarning("Pairing with the vault at {Address} failed: {Reason}", uri, ex.Message);
                throw new StorageSetupException(ex.Message);
            }
            if (existing.Any(v => string.Equals(v.ServerThumbprint, paired.ServerThumbprint, StringComparison.OrdinalIgnoreCase)))
            {
                throw new StorageSetupException($"This vault ({paired.ServerName}) is already paired under another address.");
            }
            // Only now, after the vault proved it knows the code, is anything stored.
            var vault = new VaultSettings(uri.ToString(), paired.ServerThumbprint, paired.ServerName, now,
                certificates.ToDictionary(c => c.Key, c => CertificateThumbprint.Of(c.Value))) { Id = Guid.CreateVersion7() };
            foreach (var (role, certificate) in certificates)
            {
                await secrets.SetAsync(vault.SecretName(role), VaultClientCertificates.Export(certificate), actor, cancellationToken).ConfigureAwait(false);
            }
            StorageSettings stored;
            if (existing.Count > 0)
            {
                stored = current! with { Vault = null, Vaults = [.. existing, vault], LastTest = null };
            }
            else
            {
                var identities = Enum.GetValues<StorageRole>().ToDictionary(r => r,
                    r => new StorageIdentity($"vault {VaultSettings.RoleOf(r)}", vault.Certificates[VaultSettings.RoleOf(r)]));
                stored = new StorageSettings(VaultSettings.ProviderName, "", vault.Address, "", "", "paired", identities, null)
                {
                    ObjectLock = true,
                    Vaults = [vault],
                };
            }
            await settings.SetAsync(StorageSettings.SettingKey, stored, actor, cancellationToken).ConfigureAwait(false);
            logger.LogWarning("Paired with the vault {Name} at {Address}, server certificate {Thumbprint}; {Count} vault(s) paired", paired.ServerName, uri,
                paired.ServerThumbprint, stored.AllVaults.Count);
            var tested = stored with { LastTest = await TestAsync(stored, cancellationToken).ConfigureAwait(false) };
            await settings.SetAsync(StorageSettings.SettingKey, tested, actor, cancellationToken).ConfigureAwait(false);
            return tested;
        }
        finally
        {
            foreach (var certificate in certificates.Values) certificate.Dispose();
        }
    }

    /// <summary>The connection test: on every vault, every role does what it may, and is refused what it may not.</summary>
    public async Task<StorageTestResult> TestAsync(StorageSettings current, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(current);
        if (!current.IsVault) throw new StorageSetupException("No vault is paired.");
        var checks = new List<StorageCheck>();
        var several = current.AllVaults.Count > 1;
        foreach (var vault in current.AllVaults)
        {
            var prefix = several ? $"{vault.ServerName}: " : "";
            foreach (var role in VaultRoleNames.All)
            {
                try
                {
                    var connection = await factory.VaultConnectionAsync(vault, role, cancellationToken).ConfigureAwait(false);
                    using var http = connection.CreateHttpClient(TimeSpan.FromSeconds(30));
                    foreach (var (check, passed, detail) in await new VaultApi(http).ProbeAsync(role, cancellationToken).ConfigureAwait(false))
                    {
                        checks.Add(new StorageCheck(prefix + check, passed, detail));
                    }
                    connection.ClientCertificate.Dispose();
                }
                catch (Exception ex) when (ex is InvalidOperationException or System.Security.Cryptography.CryptographicException or HttpRequestException)
                {
                    checks.Add(new StorageCheck($"{prefix}Connection as {role}", false, ex.Message));
                }
            }
        }
        return new StorageTestResult(clock.GetUtcNow(), checks, 0);
    }

    /// <summary>Capacity, pool, clock and recent alarms of one vault, read with the restore and API certificate.</summary>
    public async Task<VaultOverview> OverviewAsync(VaultSettings vault, int events = 20, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(vault);
        var connection = await factory.VaultConnectionAsync(vault, VaultRoleNames.Reader, cancellationToken).ConfigureAwait(false);
        using var certificate = connection.ClientCertificate;
        using var http = connection.CreateHttpClient(TimeSpan.FromSeconds(15));
        var api = new VaultApi(http);
        return new VaultOverview(await api.StatusAsync(cancellationToken).ConfigureAwait(false),
            await api.EventsAsync(events, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>
    /// The recovery certificates of every paired vault (read only: get, head, list), each protected with the password, in
    /// one file with the vaults' addresses and certificate thumbprints: what the recovery tool needs on another machine
    /// when this host is gone. It goes through every vault in it. Keep it with the master key's recovery copy.
    /// </summary>
    public async Task<byte[]> RecoveryBundleAsync(string password, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(password) || password.Length < 12) throw new StorageSetupException("Choose a password of at least 12 characters.");
        var current = await settings.GetAsync<StorageSettings>(StorageSettings.SettingKey, cancellationToken).ConfigureAwait(false);
        if (current is not { IsVault: true }) throw new StorageSetupException("No vault is paired.");
        var entries = new List<VaultRecoveryEntry>();
        foreach (var vault in current.AllVaults)
        {
            using var secret = await secrets.GetAsync(vault.SecretName(VaultRoleNames.Recover), cancellationToken).ConfigureAwait(false)
                               ?? throw new StorageSetupException($"The recovery certificate of {vault.Label} is missing; pair it again.");
            using var certificate = VaultClientCertificates.Import(secret.Reveal());
            entries.Add(new VaultRecoveryEntry(vault.ServerName, vault.Address, vault.ServerThumbprint,
                Convert.ToBase64String(certificate.Export(X509ContentType.Pkcs12, password))));
        }
        return VaultRecoveryBundle.Serialize(new VaultRecoveryBundle(VaultRecoveryBundle.FormatName, clock.GetUtcNow(), entries));
    }
}

/// <summary>One vault in a recovery file: where it is, its certificate's thumbprint, and the recovery certificate (PKCS#12 with a password, base64).</summary>
public sealed record VaultRecoveryEntry(
    [property: System.Text.Json.Serialization.JsonPropertyName("name")] string Name,
    [property: System.Text.Json.Serialization.JsonPropertyName("address")] string Address,
    [property: System.Text.Json.Serialization.JsonPropertyName("thumbprint")] string Thumbprint,
    [property: System.Text.Json.Serialization.JsonPropertyName("certificate")] string Certificate);

/// <summary>The recovery file of the paired vaults, for <c>vaulty-recover --vaults</c>.</summary>
public sealed record VaultRecoveryBundle(
    [property: System.Text.Json.Serialization.JsonPropertyName("format")] string Format,
    [property: System.Text.Json.Serialization.JsonPropertyName("created_at")] DateTimeOffset CreatedAt,
    [property: System.Text.Json.Serialization.JsonPropertyName("vaults")] IReadOnlyList<VaultRecoveryEntry> Vaults)
{
    public const string FormatName = "vaulty-vault-recovery-v1";

    public static byte[] Serialize(VaultRecoveryBundle bundle) =>
        System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(bundle, new System.Text.Json.JsonSerializerOptions { WriteIndented = true });

    /// <summary>Reads a recovery file; null when it is not one.</summary>
    public static VaultRecoveryBundle? Parse(ReadOnlySpan<byte> json)
    {
        try
        {
            var bundle = System.Text.Json.JsonSerializer.Deserialize<VaultRecoveryBundle>(json);
            return bundle is { Format: FormatName, Vaults.Count: > 0 } ? bundle : null;
        }
        catch (System.Text.Json.JsonException)
        {
            return null;
        }
    }
}
