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

    public async Task<StorageSettings> PairAsync(string? address, string? code, string actor, CancellationToken cancellationToken = default)
    {
        var uri = ParseAddress(address);
        if (PairingProtocol.Normalize(code) is null) throw new StorageSetupException("The pairing code has 16 letters and digits, as shown on the vault console.");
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
            // Only now, after the vault proved it knows the code, is anything stored.
            foreach (var (role, certificate) in certificates)
            {
                await secrets.SetAsync(VaultSettings.SecretName(role), VaultClientCertificates.Export(certificate), actor, cancellationToken).ConfigureAwait(false);
            }
            var vault = new VaultSettings(uri.ToString(), paired.ServerThumbprint, paired.ServerName, now,
                certificates.ToDictionary(c => c.Key, c => CertificateThumbprint.Of(c.Value)));
            var identities = Enum.GetValues<StorageRole>().ToDictionary(r => r,
                r => new StorageIdentity($"vault {VaultSettings.RoleOf(r)}", vault.Certificates[VaultSettings.RoleOf(r)]));
            var stored = new StorageSettings(VaultSettings.ProviderName, "", vault.Address, "", "", "paired", identities, null)
            {
                ObjectLock = true,
                Vault = vault,
            };
            await settings.SetAsync(StorageSettings.SettingKey, stored, actor, cancellationToken).ConfigureAwait(false);
            logger.LogWarning("Paired with the vault {Name} at {Address}, server certificate {Thumbprint}", paired.ServerName, uri, paired.ServerThumbprint);
            var tested = stored with { LastTest = await TestAsync(stored, cancellationToken).ConfigureAwait(false) };
            await settings.SetAsync(StorageSettings.SettingKey, tested, actor, cancellationToken).ConfigureAwait(false);
            return tested;
        }
        finally
        {
            foreach (var certificate in certificates.Values) certificate.Dispose();
        }
    }

    /// <summary>The connection test: every vault role does what it may, and is refused what it may not.</summary>
    public async Task<StorageTestResult> TestAsync(StorageSettings current, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(current);
        var vault = current.Vault ?? throw new StorageSetupException("No vault is paired.");
        var checks = new List<StorageCheck>();
        foreach (var role in VaultRoleNames.All)
        {
            try
            {
                var connection = await factory.VaultConnectionAsync(vault, role, cancellationToken).ConfigureAwait(false);
                using var http = connection.CreateHttpClient(TimeSpan.FromSeconds(30));
                foreach (var (check, passed, detail) in await new VaultApi(http).ProbeAsync(role, cancellationToken).ConfigureAwait(false))
                {
                    checks.Add(new StorageCheck(check, passed, detail));
                }
                connection.ClientCertificate.Dispose();
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.Security.Cryptography.CryptographicException or HttpRequestException)
            {
                checks.Add(new StorageCheck($"Connection as {role}", false, ex.Message));
            }
        }
        return new StorageTestResult(clock.GetUtcNow(), checks, 0);
    }

    /// <summary>Capacity, pool, clock and recent alarms of the vault, read with the restore and API certificate.</summary>
    public async Task<VaultOverview> OverviewAsync(StorageSettings current, int events = 20, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(current);
        var connection = await factory.VaultConnectionAsync(current.Vault ?? throw new StorageSetupException("No vault is paired."),
            VaultRoleNames.Reader, cancellationToken).ConfigureAwait(false);
        using var certificate = connection.ClientCertificate;
        using var http = connection.CreateHttpClient(TimeSpan.FromSeconds(15));
        var api = new VaultApi(http);
        return new VaultOverview(await api.StatusAsync(cancellationToken).ConfigureAwait(false),
            await api.EventsAsync(events, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>
    /// The recovery certificate (read only: get, head, list) as a password-protected PKCS#12 file, for the recovery tool
    /// on another machine when this host is gone. Keep it with the master key's recovery copy.
    /// </summary>
    public async Task<byte[]> RecoveryCertificateAsync(string password, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(password) || password.Length < 12) throw new StorageSetupException("Choose a password of at least 12 characters.");
        using var secret = await secrets.GetAsync(VaultSettings.SecretName(VaultRoleNames.Recover), cancellationToken).ConfigureAwait(false)
                           ?? throw new StorageSetupException("No vault is paired.");
        using var certificate = VaultClientCertificates.Import(secret.Reveal());
        return certificate.Export(X509ContentType.Pkcs12, password);
    }
}
