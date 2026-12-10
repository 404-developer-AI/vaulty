using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Vaulty.Vault;

/// <summary>
/// The vault's identity towards other vaults: a certificate of its own (ECDSA P-256, ten years), kept in the state directory
/// next to the TLS certificate and readable only by the service. It authenticates the vault when it fetches a move from
/// another vault, and it signs the receipts the vault gives for what it received. Another vault trusts it only after an
/// operator confirmed its fingerprint on that vault's console.
/// </summary>
public sealed class PeerIdentity : IDisposable
{
    public X509Certificate2 Certificate { get; }

    public string Thumbprint { get; }

    public string Fingerprint => FingerprintOf(Thumbprint);

    private PeerIdentity(X509Certificate2 certificate)
    {
        Certificate = certificate;
        Thumbprint = CertificateThumbprint.Of(certificate);
    }

    public static PeerIdentity LoadOrCreate(string path, string serverName, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(clock);
        if (File.Exists(path)) return new PeerIdentity(X509CertificateLoader.LoadPkcs12FromFile(path, null, X509KeyStorageFlags.Exportable));

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={serverName}, OU=vault peer, O=Vaulty Vault", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], false));
        var now = clock.GetUtcNow();
        using var created = request.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(10));
        var pfx = created.Export(X509ContentType.Pkcs12);
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        using (var file = new FileStream(path, PrivateFile.CreateOptions(FileOptions.None)))
        {
            file.Write(pfx);
            file.Flush(flushToDisk: true);
        }
        return new PeerIdentity(X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.Exportable));
    }

    /// <summary>
    /// The short form operators compare on two consoles: the first 24 hex digits of the thumbprint in groups of four
    /// (96 bits; finding another key with the same prefix is out of reach).
    /// </summary>
    public static string FingerprintOf(string thumbprint)
    {
        ArgumentNullException.ThrowIfNull(thumbprint);
        var head = thumbprint.Length >= 24 ? thumbprint[..24] : thumbprint;
        return string.Join('-', head.Chunk(4).Select(c => new string(c)));
    }

    /// <summary>The thumbprint a fingerprint stands for, among <paramref name="thumbprints"/>; null when none or several match.</summary>
    public static string? Resolve(string fingerprintOrThumbprint, IEnumerable<string> thumbprints)
    {
        ArgumentNullException.ThrowIfNull(fingerprintOrThumbprint);
        var wanted = fingerprintOrThumbprint.Replace("-", "", StringComparison.Ordinal).Replace(" ", "", StringComparison.Ordinal).ToLowerInvariant();
        if (wanted.Length < 24) return null;
        var matches = thumbprints.Where(t => t.StartsWith(wanted, StringComparison.Ordinal)).Distinct(StringComparer.Ordinal).ToList();
        return matches.Count == 1 ? matches[0] : null;
    }

    public VaultIdentityDto ToDto(string serverName, string serverThumbprint) =>
        new(serverName, serverThumbprint, Thumbprint, Convert.ToBase64String(Certificate.RawData), Fingerprint);

    public void Dispose() => Certificate.Dispose();
}
