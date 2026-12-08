using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Vaulty.Vault;

/// <summary>Identifies a certificate: SHA-256 over the DER encoding, lower-case hex. Used for the vault's own and for client certificates.</summary>
public static class CertificateThumbprint
{
    public static string Of(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return Convert.ToHexStringLower(SHA256.HashData(certificate.RawData));
    }
}

/// <summary>The roles a vault knows, as they are named on the wire and on the vault console.</summary>
public static class VaultRoleNames
{
    public const string Worker = "worker";
    public const string Reader = "reader";
    public const string Gc = "gc";
    public const string Admin = "admin";
    public const string Recover = "recover";

    /// <summary>Every role, in the order a pairing exchanges them.</summary>
    public static readonly IReadOnlyList<string> All = [Worker, Reader, Gc, Admin, Recover];
}

/// <summary>
/// How to reach one vault as one role: its address, the thumbprint of its certificate (pinned since pairing; any other
/// certificate is refused, whoever signed it) and the client certificate with its private key.
/// </summary>
public sealed record VaultConnection(Uri BaseAddress, string ServerThumbprint, X509Certificate2 ClientCertificate)
{
    /// <summary>An HTTP client over TLS 1.3 that presents the client certificate and accepts only the pinned server certificate.</summary>
    public HttpClient CreateHttpClient(TimeSpan? timeout = null)
    {
        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls13,
                ClientCertificates = [ClientCertificate],
                // A local certificate selection callback, so the certificate is sent even though no authority vouches for it.
                LocalCertificateSelectionCallback = (_, _, _, _, _) => ClientCertificate,
                RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                    certificate is X509Certificate2 server && Pins(server, ServerThumbprint),
            },
        };
        return new HttpClient(handler) { BaseAddress = BaseAddress, Timeout = timeout ?? TimeSpan.FromMinutes(10) };
    }

    internal static bool Pins(X509Certificate2 certificate, string thumbprint) =>
        CryptographicOperations.FixedTimeEquals(
            System.Text.Encoding.ASCII.GetBytes(CertificateThumbprint.Of(certificate)),
            System.Text.Encoding.ASCII.GetBytes(thumbprint.ToLowerInvariant()));
}

/// <summary>Creates the self-signed client certificates Vaulty presents to a vault, one per role.</summary>
public static class VaultClientCertificates
{
    public static readonly TimeSpan Validity = TimeSpan.FromDays(3650);

    public static X509Certificate2 Create(string role, string host, DateTimeOffset now)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN=vaulty {role} ({host})", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], critical: false));
        using var created = request.CreateSelfSigned(now.AddMinutes(-5), now + Validity);
        // Round-trip through PKCS#12 so the key is usable for TLS on every platform.
        return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.Exportable);
    }

    /// <summary>The certificate with its private key as PKCS#12 bytes without a password, for the encrypted secret store.</summary>
    public static byte[] Export(X509Certificate2 certificate) => certificate.Export(X509ContentType.Pkcs12);

    public static X509Certificate2 Import(ReadOnlySpan<byte> pkcs12, string? password = null) =>
        X509CertificateLoader.LoadPkcs12(pkcs12.ToArray(), password, X509KeyStorageFlags.Exportable);
}
