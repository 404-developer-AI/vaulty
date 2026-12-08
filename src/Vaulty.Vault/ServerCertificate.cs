using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Vaulty.Vault;

/// <summary>
/// The vault's own TLS certificate: generated once (ECDSA P-256, ten years), kept in the state directory readable only
/// by the service. Vaulty pins it when it pairs with the vault; no certificate authority is involved.
/// </summary>
public static class ServerCertificate
{
    public static X509Certificate2 LoadOrCreate(string path, string serverName, TimeProvider clock)
    {
        if (File.Exists(path)) return X509CertificateLoader.LoadPkcs12FromFile(path, null);

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={serverName}, O=Vaulty Vault", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(serverName);
        request.CertificateExtensions.Add(names.Build());
        var now = clock.GetUtcNow();
        using var created = request.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(10));
        var pfx = created.Export(X509ContentType.Pkcs12);

        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        using (var file = new FileStream(path, PrivateFile.CreateOptions(FileOptions.None)))
        {
            file.Write(pfx);
            file.Flush(flushToDisk: true);
        }
        return X509CertificateLoader.LoadPkcs12(pfx, null);
    }
}
