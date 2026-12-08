using System.Net;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Vaulty.Vault;

/// <summary>
/// Pairing a vault with Vaulty. The vault console shows a one-time code; the administrator types it into Vaulty. Vaulty
/// sends its client certificates with a proof that it knows the code, computed over the certificate the vault presented
/// in TLS; the vault answers with its own proof. A vault or a Vaulty that does not know the code, or a party in between
/// with another certificate, cannot produce a valid proof, so nothing is paired. The code itself never crosses the wire.
/// </summary>
public static class PairingProtocol
{
    /// <summary>The code alphabet: no 0/O or 1/I confusion. 16 characters of 5 bits each, 80 bits.</summary>
    public const string Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    public const int CodeLength = 16;
    public static readonly TimeSpan CodeLifetime = TimeSpan.FromMinutes(15);
    public const int MaxAttempts = 5;

    public static string NewCode()
    {
        Span<char> chars = stackalloc char[CodeLength];
        for (var i = 0; i < chars.Length; i++) chars[i] = Alphabet[RandomNumberGenerator.GetInt32(Alphabet.Length)];
        return Format(new string(chars));
    }

    /// <summary>XXXX-XXXX-XXXX-XXXX.</summary>
    public static string Format(string normalized) =>
        string.Join('-', Enumerable.Range(0, normalized.Length / 4).Select(i => normalized.Substring(i * 4, 4)));

    /// <summary>The code without separators, upper case; null when it is not a well-formed code.</summary>
    public static string? Normalize(string? code)
    {
        if (code is null) return null;
        var normalized = new string(code.Where(c => c is not ('-' or ' ')).Select(char.ToUpperInvariant).ToArray());
        return normalized.Length == CodeLength && normalized.All(Alphabet.Contains) ? normalized : null;
    }

    /// <summary>The key both sides derive from the code; the vault stores only this key, never the code.</summary>
    public static byte[] DeriveKey(string normalizedCode) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, Encoding.ASCII.GetBytes(normalizedCode), 32,
            Encoding.ASCII.GetBytes("vaulty-vault-pairing-v1"), Encoding.ASCII.GetBytes("pairing key"));

    public static byte[] RequestMac(ReadOnlySpan<byte> key, string serverThumbprint, string nonce, IEnumerable<PairCertificate> certificates)
    {
        var text = new StringBuilder("request\n").Append(serverThumbprint.ToLowerInvariant()).Append('\n').Append(nonce).Append('\n');
        foreach (var c in certificates)
        {
            text.Append(c.Role).Append(':').Append(Convert.ToHexStringLower(SHA256.HashData(Convert.FromBase64String(c.Certificate)))).Append('\n');
        }
        return HMACSHA256.HashData(key, Encoding.ASCII.GetBytes(text.ToString()));
    }

    public static byte[] ResponseMac(ReadOnlySpan<byte> key, string serverThumbprint, string nonce, string requestMac) =>
        HMACSHA256.HashData(key, Encoding.ASCII.GetBytes($"response\n{serverThumbprint.ToLowerInvariant()}\n{nonce}\n{requestMac}\n"));
}

public sealed class PairingException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>What Vaulty keeps after a successful pairing (with the certificates it sent).</summary>
public sealed record PairingResult(string ServerThumbprint, string ServerName, string Version);

/// <summary>Vaulty's side of pairing.</summary>
public static class VaultPairing
{
    /// <param name="certificates">One client certificate per role, each with its private key; the worker certificate opens the TLS connection.</param>
    public static async Task<PairingResult> PairAsync(Uri address, string code, IReadOnlyDictionary<string, X509Certificate2> certificates,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(address);
        ArgumentNullException.ThrowIfNull(certificates);
        var normalized = PairingProtocol.Normalize(code) ?? throw new PairingException("The pairing code is not valid: 16 letters and digits, as shown on the vault console.");
        if (VaultRoleNames.All.Any(r => !certificates.ContainsKey(r))) throw new ArgumentException("A certificate for every role is required.", nameof(certificates));

        string? seen = null;
        using var handler = new SocketsHttpHandler
        {
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls13,
                ClientCertificates = [certificates[VaultRoleNames.Worker]],
                LocalCertificateSelectionCallback = (_, _, _, _, _) => certificates[VaultRoleNames.Worker],
                // Not known yet: remember the certificate, and the proofs below decide whether it belongs to the vault with the code.
                // Every later connection in this exchange must present the same one.
                RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                {
                    if (certificate is not X509Certificate2 server) return false;
                    var thumbprint = CertificateThumbprint.Of(server);
                    seen ??= thumbprint;
                    return seen == thumbprint;
                },
            },
        };
        using var http = new HttpClient(handler) { BaseAddress = address, Timeout = TimeSpan.FromSeconds(30) };
        try
        {
            using (var hello = await http.GetAsync("v1/pair", cancellationToken).ConfigureAwait(false))
            {
                if (hello.StatusCode != HttpStatusCode.OK) throw new PairingException($"The address answered, but not as a vault ({(int)hello.StatusCode}).");
            }
            var thumbprint = seen ?? throw new PairingException("The vault presented no certificate.");
            var key = PairingProtocol.DeriveKey(normalized);
            try
            {
                var nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
                var offered = VaultRoleNames.All.Select(r => new PairCertificate(r, Convert.ToBase64String(certificates[r].RawData))).ToList();
                var mac = Convert.ToBase64String(PairingProtocol.RequestMac(key, thumbprint, nonce, offered));
                using var response = await http.PostAsJsonAsync("v1/pair", new PairRequest(nonce, offered, mac), cancellationToken).ConfigureAwait(false);
                if (response.StatusCode == HttpStatusCode.Forbidden)
                {
                    throw new PairingException("The vault refused the pairing code: it is wrong or has expired. Show a new code on the vault console and try again.");
                }
                if (!response.IsSuccessStatusCode) throw new PairingException($"The vault refused the pairing ({(int)response.StatusCode}).");
                var answer = await response.Content.ReadFromJsonAsync<PairResponse>(cancellationToken).ConfigureAwait(false)
                             ?? throw new PairingException("The vault sent an empty answer.");
                var expected = PairingProtocol.ResponseMac(key, thumbprint, nonce, mac);
                byte[] received;
                try
                {
                    received = Convert.FromBase64String(answer.Mac);
                }
                catch (FormatException)
                {
                    received = [];
                }
                if (!CryptographicOperations.FixedTimeEquals(expected, received))
                {
                    throw new PairingException("The vault could not prove that it knows the pairing code. Nothing was paired; check that the address is the vault.");
                }
                return new PairingResult(thumbprint, answer.ServerName, answer.Version);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }
        catch (HttpRequestException ex)
        {
            throw new PairingException($"Cannot reach the vault at {address}: {ex.Message}", ex);
        }
        catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new PairingException($"The vault at {address} did not answer in time.", ex);
        }
    }
}
