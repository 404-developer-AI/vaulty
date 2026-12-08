using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Vaulty.Core;

namespace Vaulty.Vault;

public enum PairOutcome
{
    Paired,
    /// <summary>No open pairing, an expired one, a wrong code or a malformed request: all answered alike.</summary>
    Refused,
}

/// <summary>The vault's side of pairing (see <see cref="PairingProtocol"/>).</summary>
public sealed class PairingService(MetadataStore metadata, TimeProvider clock, AlarmService alarms, VaultOptions options, ILogger<PairingService> logger)
{
    /// <summary>Opens a pairing on the console; returns the code to show. Only the derived key is stored.</summary>
    public static (string Code, DateTimeOffset ExpiresAt) Open(MetadataStore metadata, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        var code = PairingProtocol.NewCode();
        var key = PairingProtocol.DeriveKey(PairingProtocol.Normalize(code)!);
        var expires = now + PairingProtocol.CodeLifetime;
        metadata.OpenPairing(key, expires);
        CryptographicOperations.ZeroMemory(key);
        return (code, expires);
    }

    public (PairOutcome Outcome, PairResponse? Response) Pair(PairRequest request, X509Certificate2 serverCertificate, string remote)
    {
        ArgumentNullException.ThrowIfNull(request);
        var pending = metadata.CurrentPairing();
        var now = clock.GetUtcNow();
        if (pending is null) return Refuse("no pairing is open", remote, count: false);
        if (now > pending.ExpiresAt)
        {
            metadata.ClosePairing();
            return Refuse("the pairing code expired", remote, count: false);
        }
        var serverThumbprint = CertificateThumbprint.Of(serverCertificate);
        var clients = new List<VaultClient>();
        byte[] mac;
        try
        {
            if (request.Certificates is null || request.Certificates.Count != VaultRoleNames.All.Count
                || request.Certificates.Select(c => c.Role).Order(StringComparer.Ordinal).SequenceEqual(VaultRoleNames.All.Order(StringComparer.Ordinal)) is false)
            {
                return Refuse("the request does not offer one certificate per role", remote, count: true);
            }
            mac = Convert.FromBase64String(request.Mac);
            var expected = PairingProtocol.RequestMac(pending.Key, serverThumbprint, request.Nonce, request.Certificates);
            if (!CryptographicOperations.FixedTimeEquals(expected, mac)) return Refuse("wrong pairing code", remote, count: true);
            foreach (var offered in request.Certificates)
            {
                using var certificate = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(offered.Certificate));
                if (now < certificate.NotBefore.ToUniversalTime() || now > certificate.NotAfter.ToUniversalTime())
                {
                    return Refuse($"the {offered.Role} certificate is outside its validity", remote, count: true);
                }
                VaultPermissions.TryParse(offered.Role, out var role);
                clients.Add(new VaultClient(CertificateThumbprint.Of(certificate), role, $"vaulty {offered.Role} (paired {now:yyyy-MM-dd})", now, null));
            }
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            return Refuse("a malformed pairing request", remote, count: true);
        }
        if (clients.Select(c => c.Thumbprint).Distinct(StringComparer.Ordinal).Count() != clients.Count)
        {
            return Refuse("the same certificate is offered for two roles", remote, count: true);
        }
        if (!metadata.CompletePairing(pending.Key, clients)) return Refuse("the pairing closed in the meantime", remote, count: false);
        alarms.Raise(AlarmService.Warning, "paired",
            $"Vaulty at {remote} is paired with this vault: {string.Join(", ", clients.Select(c => $"{VaultPermissions.Name(c.Role)} {c.Thumbprint[..12]}"))}.");
        logger.LogWarning("Paired with Vaulty at {Remote}", remote);
        var response = Convert.ToBase64String(PairingProtocol.ResponseMac(pending.Key, serverThumbprint, request.Nonce, request.Mac));
        return (PairOutcome.Paired, new PairResponse(response, options.ServerName, ProductInfo.Version));
    }

    private (PairOutcome, PairResponse?) Refuse(string reason, string remote, bool count)
    {
        var failures = count ? metadata.RecordPairingFailure(PairingProtocol.MaxAttempts) : 0;
        logger.LogWarning("Refused a pairing from {Remote}: {Reason}", remote, reason);
        alarms.RaiseThrottled(AlarmService.Warning, "pairing-refused",
            $"Refused a pairing from {remote}: {reason}.{(failures >= PairingProtocol.MaxAttempts ? " The code is closed after too many failed tries; show a new one on the console." : "")}");
        return (PairOutcome.Refused, null);
    }
}
