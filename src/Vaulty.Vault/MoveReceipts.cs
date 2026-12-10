using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace Vaulty.Vault;

/// <summary>
/// The fingerprint of everything a move covers, built the same way on both vaults: every object (key, size, SHA-256),
/// every claim, every snapshot end date, every pending release with its dates and every legal hold, in the order the
/// source lists them. The source computes it from its own database; the receiver computes it from what the source listed,
/// after it checked that it holds every object with that content. Equal digests mean the receiver holds what the source holds.
/// </summary>
public sealed class MoveDigest : IDisposable
{
    public const string Version = "vaulty-move-v1";
    private readonly IncrementalHash _hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

    public long Objects { get; private set; }

    public long Bytes { get; private set; }

    public MoveDigest(string moveId, Guid tenant, Guid? protectedObject) =>
        Line($"{Version}\t{moveId}\t{tenant:D}\t{Optional(protectedObject)}");

    public void Object(string key, long size, string sha256)
    {
        Objects++;
        Bytes += size;
        Line($"o\t{key}\t{size.ToString(CultureInfo.InvariantCulture)}\t{sha256}");
    }

    public void Claim(string key, Guid protectedObject, long retainUntilMs) =>
        Line($"c\t{key}\t{protectedObject:D}\t{retainUntilMs.ToString(CultureInfo.InvariantCulture)}");

    public void Snapshot(Guid snapshot, Guid protectedObject, long retainUntilMs, long committedMs) =>
        Line($"s\t{snapshot:D}\t{protectedObject:D}\t{retainUntilMs.ToString(CultureInfo.InvariantCulture)}\t{committedMs.ToString(CultureInfo.InvariantCulture)}");

    public void Release(string kind, Guid? protectedObject, long? shortenByMs, long requestedMs, long effectiveMs) =>
        Line($"r\t{kind}\t{Optional(protectedObject)}\t{(shortenByMs is { } s ? s.ToString(CultureInfo.InvariantCulture) : "-")}\t" +
             $"{requestedMs.ToString(CultureInfo.InvariantCulture)}\t{effectiveMs.ToString(CultureInfo.InvariantCulture)}");

    public void Hold(Guid? protectedObject) => Line($"h\t{Optional(protectedObject)}");

    public string Finish() => Convert.ToHexStringLower(_hash.GetHashAndReset());

    private void Line(string line) => _hash.AppendData(Encoding.UTF8.GetBytes(line + "\n"));

    private static string Optional(Guid? id) => id is { } value ? value.ToString("D") : "-";

    public void Dispose() => _hash.Dispose();
}

/// <summary>What the receiving vault states in its receipt.</summary>
/// <param name="Source">Identity thumbprint of the vault the data came from.</param>
/// <param name="Destination">Identity thumbprint of the vault that holds it now and signs.</param>
public sealed record MoveReceiptPayload(string Type, string Move, Guid Tenant, Guid? ProtectedObject, string Source, string Destination,
    long Objects, long Bytes, string Digest, DateTimeOffset IssuedAt)
{
    public const string ReceiptType = "vaulty-vault-move-receipt-v1";
}

/// <summary>Why a receipt does not count.</summary>
public enum ReceiptProblem
{
    None,
    Malformed,
    WrongMove,
    WrongVault,
    UnknownSigner,
    BadSignature,
    DigestMismatch,
    AlreadyUsed,
    NotFrozen,
}

/// <summary>
/// Receipts: the receiving vault signs, with the key of its identity certificate, that it holds everything a move covers.
/// Only a receipt from the confirmed peer the move went to, for exactly this move, for exactly what this vault holds now,
/// lets the source let go of its copy. Vaulty only carries receipts; it cannot make one.
/// </summary>
public static class MoveReceipts
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static MoveReceiptDto Sign(MoveReceiptPayload payload, X509Certificate2 identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(payload, Json);
        using var key = identity.GetECDsaPrivateKey() ?? throw new InvalidOperationException("The identity certificate has no ECDSA private key.");
        var signature = key.SignData(bytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        return new MoveReceiptDto(Convert.ToBase64String(bytes), Convert.ToBase64String(signature));
    }

    /// <summary>The payload of a receipt, when its signature verifies against <paramref name="signer"/> (DER).</summary>
    public static (ReceiptProblem Problem, MoveReceiptPayload? Payload) Open(MoveReceiptDto receipt, byte[] signer)
    {
        if (receipt is null || string.IsNullOrEmpty(receipt.Payload) || string.IsNullOrEmpty(receipt.Signature)) return (ReceiptProblem.Malformed, null);
        byte[] bytes;
        byte[] signature;
        try
        {
            bytes = Convert.FromBase64String(receipt.Payload);
            signature = Convert.FromBase64String(receipt.Signature);
        }
        catch (FormatException)
        {
            return (ReceiptProblem.Malformed, null);
        }
        try
        {
            using var certificate = X509CertificateLoader.LoadCertificate(signer);
            using var key = certificate.GetECDsaPublicKey();
            if (key is null || !key.VerifyData(bytes, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
            {
                return (ReceiptProblem.BadSignature, null);
            }
        }
        catch (CryptographicException)
        {
            return (ReceiptProblem.BadSignature, null);
        }
        try
        {
            var payload = JsonSerializer.Deserialize<MoveReceiptPayload>(bytes, Json);
            return payload is { Type: MoveReceiptPayload.ReceiptType } ? (ReceiptProblem.None, payload) : (ReceiptProblem.Malformed, null);
        }
        catch (JsonException)
        {
            return (ReceiptProblem.Malformed, null);
        }
    }

    /// <summary>The signer a receipt names, read without trusting it (to find the peer whose key must verify it).</summary>
    public static string? ClaimedSigner(MoveReceiptDto receipt)
    {
        try
        {
            return JsonSerializer.Deserialize<MoveReceiptPayload>(Convert.FromBase64String(receipt?.Payload ?? ""), Json)?.Destination;
        }
        catch (Exception ex) when (ex is FormatException or JsonException)
        {
            return null;
        }
    }

    public static string Hash(MoveReceiptDto receipt)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(receipt.Payload + "." + receipt.Signature)));
    }

    public static string Serialize(MoveReceiptDto receipt) => JsonSerializer.Serialize(receipt, Json);

    public static MoveReceiptDto? Deserialize(string? value) => value is null ? null : JsonSerializer.Deserialize<MoveReceiptDto>(value, Json);

    public static string Explain(ReceiptProblem problem) => problem switch
    {
        ReceiptProblem.Malformed => "The receipt is malformed.",
        ReceiptProblem.WrongMove => "The receipt is for another move, tenant or protected object.",
        ReceiptProblem.WrongVault => "The receipt names other vaults than this move.",
        ReceiptProblem.UnknownSigner => "The receipt is not signed by a confirmed peer of this move.",
        ReceiptProblem.BadSignature => "The signature of the receipt does not verify.",
        ReceiptProblem.DigestMismatch => "The receipt does not cover exactly what this vault holds for the move.",
        ReceiptProblem.AlreadyUsed => "This move is already completed; a receipt counts once.",
        ReceiptProblem.NotFrozen => "This move is not waiting for a receipt.",
        _ => "Refused.",
    };
}
