using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Vaulty.Cli;

/// <summary>
/// What the set-up script (deploy/install/vault/vault-alarm-mail.ps1) prints for the vault's console:
/// <c>vaulty-alarm-mail:1:&lt;tenant id&gt;:&lt;application id&gt;:&lt;sender&gt;:&lt;certificate with key, PKCS#12, base64&gt;</c>.
/// </summary>
public sealed record AlarmMailConnection(Guid TenantId, Guid ClientId, string Sender, byte[] Pfx, DateTimeOffset NotAfter)
{
    public const string Prefix = "vaulty-alarm-mail:1:";

    public static AlarmMailConnection Parse(string? line, DateTimeOffset now)
    {
        var text = (line ?? "").Trim();
        if (!text.StartsWith(Prefix, StringComparison.Ordinal)) throw new InstallException("That is not the line the script printed (it starts with vaulty-alarm-mail:1:).");
        var parts = text[Prefix.Length..].Split(':');
        if (parts.Length != 4) throw new InstallException("The line is incomplete; copy it again as one line.");
        if (!Guid.TryParse(parts[0], out var tenant) || !Guid.TryParse(parts[1], out var client)) throw new InstallException("The tenant ID or the application ID in the line is not valid.");
        if (!System.Net.Mail.MailAddress.TryCreate(parts[2], out _)) throw new InstallException("The sender in the line is not an e-mail address.");
        byte[] pfx;
        try
        {
            pfx = Convert.FromBase64String(parts[3]);
        }
        catch (FormatException)
        {
            throw new InstallException("The certificate in the line is damaged; copy the line again.");
        }
        try
        {
            using var certificate = X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.EphemeralKeySet);
            using var key = certificate.GetRSAPrivateKey() ?? throw new InstallException("The certificate in the line has no private key.");
            var notAfter = new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);
            if (notAfter <= now) throw new InstallException("The certificate in the line has expired; run the script again.");
            return new AlarmMailConnection(tenant, client, parts[2], pfx, notAfter);
        }
        catch (CryptographicException)
        {
            throw new InstallException("The certificate in the line is damaged; copy the line again.");
        }
    }

    /// <summary>When the certificate in a vault configuration expires, or null without one.</summary>
    public static DateTimeOffset? Expiry(JsonObject? alarms)
    {
        if (alarms?["GraphCertificate"]?.GetValue<string>() is not { Length: > 0 } value) return null;
        try
        {
            using var certificate = X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(value), null, X509KeyStorageFlags.EphemeralKeySet);
            return new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            return DateTimeOffset.MinValue;
        }
    }
}

/// <summary>
/// vaulty vault alarm-mail: switches the vault's alarm mail to Microsoft 365. SMTP stops; a webhook stays. The vault's own
/// configuration holds the certificate, readable by root and the storage service only, like an SMTP password before it.
/// </summary>
public static class VaultAlarmMail
{
    public const string Script = "deploy/install/vault/vault-alarm-mail.ps1";

    private static readonly string[] SmtpKeys = ["SmtpHost", "SmtpPort", "SmtpSecurity", "SmtpUserName", "SmtpPassword"];

    /// <summary>The vault configuration with mail through Microsoft 365 instead of SMTP.</summary>
    public static string Configure(string existing, AlarmMailConnection connection, string to)
    {
        ArgumentNullException.ThrowIfNull(connection);
        var root = JsonNode.Parse(existing)?.AsObject() ?? throw new InstallException($"{VaultPaths.Config} is unreadable.");
        var vault = root["Vault"] as JsonObject ?? throw new InstallException($"{VaultPaths.Config} has no Vault section.");
        if (vault["Alarms"] is not JsonObject alarms)
        {
            alarms = new JsonObject();
            vault["Alarms"] = alarms;
        }
        foreach (var key in SmtpKeys) alarms.Remove(key);
        alarms["MailFrom"] = connection.Sender;
        alarms["MailTo"] = to;
        alarms["GraphTenantId"] = connection.TenantId.ToString();
        alarms["GraphClientId"] = connection.ClientId.ToString();
        alarms["GraphCertificate"] = Convert.ToBase64String(connection.Pfx);
        return root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n";
    }

    public static async Task<int> RunAsync(string[] args, IHostShell shell, Func<string> readLine, TextWriter output, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(shell);
        ArgumentNullException.ThrowIfNull(readLine);
        ArgumentNullException.ThrowIfNull(output);
        if (!shell.FileExists(VaultPaths.Config)) throw new InstallException("This host is not a vault.");
        var to = CliApp.Option(args, "--to");
        if (to is null || !System.Net.Mail.MailAddress.TryCreate(to, out _))
        {
            throw new InstallException(
                "Use: vaulty vault alarm-mail --to <address that receives the alarms>. First run the script " + Script +
                " (from the Vaulty repository) on a computer with PowerShell 7; it prints the line this command asks for.");
        }
        await output.WriteLineAsync("Paste the line the script printed (vaulty-alarm-mail:1:...). It is not shown and not stored in the shell history.").ConfigureAwait(false);
        var connection = AlarmMailConnection.Parse(readLine(), DateTimeOffset.UtcNow);
        shell.WriteFile(VaultPaths.Config, Configure(shell.ReadFile(VaultPaths.Config), connection, to), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);
        await shell.RunCheckedAsync("chgrp", [VaultPaths.User, VaultPaths.Config], cancellationToken: ct).ConfigureAwait(false);
        await shell.SystemctlAsync("restart", VaultPaths.Service).ConfigureAwait(false);
        await output.WriteLineAsync(
            $"Alarms go by mail through Microsoft 365, from {connection.Sender} to {to} (certificate valid until " +
            $"{connection.NotAfter.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}). SMTP is no longer used; a webhook stays.").ConfigureAwait(false);
        var test = await shell.RunAsync("runuser", ["-u", VaultPaths.User, "--", VaultPaths.Program, "test-alarm"], cancellationToken: ct).ConfigureAwait(false);
        var lines = Redaction.Apply((test.Output + "\n" + test.Error).Trim());
        await output.WriteLineAsync(test.Succeeded
            ? $"Test alarm:\n{lines}\nCheck that it arrived."
            : $"The test alarm could not be sent yet:\n{lines}\nA new grant in Exchange Online can take up to two hours. Try again later with: vaulty vault test-alarm")
            .ConfigureAwait(false);
        return 0;
    }
}
