using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Vaulty.Core.Notifications;

/// <summary>A message could not be handed to the mail service; the reason is safe to show to an administrator.</summary>
public sealed class MailDeliveryException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>Where the identity platform and Microsoft Graph live; tests point both at a local mock.</summary>
public sealed record Microsoft365MailEndpoints(Uri AuthorityHost, Uri Graph)
{
    public static readonly Microsoft365MailEndpoints Public = new(new Uri("https://login.microsoftonline.com/"), new Uri("https://graph.microsoft.com/v1.0/"));
}

/// <summary>One application that sends mail from one mailbox, signing in with a certificate.</summary>
/// <param name="Sender">The mailbox the mail is sent from; the application may send from this mailbox only.</param>
public sealed record Microsoft365MailAccount(Guid TenantId, Guid ClientId, X509Certificate2 Certificate, string Sender);

/// <summary>A message to send; <paramref name="Html"/> is used when present, the text otherwise.</summary>
public sealed record Microsoft365MailMessage(string To, string Subject, string Text, string? Html = null);

/// <summary>
/// Sends mail with Microsoft Graph (<c>POST /users/{sender}/sendMail</c>) as an application that signs in with a certificate
/// (client credentials). Nothing is kept in the sender's Sent Items. Tokens are cached until five minutes before they expire.
/// </summary>
public sealed class Microsoft365MailClient(HttpClient http, Microsoft365MailEndpoints? endpoints = null, TimeProvider? clock = null)
{
    /// <summary>The Graph application permission that, granted in Entra, lets an application send as every mailbox of the tenant.</summary>
    public const string TenantWidePermission = "Mail.Send";

    private readonly Microsoft365MailEndpoints _endpoints = endpoints ?? Microsoft365MailEndpoints.Public;
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private readonly ConcurrentDictionary<string, (string Token, DateTimeOffset ExpiresOn, IReadOnlyList<string> Roles)> _tokens = new(StringComparer.Ordinal);

    public async Task SendAsync(Microsoft365MailAccount account, Microsoft365MailMessage message, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(message);
        var (token, _) = await TokenAsync(account, cancellationToken).ConfigureAwait(false);
        var body = new JsonObject
        {
            ["message"] = new JsonObject
            {
                ["subject"] = message.Subject,
                ["body"] = new JsonObject
                {
                    ["contentType"] = message.Html is null ? "Text" : "HTML",
                    ["content"] = message.Html ?? message.Text,
                },
                ["toRecipients"] = new JsonArray(new JsonObject { ["emailAddress"] = new JsonObject { ["address"] = message.To } }),
            },
            ["saveToSentItems"] = false,
        };
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_endpoints.Graph, $"users/{Uri.EscapeDataString(account.Sender)}/sendMail"))
        {
            Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json"),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            throw new MailDeliveryException($"Microsoft Graph could not be reached: {ex.Message}", ex);
        }
        using (response)
        {
            if (response.IsSuccessStatusCode) return;
            var text = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            var (code, detail) = GraphError(text);
            throw new MailDeliveryException(Explain(response.StatusCode, code, detail, account.Sender));
        }
    }

    /// <summary>
    /// True when the application's token carries <see cref="TenantWidePermission"/>: then Entra lets it send as every mailbox
    /// of the tenant, not only as the sender. Exchange Online should grant the one mailbox instead.
    /// </summary>
    public async Task<bool> HasTenantWidePermissionAsync(Microsoft365MailAccount account, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(account);
        var (_, roles) = await TokenAsync(account, cancellationToken).ConfigureAwait(false);
        return roles.Contains(TenantWidePermission, StringComparer.OrdinalIgnoreCase);
    }

    private async Task<(string Token, IReadOnlyList<string> Roles)> TokenAsync(Microsoft365MailAccount account, CancellationToken cancellationToken)
    {
        var key = $"{account.TenantId:N}/{account.ClientId:N}/{account.Certificate.Thumbprint}";
        if (_tokens.TryGetValue(key, out var cached) && cached.ExpiresOn - TimeSpan.FromMinutes(5) > _clock.GetUtcNow()) return (cached.Token, cached.Roles);
        var tokenEndpoint = new Uri(_endpoints.AuthorityHost, $"{account.TenantId}/oauth2/v2.0/token");
        using var request = new HttpRequestMessage(HttpMethod.Post, tokenEndpoint)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = account.ClientId.ToString(),
                ["grant_type"] = "client_credentials",
                ["scope"] = "https://graph.microsoft.com/.default",
                ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ["client_assertion"] = ClientAssertion(account.Certificate, account.ClientId, tokenEndpoint, _clock.GetUtcNow()),
            }),
        };
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            throw new MailDeliveryException($"Microsoft's sign-in service could not be reached: {ex.Message}", ex);
        }
        using (response)
        {
            var text = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            JsonObject? json = null;
            try
            {
                json = JsonNode.Parse(text) as JsonObject;
            }
            catch (JsonException)
            {
            }
            var token = json?["access_token"]?.GetValue<string>();
            if (!response.IsSuccessStatusCode || token is null)
            {
                var description = json?["error_description"]?.GetValue<string>() ?? $"HTTP {(int)response.StatusCode}";
                throw new MailDeliveryException(ExplainSignIn(json?["error"]?.GetValue<string>(), description));
            }
            var seconds = json!["expires_in"] is JsonValue v && (v.TryGetValue<int>(out var i) || int.TryParse(v.ToString(), out i)) ? i : 3600;
            var roles = Roles(token);
            _tokens[key] = (token, _clock.GetUtcNow().AddSeconds(seconds), roles);
            return (token, roles);
        }
    }

    /// <summary>The certificate-signed client assertion (RS256) the identity platform accepts instead of a secret.</summary>
    public static string ClientAssertion(X509Certificate2 certificate, Guid clientId, Uri tokenEndpoint, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(tokenEndpoint);
        using var rsa = certificate.GetRSAPrivateKey() ?? throw new MailDeliveryException("The mail certificate has no private key.");
        var header = new JsonObject
        {
            ["alg"] = "RS256",
            ["typ"] = "JWT",
            ["x5t"] = Base64Url(certificate.GetCertHash()),
            ["x5t#S256"] = Base64Url(certificate.GetCertHash(HashAlgorithmName.SHA256)),
        };
        var claims = new JsonObject
        {
            ["aud"] = tokenEndpoint.ToString(),
            ["iss"] = clientId.ToString(),
            ["sub"] = clientId.ToString(),
            ["jti"] = Guid.NewGuid().ToString(),
            ["nbf"] = now.AddMinutes(-1).ToUnixTimeSeconds(),
            ["exp"] = now.AddMinutes(9).ToUnixTimeSeconds(),
        };
        var input = $"{Base64Url(Encoding.UTF8.GetBytes(header.ToJsonString()))}.{Base64Url(Encoding.UTF8.GetBytes(claims.ToJsonString()))}";
        return $"{input}.{Base64Url(rsa.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))}";
    }

    /// <summary>The application permissions (roles claim) of an access token, read without validating it.</summary>
    public static IReadOnlyList<string> Roles(string accessToken)
    {
        ArgumentNullException.ThrowIfNull(accessToken);
        var parts = accessToken.Split('.');
        if (parts.Length < 2) return [];
        try
        {
            var s = parts[1].Replace('-', '+').Replace('_', '/');
            var payload = JsonNode.Parse(Convert.FromBase64String(s.PadRight(s.Length + (4 - s.Length % 4) % 4, '='))) as JsonObject;
            return payload?["roles"] is JsonArray roles ? [.. roles.Select(r => r?.GetValue<string>() ?? "").Where(r => r.Length > 0)] : [];
        }
        catch (Exception ex) when (ex is FormatException or JsonException or InvalidOperationException)
        {
            return [];
        }
    }

    private static string Base64Url(ReadOnlySpan<byte> bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static (string? Code, string? Message) GraphError(string text)
    {
        try
        {
            var error = (JsonNode.Parse(text) as JsonObject)?["error"];
            return (error?["code"]?.GetValue<string>(), error?["message"]?.GetValue<string>());
        }
        catch (JsonException)
        {
            return (null, null);
        }
    }

    private static string Explain(HttpStatusCode status, string? code, string? detail, string sender)
    {
        var said = code is null ? $"HTTP {(int)status}" : $"{code}{(string.IsNullOrWhiteSpace(detail) ? "" : $": {detail}")}";
        return status switch
        {
            HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized =>
                $"Microsoft 365 refused to send as {sender} ({said}). Check that Exchange Online grants the application 'Application Mail.Send' for this mailbox; a new grant can take up to two hours.",
            HttpStatusCode.NotFound => $"Microsoft 365 has no mailbox {sender} ({said}).",
            HttpStatusCode.TooManyRequests => $"Microsoft 365 asks to slow down ({said}); the message is sent again later.",
            _ => $"Microsoft 365 did not accept the message ({said}).",
        };
    }

    private static string ExplainSignIn(string? error, string description)
    {
        var text = $"{error} {description}";
        if (text.Contains("AADSTS700016", StringComparison.Ordinal)) return "Microsoft does not know this application ID in this tenant. Check the tenant ID and the application ID.";
        if (text.Contains("AADSTS90002", StringComparison.Ordinal)) return "Microsoft does not know this tenant ID.";
        if (text.Contains("AADSTS700027", StringComparison.Ordinal) || text.Contains("AADSTS7000222", StringComparison.Ordinal) ||
            text.Contains("AADSTS700024", StringComparison.Ordinal))
        {
            return "Microsoft refused the certificate: it is not (or no longer) on the app registration. Upload the certificate again or run the script again.";
        }
        var first = description.Split('\n')[0].Trim();
        return $"Microsoft refused the sign-in of the mail application ({(error is null ? "" : error + ": ")}{first}).";
    }
}

/// <summary>
/// The PowerShell script that creates the mail application in the organization's own tenant: an app registration with
/// the certificate and no Microsoft Graph permission at all, and in Exchange Online the right to send as one mailbox only
/// (RBAC for Applications, role "Application Mail.Send", limited by a management scope).
/// </summary>
public static class Microsoft365MailSetup
{
    public static string PowerShell(string appName, string sender, byte[] publicCertificate)
    {
        ArgumentNullException.ThrowIfNull(appName);
        ArgumentNullException.ThrowIfNull(sender);
        ArgumentNullException.ThrowIfNull(publicCertificate);
        static string Quote(string value) => value.Replace("'", "''", StringComparison.Ordinal);
        var sb = new StringBuilder();
        sb.AppendLine("#Requires -Version 7.2");
        sb.AppendLine($"# Creates the app registration '{Quote(appName)}' that sends mail as {Quote(sender)}, and as no other mailbox.");
        sb.AppendLine("# Run in your own Microsoft 365 tenant as a Global Administrator, or with an account that is both Application Administrator and Exchange Administrator.");
        sb.AppendLine("# Requires: Install-Module Microsoft.Graph.Applications, ExchangeOnlineManagement -Scope CurrentUser");
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        sb.AppendLine("foreach ($module in 'Microsoft.Graph.Applications', 'ExchangeOnlineManagement') {");
        sb.AppendLine("    if (-not (Get-Module -ListAvailable -Name $module)) { throw \"The module $module is missing. Run: Install-Module $module -Scope CurrentUser, then run this script again.\" }");
        sb.AppendLine("}");
        sb.AppendLine();
        sb.AppendLine($"$AppName = '{Quote(appName)}'");
        sb.AppendLine($"$Sender = '{Quote(sender)}'");
        sb.AppendLine($"$CertificateBase64 = '{Convert.ToBase64String(publicCertificate)}'");
        sb.AppendLine("# The end date comes from the certificate itself: Microsoft refuses a key end date later than the certificate's own.");
        sb.AppendLine("$CertificateNotAfter = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($CertificateBase64)).NotAfter.ToUniversalTime()");
        sb.AppendLine();
        sb.AppendLine("Connect-MgGraph -Scopes 'Application.ReadWrite.All' -NoWelcome");
        sb.AppendLine("$TenantId = (Get-MgContext).TenantId");
        sb.AppendLine("if (Get-MgApplication -Filter \"displayName eq '$($AppName.Replace(\"'\", \"''\"))'\") {");
        sb.AppendLine("    throw \"An app registration named '$AppName' already exists. Remove it in Entra (App registrations) and in Exchange Online (Get-ServicePrincipal), then run this script again.\"");
        sb.AppendLine("}");
        sb.AppendLine("# No Microsoft Graph permission on purpose: Mail.Send granted in Entra would allow sending as every mailbox of the tenant.");
        sb.AppendLine("$App = New-MgApplication -DisplayName $AppName -SignInAudience 'AzureADMyOrg' `");
        sb.AppendLine("    -KeyCredentials @(@{ Type = 'AsymmetricX509Cert'; Usage = 'Verify'; Key = [Convert]::FromBase64String($CertificateBase64);");
        sb.AppendLine("                         EndDateTime = $CertificateNotAfter; DisplayName = $AppName })");
        sb.AppendLine("$ServicePrincipal = New-MgServicePrincipal -AppId $App.AppId");
        sb.AppendLine();
        sb.AppendLine("# Exchange Online grants the right to send, for the one mailbox only.");
        sb.AppendLine("Connect-ExchangeOnline -ShowBanner:$false");
        sb.AppendLine("$Mailbox = Get-Mailbox -Identity $Sender");
        sb.AppendLine("$ScopeName = \"$AppName sender\"");
        sb.AppendLine("if (Get-ManagementScope -Identity $ScopeName -ErrorAction SilentlyContinue) {");
        sb.AppendLine("    throw \"A management scope named '$ScopeName' already exists in Exchange Online. Remove it (Remove-ManagementScope), then run this script again.\"");
        sb.AppendLine("}");
        sb.AppendLine("New-ServicePrincipal -AppId $App.AppId -ObjectId $ServicePrincipal.Id -DisplayName $AppName | Out-Null");
        sb.AppendLine("New-ManagementScope -Name $ScopeName -RecipientRestrictionFilter \"PrimarySmtpAddress -eq '$($Mailbox.PrimarySmtpAddress)'\" | Out-Null");
        sb.AppendLine("New-ManagementRoleAssignment -App $ServicePrincipal.Id -Role 'Application Mail.Send' -CustomResourceScope $ScopeName | Out-Null");
        sb.AppendLine();
        sb.AppendLine("Write-Host ''");
        sb.AppendLine("Write-Host 'Check: InScope must be True. For any other mailbox (Test-ServicePrincipalAuthorization -Resource <address>) it is False.'");
        sb.AppendLine("Test-ServicePrincipalAuthorization -Identity $ServicePrincipal.Id -Resource $Mailbox.PrimarySmtpAddress | Format-Table RoleName, InScope -AutoSize");
        sb.AppendLine("Disconnect-ExchangeOnline -Confirm:$false");
        sb.AppendLine();
        sb.AppendLine("Write-Host 'Enter these values in Vaulty:'");
        sb.AppendLine("Write-Host \"  Tenant ID: $TenantId\"");
        sb.AppendLine("Write-Host \"  Application ID: $($App.AppId)\"");
        sb.AppendLine("Write-Host ''");
        sb.AppendLine("Write-Host 'Exchange Online can take up to two hours before the new right is in effect; until then a test message is refused.'");
        return sb.ToString();
    }
}
