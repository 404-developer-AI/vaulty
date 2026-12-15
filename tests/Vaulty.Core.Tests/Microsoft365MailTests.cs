using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Vaulty.Core.Notifications;

namespace Vaulty.Core.Tests;

/// <summary>A stand-in for the identity platform and Microsoft Graph: answers the token and sendMail requests.</summary>
internal sealed class FakeMicrosoft : HttpMessageHandler
{
    public List<(HttpMethod Method, Uri Uri, string? Authorization, string Body)> Requests { get; } = [];
    public string[] Roles { get; set; } = [];
    public HttpStatusCode SendStatus { get; set; } = HttpStatusCode.Accepted;
    public string? TokenError { get; set; }

    public static string Jwt(JsonObject payload)
    {
        static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return $"{B64("{\"alg\":\"none\"}")}.{B64(payload.ToJsonString())}.sig";
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
        Requests.Add((request.Method, request.RequestUri!, request.Headers.Authorization?.ToString(), body));
        if (request.RequestUri!.AbsolutePath.EndsWith("/oauth2/v2.0/token", StringComparison.Ordinal))
        {
            if (TokenError is not null)
            {
                return new HttpResponseMessage(HttpStatusCode.BadRequest)
                {
                    Content = new StringContent(new JsonObject { ["error"] = "invalid_client", ["error_description"] = TokenError }.ToJsonString()),
                };
            }
            var token = Jwt(new JsonObject { ["roles"] = new JsonArray([.. Roles.Select(r => (JsonNode)r)]) });
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(new JsonObject { ["access_token"] = token, ["expires_in"] = 3599, ["token_type"] = "Bearer" }.ToJsonString()),
            };
        }
        return new HttpResponseMessage(SendStatus)
        {
            Content = new StringContent(SendStatus == HttpStatusCode.Accepted ? "" :
                new JsonObject { ["error"] = new JsonObject { ["code"] = "ErrorAccessDenied", ["message"] = "Access is denied." } }.ToJsonString()),
        };
    }
}

public sealed class Microsoft365MailTests
{
    private static readonly Guid Tenant = Guid.Parse("11111111-2222-3333-4444-555555555555");
    private static readonly Guid Client = Guid.Parse("66666666-7777-8888-9999-000000000000");

    private static X509Certificate2 Certificate()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=Vaulty mail test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(30));
        return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.EphemeralKeySet);
    }

    [Fact]
    public async Task Mail_goes_out_as_the_sender_with_a_certificate_signed_token_and_is_not_kept_in_sent_items()
    {
        var microsoft = new FakeMicrosoft();
        using var http = new HttpClient(microsoft);
        using var certificate = Certificate();
        var client = new Microsoft365MailClient(http);
        var account = new Microsoft365MailAccount(Tenant, Client, certificate, "vaulty@example.com");

        await client.SendAsync(account, new Microsoft365MailMessage("admin@example.com", "Backup failed", "text", "<p>html</p>"));
        await client.SendAsync(account, new Microsoft365MailMessage("admin@example.com", "Second", "only text"));

        // One token for both messages.
        Assert.Single(microsoft.Requests, r => r.Uri.AbsolutePath.EndsWith("/token", StringComparison.Ordinal));
        var token = microsoft.Requests[0];
        Assert.Equal($"https://login.microsoftonline.com/{Tenant}/oauth2/v2.0/token", token.Uri.ToString());
        var form = token.Body.Split('&').Select(p => p.Split('=')).ToDictionary(p => p[0], p => Uri.UnescapeDataString(p[1]));
        Assert.Equal("client_credentials", form["grant_type"]);
        Assert.DoesNotContain("client_secret", form.Keys);
        // The assertion is signed with the certificate's key, for this token endpoint and this application.
        var parts = form["client_assertion"].Split('.');
        static byte[] B64(string s) => Convert.FromBase64String(s.Replace('-', '+').Replace('_', '/').PadRight(s.Length + (4 - s.Length % 4) % 4, '='));
        using var rsa = certificate.GetRSAPublicKey()!;
        Assert.True(rsa.VerifyData(Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}"), B64(parts[2]), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        var claims = JsonNode.Parse(B64(parts[1]))!;
        Assert.Equal(token.Uri.ToString(), claims["aud"]!.GetValue<string>());
        Assert.Equal(Client.ToString(), claims["iss"]!.GetValue<string>());

        var sends = microsoft.Requests.Where(r => r.Uri.AbsolutePath.EndsWith("/sendMail", StringComparison.Ordinal)).ToList();
        Assert.Equal(2, sends.Count);
        Assert.Equal("https://graph.microsoft.com/v1.0/users/vaulty%40example.com/sendMail", sends[0].Uri.AbsoluteUri);
        Assert.StartsWith("Bearer ", sends[0].Authorization, StringComparison.Ordinal);
        using var first = JsonDocument.Parse(sends[0].Body);
        Assert.False(first.RootElement.GetProperty("saveToSentItems").GetBoolean());
        var message = first.RootElement.GetProperty("message");
        Assert.Equal("Backup failed", message.GetProperty("subject").GetString());
        Assert.Equal("HTML", message.GetProperty("body").GetProperty("contentType").GetString());
        Assert.Equal("admin@example.com", message.GetProperty("toRecipients")[0].GetProperty("emailAddress").GetProperty("address").GetString());
        using var second = JsonDocument.Parse(sends[1].Body);
        Assert.Equal("Text", second.RootElement.GetProperty("message").GetProperty("body").GetProperty("contentType").GetString());
    }

    [Fact]
    public async Task A_refusal_says_what_to_check_and_a_tenant_wide_grant_is_detected()
    {
        var microsoft = new FakeMicrosoft { SendStatus = HttpStatusCode.Forbidden };
        using var http = new HttpClient(microsoft);
        using var certificate = Certificate();
        var client = new Microsoft365MailClient(http);
        var account = new Microsoft365MailAccount(Tenant, Client, certificate, "vaulty@example.com");

        var refused = await Assert.ThrowsAsync<MailDeliveryException>(() => client.SendAsync(account, new Microsoft365MailMessage("a@example.com", "s", "t")));
        Assert.Contains("Application Mail.Send", refused.Message, StringComparison.Ordinal);
        Assert.Contains("ErrorAccessDenied", refused.Message, StringComparison.Ordinal);
        Assert.False(await client.HasTenantWidePermissionAsync(account));

        var wide = new FakeMicrosoft { Roles = ["Mail.Send"] };
        using var wideHttp = new HttpClient(wide);
        Assert.True(await new Microsoft365MailClient(wideHttp).HasTenantWidePermissionAsync(account));

        var unknownKey = new FakeMicrosoft { TokenError = "AADSTS700027: Client assertion contains an invalid signature." };
        using var keyHttp = new HttpClient(unknownKey);
        var signIn = await Assert.ThrowsAsync<MailDeliveryException>(() =>
            new Microsoft365MailClient(keyHttp).SendAsync(account, new Microsoft365MailMessage("a@example.com", "s", "t")));
        Assert.Contains("refused the certificate", signIn.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void The_set_up_script_grants_one_mailbox_in_exchange_and_nothing_in_entra()
    {
        var script = Microsoft365MailSetup.PowerShell("Vaulty mail", "vaulty@example.com", [1, 2, 3]);

        Assert.Contains("$Sender = 'vaulty@example.com'", script, StringComparison.Ordinal);
        Assert.Contains("$CertificateBase64 = 'AQID'", script, StringComparison.Ordinal);
        Assert.Contains("-Role 'Application Mail.Send' -CustomResourceScope $ScopeName", script, StringComparison.Ordinal);
        Assert.Contains("-RecipientRestrictionFilter", script, StringComparison.Ordinal);
        Assert.Contains("Test-ServicePrincipalAuthorization", script, StringComparison.Ordinal);
        // No Graph application permission and no admin consent: that would cover every mailbox.
        Assert.DoesNotContain("RequiredResourceAccess", script, StringComparison.Ordinal);
        Assert.DoesNotContain("AppRoleAssignment", script, StringComparison.Ordinal);
        Assert.Contains("'O''Brien'", Microsoft365MailSetup.PowerShell("Vaulty mail", "O'Brien", [1]), StringComparison.Ordinal);
    }

    [Fact]
    public void Roles_are_read_from_a_token_and_a_malformed_token_has_none()
    {
        Assert.Equal(["Mail.Send", "User.Read.All"], Microsoft365MailClient.Roles(FakeMicrosoft.Jwt(new JsonObject { ["roles"] = new JsonArray("Mail.Send", "User.Read.All") })));
        Assert.Empty(Microsoft365MailClient.Roles(FakeMicrosoft.Jwt(new JsonObject { ["sub"] = "x" })));
        Assert.Empty(Microsoft365MailClient.Roles("not-a-token"));
        Assert.Empty(Microsoft365MailClient.Roles("a.!!!.c"));
    }
}
