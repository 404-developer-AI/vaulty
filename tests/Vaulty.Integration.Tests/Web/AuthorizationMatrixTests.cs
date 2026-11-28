using System.Net;
using System.Reflection;
using Dapper;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Vaulty.Core.Security;
using Vaulty.Infrastructure.Access;
using Vaulty.Infrastructure.Web;
using Vaulty.Integration.Tests.Database;

namespace Vaulty.Integration.Tests.Web;

public sealed class AuthorizationMatrixTests(WebAppFixture app) : IClassFixture<WebAppFixture>
{
    /// <summary>Every page of the web app and the policy it must carry. A new page fails this test until it is listed.</summary>
    private static readonly Dictionary<string, string?> ExpectedPages = new(StringComparer.Ordinal)
    {
        ["/account/login"] = "anonymous",
        ["/account/login/second-factor"] = "anonymous",
        ["/setup"] = "anonymous",
        ["/error"] = "anonymous",      // the exception handler re-executes here, also for visitors who are not signed in
        ["/account/mfa-setup"] = VaultyPolicies.SignedIn,
        ["/account/recovery-codes"] = VaultyPolicies.SignedIn,
        ["/access-denied"] = VaultyPolicies.SignedIn,
        ["/account/confirm"] = null,   // signed in with a second factor (fallback policy)
        ["/account/microsoft"] = null,
        ["/settings/sign-in"] = VaultyPolicies.Permission(Permissions.SignInManage),
        ["/settings/roles"] = VaultyPolicies.Permission(Permissions.RolesManage),
        ["/settings/groups"] = VaultyPolicies.Permission(Permissions.GroupsManage),
        ["/settings/dashboards"] = VaultyPolicies.Permission(Permissions.DashboardsManage),
        ["/settings/dashboards/{Id:guid}"] = VaultyPolicies.Permission(Permissions.DashboardsManage),
        ["/settings/columns"] = VaultyPolicies.Permission(Permissions.ColumnsManage),
        ["/"] = null,
        ["/settings/users"] = VaultyPolicies.Permission(Permissions.UsersManage),
        ["/settings/audit"] = VaultyPolicies.Permission(Permissions.AuditView),
        ["/settings/storage"] = VaultyPolicies.Permission(Permissions.StorageManage),
        ["/settings/platform"] = VaultyPolicies.Permission(Permissions.SettingsManage),
        ["/settings/microsoft"] = VaultyPolicies.Permission(Permissions.SettingsManage),
        ["/connect/microsoft/expired"] = null,
        ["/settings/webhooks"] = VaultyPolicies.Permission(Permissions.SettingsManage),
        ["/jobs"] = VaultyPolicies.Permission(Permissions.JobsView),
        ["/backup-data"] = VaultyPolicies.Permission(Permissions.CustomersView),
        ["/backup-data/{TenantId:guid}"] = VaultyPolicies.Permission(Permissions.CustomersView),
        ["/customers"] = VaultyPolicies.Permission(Permissions.CustomersView),
        ["/customers/{CustomerId:guid}"] = VaultyPolicies.Permission(Permissions.CustomersView),
        ["/customers/{CustomerId:guid}/connect"] = VaultyPolicies.Permission(Permissions.TenantsConnect),
        ["/customers/{CustomerId:guid}/report"] = VaultyPolicies.Permission(Permissions.CustomersView),
        ["/tenants/{TenantId:guid}"] = VaultyPolicies.Permission(Permissions.CustomersView),
        ["/search"] = VaultyPolicies.Permission(Permissions.SnapshotsBrowse),
        ["/objects/{ObjectId:guid}"] = VaultyPolicies.Permission(Permissions.SnapshotsBrowse),
        ["/objects/{ObjectId:guid}/snapshots/{SnapshotId:guid}"] = VaultyPolicies.Permission(Permissions.SnapshotsBrowse),
        ["/restores/{RestoreId:guid}"] = VaultyPolicies.Permission(Permissions.SnapshotsBrowse),
    };

    private static string Concrete(string route) => route.Replace("{CustomerId:guid}", Guid.NewGuid().ToString()).Replace("{TenantId:guid}", Guid.NewGuid().ToString())
        .Replace("{ObjectId:guid}", Guid.NewGuid().ToString()).Replace("{SnapshotId:guid}", Guid.NewGuid().ToString()).Replace("{RestoreId:guid}", Guid.NewGuid().ToString())
        .Replace("{Id:guid}", Guid.NewGuid().ToString());

    [Fact]
    public void Every_page_declares_exactly_the_expected_authorization()
    {
        var pages = typeof(Vaulty.Web.WebMarker).Assembly.GetTypes()
            .SelectMany(t => t.GetCustomAttributes<RouteAttribute>().Select(r => (Route: r.Template, Type: t)))
            .ToList();
        Assert.Equal(ExpectedPages.Keys.Order(StringComparer.Ordinal), pages.Select(p => p.Route).Order(StringComparer.Ordinal));
        foreach (var (route, type) in pages)
        {
            var anonymous = type.GetCustomAttribute<AllowAnonymousAttribute>() is not null;
            var authorize = type.GetCustomAttributes<AuthorizeAttribute>().ToList();
            var expected = ExpectedPages[route];
            if (expected == "anonymous")
            {
                Assert.True(anonymous, $"{route} must allow anonymous access");
                continue;
            }
            Assert.False(anonymous, $"{route} must not allow anonymous access");
            Assert.True(authorize.Count > 0, $"{route} has no [Authorize]");
            Assert.Equal(expected, authorize.Single().Policy);
        }
    }

    [Fact]
    public void State_carried_from_prerendering_to_the_circuit_survives_serialization()
    {
        // A value that does not deserialize would end the circuit as soon as the page becomes interactive.
        var data = new Vaulty.Web.Components.Pages.Settings.Users.PageData(
            [new(Guid.NewGuid(), "admin@contoso.example", "Admin", true, null),
             new(Guid.NewGuid(), "tech@contoso.example", "Tech", false, null, "tech@contoso.example", true)],
            [new(Guid.NewGuid(), "Organization admin", true, ["users.manage", "roles.manage"])],
            [new(Guid.NewGuid(), Guid.NewGuid(), "Organization admin", null, null)], true, true, true, false);
        var options = new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web);
        var back = System.Text.Json.JsonSerializer.Deserialize<Vaulty.Web.Components.Pages.Settings.Users.PageData>(
            System.Text.Json.JsonSerializer.Serialize(data, options), options)!;
        Assert.Equal(data.Users, back.Users);
        Assert.Equal(data.Roles.Single().Permissions, back.Roles.Single().Permissions);
        Assert.Equal(data.Assignments, back.Assignments);
        Assert.True(back.CanManageRoles);
        Assert.True(back.Users[1].Linked && back.Users[1].MicrosoftHandlesSecondFactor);
        Assert.True(back.MicrosoftReady);
    }

    [PostgresFact]
    public void Every_endpoint_of_the_web_app_declares_its_authorization()
    {
        var endpoints = app.Factory.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>().ToList();
        Assert.NotEmpty(endpoints);
        var anonymous = new[] { "/account/login", "/account/login/second-factor", "/account/passkey/request-options", "/account/passkey/login",
            "/setup", "/error", "/healthz",
            // Microsoft redirects here without Vaulty's SameSite=Strict cookie; the one-time state identifies the user.
            "/connect/microsoft/callback",
            // Sign-in with Microsoft: starting it needs no session; the callback and the page that finishes it are bound to
            // the browser by a cookie and to a one-time state and ticket.
            "/account/microsoft/start", "/account/microsoft/callback", "/account/microsoft/finish" };
        foreach (var endpoint in endpoints)
        {
            var route = "/" + endpoint.RoutePattern.RawText?.TrimStart('/');
            // Stylesheets and scripts must reach visitors who are not signed in, or the sign-in page is unstyled.
            if (route.EndsWith(".css", StringComparison.Ordinal) || route.EndsWith(".js", StringComparison.Ordinal))
                Assert.True(endpoint.Metadata.GetMetadata<IAllowAnonymous>() is not null, $"{route} must allow anonymous access");
            if (endpoint.Metadata.GetMetadata<IAllowAnonymous>() is not null)
            {
                // Static assets and framework endpoints are anonymous by design; application endpoints only when listed.
                if (route.StartsWith("/_", StringComparison.Ordinal) || route.Contains('.', StringComparison.Ordinal) ||
                    route.StartsWith("/{", StringComparison.Ordinal)) continue;
                Assert.Contains(route, anonymous);
            }
        }
    }

    [PostgresFact]
    public async Task The_Microsoft_callback_refuses_an_unknown_state_and_continues_with_a_same_site_navigation()
    {
        var response = await app.Client().GetAsync("/connect/microsoft/callback?state=forged&code=stolen");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var html = await response.Content.ReadAsStringAsync();
        // Not a redirect: a navigation the page itself starts carries the Strict session cookie to the next page.
        Assert.Contains("http-equiv=\"refresh\" content=\"0;url=/connect/microsoft/expired\"", html, StringComparison.Ordinal);
        Assert.Contains("name=\"referrer\" content=\"no-referrer\"", html, StringComparison.Ordinal);
        Assert.DoesNotContain("stolen", html, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Redirect, (await app.Client().GetAsync("/settings/microsoft/certificate.cer")).StatusCode);
    }

    [PostgresFact]
    public async Task The_sign_in_page_and_its_stylesheets_reach_a_visitor_who_is_not_signed_in()
    {
        var anonymous = app.Client();
        var login = await anonymous.GetAsync("/account/login");
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        var html = await login.Content.ReadAsStringAsync();
        var stylesheets = System.Text.RegularExpressions.Regex.Matches(html, """href="([^"]+\.css)" """.TrimEnd()).Select(m => m.Groups[1].Value).Distinct().ToList();
        Assert.NotEmpty(stylesheets);
        foreach (var href in stylesheets)
        {
            var css = await anonymous.GetAsync(href.StartsWith('/') ? href : "/" + href);
            Assert.True(css.StatusCode == HttpStatusCode.OK, $"{href}: {css.StatusCode}");
            Assert.Equal("text/css", css.Content.Headers.ContentType?.MediaType);
        }
    }

    [PostgresFact]
    public async Task The_app_manifest_and_its_icons_reach_a_visitor_who_is_not_signed_in()
    {
        var anonymous = app.Client();
        var html = await (await anonymous.GetAsync("/account/login")).Content.ReadAsStringAsync();
        Assert.Matches("""<link rel="manifest" href="manifest.webmanifest"\s*/?>""", html);
        Assert.Matches("""<link rel="apple-touch-icon" href="icons/apple-touch-icon.png"\s*/?>""", html);

        var manifest = await anonymous.GetAsync("/manifest.webmanifest");
        Assert.Equal(HttpStatusCode.OK, manifest.StatusCode);
        Assert.Equal("application/manifest+json", manifest.Content.Headers.ContentType?.MediaType);
        using var json = System.Text.Json.JsonDocument.Parse(await manifest.Content.ReadAsStringAsync());
        Assert.Equal("Vaulty", json.RootElement.GetProperty("name").GetString());
        var icons = json.RootElement.GetProperty("icons").EnumerateArray()
            .Select(i => (Src: i.GetProperty("src").GetString()!, Sizes: i.GetProperty("sizes").GetString()!, Purpose: i.GetProperty("purpose").GetString()!))
            .ToList();
        foreach (var size in new[] { "192x192", "512x512" })
        {
            Assert.Contains(icons, i => i.Sizes == size && i.Purpose == "any");
            Assert.Contains(icons, i => i.Sizes == size && i.Purpose == "maskable");
        }

        foreach (var src in icons.Select(i => i.Src).Append("/icons/apple-touch-icon.png").Append("/icons/favicon-32.png"))
        {
            var icon = await anonymous.GetAsync(src);
            Assert.True(icon.StatusCode == HttpStatusCode.OK, $"{src}: {icon.StatusCode}");
            Assert.Equal("image/png", icon.Content.Headers.ContentType?.MediaType);
            var bytes = await icon.Content.ReadAsByteArrayAsync();
            Assert.True(bytes.Length > 8 && bytes[1] == (byte)'P' && bytes[2] == (byte)'N' && bytes[3] == (byte)'G', $"{src} is not a PNG");
        }
    }

    [PostgresFact]
    public async Task A_user_without_a_permission_cannot_open_its_page_and_anonymous_users_are_sent_to_sign_in()
    {
        var anonymous = app.Client();
        foreach (var route in ExpectedPages.Where(p => p.Value != "anonymous").Select(p => Concrete(p.Key)))
        {
            var response = await anonymous.GetAsync(route);
            Assert.True(response.StatusCode == HttpStatusCode.Redirect, $"{route}: {response.StatusCode}");
            Assert.StartsWith("/account/login", response.Headers.Location?.AbsolutePath ?? response.Headers.Location?.OriginalString,
                StringComparison.Ordinal);
        }

        // Signed in, with a second factor, but without any role: the permission pages are refused.
        var (client, _) = await SignedInUserWithoutRolesAsync();
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/")).StatusCode);
        foreach (var route in ExpectedPages.Where(p => p.Value?.StartsWith(VaultyPolicies.PermissionPrefix, StringComparison.Ordinal) == true))
        {
            var response = await client.GetAsync(Concrete(route.Key));
            Assert.NotEqual(HttpStatusCode.OK, response.StatusCode);
        }
        // Previews follow the same permission.
        Assert.NotEqual(HttpStatusCode.OK, (await client.GetAsync($"/preview/{Guid.NewGuid()}/{Guid.NewGuid()}/{Guid.NewGuid()}")).StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await anonymous.GetAsync($"/preview/{Guid.NewGuid()}/{Guid.NewGuid()}/{Guid.NewGuid()}")).StatusCode);
        // Export downloads need the export permission.
        Assert.NotEqual(HttpStatusCode.OK, (await client.GetAsync($"/exports/{Guid.NewGuid()}/download?t=x")).StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await anonymous.GetAsync($"/exports/{Guid.NewGuid()}/download?t=x")).StatusCode);
    }

    [PostgresFact]
    public async Task A_user_without_a_second_factor_cannot_receive_a_restore_role()
    {
        var (_, organizationId, adminId, userId) = await SeedOrganizationWithUserAsync(withMfa: false);
        using var scope = app.Factory.Services.CreateScope();
        var access = scope.ServiceProvider.GetRequiredService<AccessService>();
        // An administrator with every permission and every customer, as the Organization admin role gives.
        var admin = new UserAccess(adminId, organizationId, true, Permissions.All.ToDictionary(p => p.Key, _ => (HashSet<Guid>?)null));
        var roles = await scope.ServiceProvider.GetRequiredService<UserDirectory>().RolesAsync(organizationId);

        foreach (var role in roles.Where(r => Permissions.AnyRequiresMfa(r.Permissions)))
        {
            var error = await Assert.ThrowsAsync<AccessException>(() => access.AssignRoleAsync(admin, userId, role.Id));
            Assert.Contains("passkey or an authenticator app", error.Message, StringComparison.Ordinal);
        }
        var readOnly = roles.Single(r => r.Name == BuiltInRoles.ReadOnly);
        await access.AssignRoleAsync(admin, userId, readOnly.Id);
        var effective = await access.GetAccessAsync(organizationId, userId);
        Assert.True(effective.Allows(Permissions.CustomersView));
        Assert.False(effective.Allows(Permissions.RestoreInPlace));
    }

    [PostgresFact]
    public async Task Mfa_permissions_are_not_effective_without_a_second_factor_even_if_a_role_holds_them()
    {
        var (_, organizationId, _, userId) = await SeedOrganizationWithUserAsync(withMfa: false);
        await using (var owner = new NpgsqlConnection(app.Database.Migrator))
        {
            // Simulate a role given before the factor was removed.
            await owner.ExecuteAsync(
                """
                INSERT INTO vaulty.role_assignments (id, organization_id, user_id, role_id)
                SELECT gen_random_uuid(), @organizationId, @userId, id FROM vaulty.roles WHERE organization_id = @organizationId AND name = 'Restore operator'
                """, new { organizationId, userId });
        }
        using var scope = app.Factory.Services.CreateScope();
        var effective = await scope.ServiceProvider.GetRequiredService<AccessService>().GetAccessAsync(organizationId, userId);
        Assert.False(effective.Allows(Permissions.RestoreInPlace));
        Assert.True(effective.Allows(Permissions.CustomersView));
    }

    [PostgresFact]
    public async Task Pages_carry_security_headers_with_a_nonce()
    {
        var response = await app.Client().GetAsync("/account/login");
        var csp = Assert.Single(response.Headers.GetValues("Content-Security-Policy"));
        Assert.Contains("script-src 'self' 'nonce-", csp, StringComparison.Ordinal);
        Assert.Contains("frame-ancestors 'none'", csp, StringComparison.Ordinal);
        // The sign-in form posts to Vaulty, which redirects to Microsoft; browsers check that redirect against form-action.
        Assert.Contains("form-action 'self' https://login.microsoftonline.com;", csp, StringComparison.Ordinal);
        // Every script element needs the nonce, or the browser refuses it (an inline import map included).
        var html = await response.Content.ReadAsStringAsync();
        var scripts = System.Text.RegularExpressions.Regex.Matches(html, "<script[^>]*>");
        Assert.NotEmpty(scripts);
        Assert.All(scripts, s => Assert.Contains("nonce=", s.Value, StringComparison.Ordinal));
        Assert.Equal("DENY", response.Headers.GetValues("X-Frame-Options").Single());
        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Contains("max-age", response.Headers.GetValues("Strict-Transport-Security").Single(), StringComparison.Ordinal);
    }

    [PostgresFact]
    public async Task A_sign_in_with_an_authenticator_code_counts_as_confirmation_for_thirty_minutes()
    {
        var (_, _, _, userId) = await SeedOrganizationWithUserAsync(withMfa: true, password: "member password long");
        var client = app.Client();
        var login = await (await client.GetAsync("/account/login")).Content.ReadAsStringAsync();
        var first = await client.PostFormAsync("/account/login", Html.FormTokenOf(login), ("username", $"member-{userId:N}@contoso.example"),
            ("password", "member password long"));
        var second = await (await client.GetAsync(first.Headers.Location)).Content.ReadAsStringAsync();
        var done = await client.PostFormAsync("/account/login/second-factor", Html.FormTokenOf(second), ("code", Totp.Code(MemberKey)));

        var session = Session.StartedBy(app.Factory, done);
        Assert.True(VaultyWebSetup.HasFreshStepUp(session, TimeProvider.System));
        var later = new Microsoft.Extensions.Time.Testing.FakeTimeProvider(DateTimeOffset.UtcNow.AddMinutes(31));
        Assert.False(VaultyWebSetup.HasFreshStepUp(session, later));
    }

    private async Task<(HttpClient Client, Guid UserId)> SignedInUserWithoutRolesAsync()
    {
        var (_, _, _, userId) = await SeedOrganizationWithUserAsync(withMfa: true, password: "member password long");
        var client = app.Client();
        var login = await (await client.GetAsync("/account/login")).Content.ReadAsStringAsync();
        var first = await client.PostFormAsync("/account/login", Html.FormTokenOf(login), ("username", $"member-{userId:N}@contoso.example"),
            ("password", "member password long"));
        var second = await (await client.GetAsync(first.Headers.Location)).Content.ReadAsStringAsync();
        var done = await client.PostFormAsync("/account/login/second-factor", Html.FormTokenOf(second), ("code", Totp.Code(MemberKey)));
        Assert.Equal(HttpStatusCode.Redirect, done.StatusCode);
        return (client, userId);
    }

    private const string MemberKey = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

    /// <summary>An organization with built-in roles, an admin, and a member (optionally with an authenticator app).</summary>
    private async Task<(Guid Customer, Guid OrganizationId, Guid AdminId, Guid UserId)> SeedOrganizationWithUserAsync(bool withMfa,
        string password = "member password long")
    {
        using var scope = app.Factory.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<Microsoft.AspNetCore.Identity.UserManager<Vaulty.Core.Domain.User>>();
        var adminId = Guid.NewGuid();
        var organizationId = await scope.ServiceProvider.GetRequiredService<OrganizationSetup>().CreateOrganizationAsync("Matrix " + adminId, adminId);
        var userId = Guid.NewGuid();
        foreach (var (id, name) in new[] { (adminId, $"admin-{adminId:N}@contoso.example"), (userId, $"member-{userId:N}@contoso.example") })
        {
            var user = new Vaulty.Core.Domain.User
            {
                Id = id, OrganizationId = organizationId, UserName = name, NormalizedUserName = users.NormalizeName(name), Email = name,
                NormalizedEmail = users.NormalizeEmail(name),
            };
            if (id == userId && withMfa)
            {
                user.AuthenticatorKey = MemberKey;
                user.TwoFactorEnabled = true;
            }
            Assert.True((await users.CreateAsync(user, password)).Succeeded);
        }
        return (Guid.Empty, organizationId, adminId, userId);
    }
}

public sealed class ApiTests(WebAppFixture app) : IClassFixture<WebAppFixture>
{
    [PostgresFact]
    public async Task The_api_answers_health_checks_and_refuses_anonymous_calls()
    {
        using var api = new WebApplicationFactory<Vaulty.Api.ApiMarker>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Development");
            b.UseSetting("Vaulty:Database:ConnectionString", app.Database.Api);
            b.UseSetting("Vaulty:HostId", "test-host");
        });
        var client = api.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/v1/healthz")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/v1/healthz/ready")).StatusCode);
        // The test server has no loopback peer address: like any remote caller, it gets nothing from /metrics.
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/metrics")).StatusCode);
        using (var forwarded = new HttpRequestMessage(HttpMethod.Get, "/metrics"))
        {
            forwarded.Headers.Add("X-Forwarded-For", "203.0.113.7");
            Assert.Equal(HttpStatusCode.NotFound, (await client.SendAsync(forwarded)).StatusCode);
        }
        var openApi = await client.GetAsync("/api/v1/openapi.json");
        Assert.Equal(HttpStatusCode.OK, openApi.StatusCode);
        Assert.Contains("Vaulty API", await openApi.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/v1/me")).StatusCode);

        // Every API endpoint is either explicitly anonymous (health, OpenAPI) or requires authorization.
        foreach (var endpoint in api.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>())
        {
            var route = "/" + endpoint.RoutePattern.RawText?.TrimStart('/');
            var anonymous = endpoint.Metadata.GetMetadata<IAllowAnonymous>() is not null;
            // /metrics answers only on the loopback interface and never through the reverse proxy (checked below).
            if (anonymous) Assert.Contains(route, new[] { "/api/v1/healthz", "/api/v1/healthz/ready", "/api/v1/openapi.json", "/metrics" });
            else Assert.NotEmpty(endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>());
        }
    }
}
