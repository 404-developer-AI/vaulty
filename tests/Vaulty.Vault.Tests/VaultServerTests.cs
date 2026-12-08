using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Security.Cryptography;

namespace Vaulty.Vault.Tests;

public sealed class VaultServerTests
{
    private const string Key = "tenants/11111111-2222-3333-4444-555555555555/indexes/abc.idx";

    /// <summary>The roles and what each may do, written out independently of the table in the service.</summary>
    public static readonly Dictionary<VaultRole, VaultOperation[]> Expected = new()
    {
        [VaultRole.Worker] =
        [
            VaultOperation.Put, VaultOperation.Get, VaultOperation.Head, VaultOperation.List,
            VaultOperation.CommitSnapshot, VaultOperation.Touch, VaultOperation.Extend,
        ],
        [VaultRole.Reader] = [VaultOperation.Get, VaultOperation.Head, VaultOperation.List, VaultOperation.Status],
        [VaultRole.Gc] = [VaultOperation.List, VaultOperation.Delete],
        [VaultRole.Admin] = [VaultOperation.RequestRelease, VaultOperation.CancelRelease],
        [VaultRole.Recover] = [VaultOperation.Get, VaultOperation.Head, VaultOperation.List],
    };

    [Fact]
    public void The_permission_table_allows_exactly_the_expected_operations()
    {
        foreach (var role in Enum.GetValues<VaultRole>())
        {
            foreach (var operation in Enum.GetValues<VaultOperation>())
            {
                Assert.True(Expected[role].Contains(operation) == VaultPermissions.Allows(role, operation), $"{role} {operation}");
            }
        }
    }

    private static HttpRequestMessage Request(VaultOperation operation) => operation switch
    {
        VaultOperation.Put => new HttpRequestMessage(HttpMethod.Put, $"v1/objects/{Key}-{Guid.NewGuid():N}") { Content = new ByteArrayContent([1, 2, 3]) },
        VaultOperation.Get => new HttpRequestMessage(HttpMethod.Get, $"v1/objects/{Key}"),
        VaultOperation.Head => new HttpRequestMessage(HttpMethod.Head, $"v1/objects/{Key}"),
        VaultOperation.List => new HttpRequestMessage(HttpMethod.Get, "v1/list?prefix=tenants/"),
        VaultOperation.Status => new HttpRequestMessage(HttpMethod.Get, "v1/status"),
        _ => throw new ArgumentOutOfRangeException(nameof(operation)),
    };

    [Fact]
    public async Task Each_role_can_call_exactly_its_endpoints()
    {
        await using var vault = await RunningVault.StartAsync();
        using (var worker = vault.Client(vault.AddClient(VaultRole.Worker)))
        {
            Assert.Equal(HttpStatusCode.Created, (await worker.PutAsync($"v1/objects/{Key}", new ByteArrayContent([9, 9, 9]))).StatusCode);
        }

        VaultOperation[] endpoints = [VaultOperation.Put, VaultOperation.Get, VaultOperation.Head, VaultOperation.List, VaultOperation.Status];
        foreach (var role in Enum.GetValues<VaultRole>())
        {
            using var client = vault.Client(vault.AddClient(role));
            foreach (var operation in endpoints)
            {
                using var response = await client.SendAsync(Request(operation));
                var allowed = Expected[role].Contains(operation);
                Assert.True(allowed ? response.IsSuccessStatusCode : response.StatusCode == HttpStatusCode.Forbidden,
                    $"{role} {operation}: {(int)response.StatusCode}");
            }
        }
    }

    [Fact]
    public async Task Put_on_an_existing_key_is_refused_over_http()
    {
        await using var vault = await RunningVault.StartAsync();
        using var worker = vault.Client(vault.AddClient(VaultRole.Worker));

        Assert.Equal(HttpStatusCode.Created, (await worker.PutAsync($"v1/objects/{Key}", new ByteArrayContent([1]))).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await worker.PutAsync($"v1/objects/{Key}", new ByteArrayContent([2]))).StatusCode);
        Assert.Equal([1], await worker.GetByteArrayAsync($"v1/objects/{Key}"));
    }

    [Fact]
    public async Task Get_supports_ranges_and_reports_the_hash()
    {
        await using var vault = await RunningVault.StartAsync();
        using var worker = vault.Client(vault.AddClient(VaultRole.Worker));
        var content = Enumerable.Range(0, 1000).Select(i => (byte)i).ToArray();
        var put = new HttpRequestMessage(HttpMethod.Put, $"v1/objects/{Key}") { Content = new ByteArrayContent(content) };
        put.Headers.Add(VaultServer.Sha256Header, Convert.ToHexStringLower(SHA256.HashData(content)));
        Assert.Equal(HttpStatusCode.Created, (await worker.SendAsync(put)).StatusCode);

        var get = new HttpRequestMessage(HttpMethod.Get, $"v1/objects/{Key}");
        get.Headers.Range = new System.Net.Http.Headers.RangeHeaderValue(100, 199);
        using var response = await worker.SendAsync(get);

        Assert.Equal(HttpStatusCode.PartialContent, response.StatusCode);
        Assert.Equal(content[100..200], await response.Content.ReadAsByteArrayAsync());
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(content)), response.Headers.GetValues(VaultServer.Sha256Header).Single());
    }

    [Fact]
    public async Task A_wrong_hash_header_is_refused_over_http()
    {
        await using var vault = await RunningVault.StartAsync();
        using var worker = vault.Client(vault.AddClient(VaultRole.Worker));
        var put = new HttpRequestMessage(HttpMethod.Put, $"v1/objects/{Key}") { Content = new ByteArrayContent([1, 2, 3]) };
        put.Headers.Add(VaultServer.Sha256Header, new string('0', 64));

        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await worker.SendAsync(put)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await worker.GetAsync($"v1/objects/{Key}")).StatusCode);
    }

    [Fact]
    public async Task List_pages_through_the_keys()
    {
        await using var vault = await RunningVault.StartAsync();
        using var worker = vault.Client(vault.AddClient(VaultRole.Worker));
        foreach (var i in Enumerable.Range(0, 5))
        {
            await worker.PutAsync($"v1/objects/tenants/t/k{i}", new ByteArrayContent([1]));
        }

        var first = (await worker.GetFromJsonAsync<ListDto>("v1/list?prefix=tenants/t/&limit=3"))!;
        var second = (await worker.GetFromJsonAsync<ListDto>($"v1/list?prefix=tenants/t/&limit=3&after={first.Next}"))!;

        Assert.Equal(["tenants/t/k0", "tenants/t/k1", "tenants/t/k2"], first.Items.Select(i => i.Key));
        Assert.Equal(["tenants/t/k3", "tenants/t/k4"], second.Items.Select(i => i.Key));
        Assert.Null(second.Next);
    }

    [Fact]
    public async Task An_unknown_certificate_is_refused_and_logged()
    {
        await using var vault = await RunningVault.StartAsync();
        using var stranger = vault.Client(TestCertificates.Client("stranger"));

        using var response = await stranger.GetAsync($"v1/objects/{Key}");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains(vault.Logs.Messages, m => m.Contains("unknown client certificate", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_revoked_certificate_is_refused_and_logged()
    {
        await using var vault = await RunningVault.StartAsync();
        var certificate = vault.AddClient(VaultRole.Worker);
        using (var before = vault.Client(certificate))
        {
            Assert.Equal(HttpStatusCode.OK, (await before.GetAsync("v1/list")).StatusCode);
        }

        Assert.True(vault.Metadata.RevokeClient(CertificateThumbprint.Of(certificate), DateTimeOffset.UtcNow));
        using var after = vault.Client(certificate);
        using var response = await after.GetAsync("v1/list");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains(vault.Logs.Messages, m => m.Contains("revoked client certificate", StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_expired_certificate_is_refused_even_when_trusted()
    {
        await using var vault = await RunningVault.StartAsync();
        var expired = TestCertificates.Client("expired", DateTimeOffset.UtcNow.AddDays(-10), DateTimeOffset.UtcNow.AddDays(-1));
        vault.Metadata.AddClient(new VaultClient(CertificateThumbprint.Of(expired), VaultRole.Worker, "expired", DateTimeOffset.UtcNow, null));
        using var client = vault.Client(expired);

        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("v1/list")).StatusCode);
        Assert.Contains(vault.Logs.Messages, m => m.Contains("outside its validity", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_connection_without_a_client_certificate_gets_nothing()
    {
        await using var vault = await RunningVault.StartAsync();
        using var anonymous = vault.Client(null);

        var outcome = await Record.ExceptionAsync(async () =>
        {
            using var response = await anonymous.GetAsync("v1/list");
            Assert.False(response.IsSuccessStatusCode);
        });

        // Either the TLS handshake fails or the request is refused; it never gets data.
        Assert.True(outcome is null or HttpRequestException, outcome?.ToString());
    }

    [Fact]
    public async Task The_health_port_answers_only_the_health_check()
    {
        await using var vault = await RunningVault.StartAsync();
        using var http = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{vault.HealthPort}/") };

        Assert.Equal("ok", await http.GetStringAsync("healthz"));
        Assert.Equal(HttpStatusCode.NotFound, (await http.GetAsync("v1/list")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await http.GetAsync("v1/status")).StatusCode);
    }

    [Fact]
    public async Task Status_reports_counts_and_sealing()
    {
        await using var vault = await RunningVault.StartAsync();
        using (var worker = vault.Client(vault.AddClient(VaultRole.Worker)))
        {
            await worker.PutAsync($"v1/objects/{Key}", new ByteArrayContent(new byte[100]));
        }
        using var reader = vault.Client(vault.AddClient(VaultRole.Reader));

        var status = (await reader.GetFromJsonAsync<StatusDto>("v1/status"))!;

        Assert.Equal(1, status.Objects);
        Assert.Equal(100, status.Bytes);
        Assert.False(status.Sealing);
        Assert.True(status.TotalBytes > 0);
    }
}
