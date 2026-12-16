using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Security.Cryptography;

namespace Vaulty.Vault.Tests;

public sealed class VaultServerTests
{
    private const string TenantId = "11111111-2222-3333-4444-555555555555";
    private const string Key = $"tenants/{TenantId}/indexes/abc.idx";
    private static readonly string ObjectPath = $"v1/tenants/{TenantId}/protected-objects/{Guid.NewGuid():D}";

    /// <summary>The roles and what each may do, written out independently of the table in the service.</summary>
    public static readonly Dictionary<VaultRole, VaultOperation[]> Expected = new()
    {
        [VaultRole.Worker] =
        [
            VaultOperation.Put, VaultOperation.Get, VaultOperation.Head, VaultOperation.List,
            VaultOperation.CommitSnapshot, VaultOperation.Touch, VaultOperation.Extend,
        ],
        [VaultRole.Reader] = [VaultOperation.Get, VaultOperation.Head, VaultOperation.List, VaultOperation.Status],
        [VaultRole.Gc] = [VaultOperation.List, VaultOperation.Delete, VaultOperation.Shred],
        [VaultRole.Admin] =
        [
            VaultOperation.RequestRelease, VaultOperation.CancelRelease, VaultOperation.LegalHold, VaultOperation.AdmitTenant,
            VaultOperation.ProposePeer, VaultOperation.Move, VaultOperation.AlarmChannels,
        ],
        [VaultRole.Recover] = [VaultOperation.Get, VaultOperation.Head, VaultOperation.List],
        [VaultRole.Peer] = [VaultOperation.MovePeer],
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
        VaultOperation.CommitSnapshot => new HttpRequestMessage(HttpMethod.Post, $"{ObjectPath}/snapshots")
        {
            Content = JsonContent.Create(new CommitSnapshotRequest(Guid.NewGuid(), DateTimeOffset.UtcNow.AddDays(1), [Key])),
        },
        VaultOperation.Touch => new HttpRequestMessage(HttpMethod.Post, $"{ObjectPath}/touch")
        {
            Content = JsonContent.Create(new TouchRequest(DateTimeOffset.UtcNow.AddDays(1), [Key])),
        },
        VaultOperation.Extend => new HttpRequestMessage(HttpMethod.Post, $"{ObjectPath}/extend") { Content = JsonContent.Create(new ExtendRequest(60)) },
        // Locked (claimed above), so an allowed delete answers 409 and the object stays for the next role.
        VaultOperation.Delete => new HttpRequestMessage(HttpMethod.Delete, $"v1/objects/{Key}"),
        VaultOperation.RequestRelease => new HttpRequestMessage(HttpMethod.Post, "v1/releases")
        {
            Content = JsonContent.Create(new ReleaseRequest("tenant", Guid.NewGuid(), null, null)),
        },
        // Unknown release and no hold: an allowed call answers 404.
        VaultOperation.CancelRelease => new HttpRequestMessage(HttpMethod.Delete, "v1/releases/999999"),
        VaultOperation.LegalHold => new HttpRequestMessage(HttpMethod.Post, "v1/legal-holds/lift")
        {
            Content = JsonContent.Create(new LegalHoldRequest(Guid.NewGuid(), null)),
        },
        // An unreleased tenant: an allowed call is refused with 409 and shreds nothing.
        VaultOperation.Shred => new HttpRequestMessage(HttpMethod.Post, $"v1/tenants/{Guid.NewGuid():D}/shred"),
        // Admitting a tenant that is already known answers 200.
        VaultOperation.AdmitTenant => new HttpRequestMessage(HttpMethod.Post, $"v1/tenants/{TenantId}"),
        // An invalid proposal: an allowed call answers 400 and records nothing.
        VaultOperation.ProposePeer => new HttpRequestMessage(HttpMethod.Post, "v1/peers")
        {
            Content = JsonContent.Create(new PeerProposalDto("x", "http://example.com", "", "")),
        },
        // An unknown move: an allowed call answers 404.
        VaultOperation.Move => new HttpRequestMessage(HttpMethod.Delete, $"v1/moves/{new string('0', 32)}"),
        // Only a confirmed peer reaches what a move covers; every client role is refused.
        VaultOperation.MovePeer => new HttpRequestMessage(HttpMethod.Get, $"v1/moves/{new string('0', 32)}/objects"),
        // A test alarm changes nothing; with no channel it answers an empty list.
        VaultOperation.AlarmChannels => new HttpRequestMessage(HttpMethod.Post, "v1/alarm-channels/test"),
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

        using (var worker = vault.Client(vault.AddClient(VaultRole.Worker)))
        {
            Assert.Equal(HttpStatusCode.OK, (await worker.SendAsync(Request(VaultOperation.CommitSnapshot))).StatusCode);
        }

        var endpoints = Enum.GetValues<VaultOperation>();
        // A peer is never a client certificate (it comes from the console's peer list; see MoveTests).
        foreach (var role in Enum.GetValues<VaultRole>().Where(r => r != VaultRole.Peer))
        {
            using var client = vault.Client(vault.AddClient(role));
            foreach (var operation in endpoints)
            {
                using var response = await client.SendAsync(Request(operation));
                var allowed = Expected[role].Contains(operation);
                var ok = operation switch
                {
                    VaultOperation.Delete or VaultOperation.Shred => response.StatusCode == HttpStatusCode.Conflict,
                    VaultOperation.CancelRelease or VaultOperation.LegalHold or VaultOperation.Move => response.StatusCode == HttpStatusCode.NotFound,
                    VaultOperation.ProposePeer => response.StatusCode == HttpStatusCode.BadRequest,
                    _ => response.IsSuccessStatusCode,
                };
                Assert.True(allowed ? ok : response.StatusCode == HttpStatusCode.Forbidden, $"{role} {operation}: {(int)response.StatusCode}");
            }
        }
    }

    [Fact]
    public async Task Garbage_collection_deletes_only_what_the_claims_release()
    {
        var clock = new ManualClock(DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds()));
        var monotonic = new FakeMonotonicClock();
        await using var vault = await RunningVault.StartAsync(clock: clock, monotonic: monotonic);
        using var worker = vault.Client(vault.AddClient(VaultRole.Worker));
        using var gc = vault.Client(vault.AddClient(VaultRole.Gc));
        var shortKey = $"tenants/{TenantId}/packs/aa/short.pack";
        var longKey = $"tenants/{TenantId}/packs/aa/long.pack";
        await worker.PutAsync($"v1/objects/{shortKey}", new ByteArrayContent([1]));
        await worker.PutAsync($"v1/objects/{longKey}", new ByteArrayContent([2]));
        var commit = await worker.PostAsJsonAsync($"{ObjectPath}/snapshots",
            new CommitSnapshotRequest(Guid.NewGuid(), clock.GetUtcNow().AddDays(30), [shortKey, longKey]));
        Assert.Equal(HttpStatusCode.OK, commit.StatusCode);
        var touch = await worker.PostAsJsonAsync($"v1/tenants/{TenantId}/protected-objects/{Guid.NewGuid():D}/touch",
            new TouchRequest(clock.GetUtcNow().AddDays(90), [longKey]));
        Assert.Equal(HttpStatusCode.OK, touch.StatusCode);

        var head = await worker.SendAsync(new HttpRequestMessage(HttpMethod.Head, $"v1/objects/{longKey}"));
        Assert.Equal(clock.GetUtcNow().AddDays(90), DateTimeOffset.Parse(head.Headers.GetValues(VaultServer.LockedUntilHeader).Single(), System.Globalization.CultureInfo.InvariantCulture));
        Assert.Equal(HttpStatusCode.Conflict, (await gc.DeleteAsync($"v1/objects/{shortKey}")).StatusCode);

        // Real time passes: the system clock and the vault's own count move together.
        clock.Advance(TimeSpan.FromDays(31));
        monotonic.Elapsed += TimeSpan.FromDays(31);
        var deletable = (await gc.GetFromJsonAsync<DeletableDto>($"v1/deletable?prefix=tenants/{TenantId}/"))!;
        Assert.Equal([shortKey], deletable.Keys);
        Assert.Equal(HttpStatusCode.NoContent, (await gc.DeleteAsync($"v1/objects/{shortKey}")).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await gc.DeleteAsync($"v1/objects/{longKey}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await worker.GetAsync($"v1/objects/{shortKey}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await gc.DeleteAsync($"v1/objects/{shortKey}")).StatusCode);
    }

    [Fact]
    public async Task Claims_over_http_refuse_shortening_other_tenants_and_missing_keys()
    {
        await using var vault = await RunningVault.StartAsync();
        using var worker = vault.Client(vault.AddClient(VaultRole.Worker));
        await worker.PutAsync($"v1/objects/{Key}", new ByteArrayContent([1]));

        Assert.Equal(HttpStatusCode.BadRequest, (await worker.PostAsJsonAsync($"{ObjectPath}/extend", new ExtendRequest(-86400))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await worker.PostAsJsonAsync($"{ObjectPath}/extend", new ExtendRequest(0))).StatusCode);
        var otherTenant = await worker.PostAsJsonAsync($"v1/tenants/{Guid.NewGuid():D}/protected-objects/{Guid.NewGuid():D}/touch",
            new TouchRequest(DateTimeOffset.UtcNow.AddDays(1), [Key]));
        Assert.Equal(HttpStatusCode.BadRequest, otherTenant.StatusCode);
        var missingKey = $"tenants/{TenantId}/packs/00/missing.pack";
        var missing = await worker.PostAsJsonAsync($"{ObjectPath}/touch", new TouchRequest(DateTimeOffset.UtcNow.AddDays(1), [Key, missingKey]));
        Assert.Equal(HttpStatusCode.Conflict, missing.StatusCode);
        Assert.Equal([missingKey], (await missing.Content.ReadFromJsonAsync<ClaimResponse>())!.Missing);
        Assert.False((await worker.SendAsync(new HttpRequestMessage(HttpMethod.Head, $"v1/objects/{Key}"))).Headers.Contains(VaultServer.LockedUntilHeader));
    }

    [Fact]
    public async Task The_api_offers_no_way_to_a_shorter_waiting_period()
    {
        await using var vault = await RunningVault.StartAsync();
        using var admin = vault.Client(vault.AddClient(VaultRole.Admin));
        using var reader = vault.Client(vault.AddClient(VaultRole.Reader));
        var tenant = Guid.NewGuid();
        // Fields a client might try; the vault does not know them and ignores them.
        var body = $$"""
            {"kind":"tenant","tenantId":"{{tenant}}","waitDays":0,"wait":"00:00:01","effectiveAt":"2000-01-01T00:00:00Z","immediate":true}
            """;

        using var first = await admin.PostAsync("v1/releases", new StringContent(body, System.Text.Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.Created, first.StatusCode);
        var created = (await first.Content.ReadFromJsonAsync<ReleaseDto>())!;
        Assert.Equal(ReleaseService.DefaultWait, created.EffectiveAt - created.RequestedAt);

        using var again = await admin.PostAsync("v1/releases", new StringContent(body, System.Text.Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.OK, again.StatusCode);
        Assert.Equal(created.EffectiveAt, (await again.Content.ReadFromJsonAsync<ReleaseDto>())!.EffectiveAt);

        Assert.Equal(HttpStatusCode.OK, (await admin.DeleteAsync($"v1/releases/{created.Id}")).StatusCode);
        using var restarted = await admin.PostAsync("v1/releases", new StringContent(body, System.Text.Encoding.UTF8, "application/json"));
        var second = (await restarted.Content.ReadFromJsonAsync<ReleaseDto>())!;
        Assert.True(second.EffectiveAt >= created.EffectiveAt);
        Assert.Equal(ReleaseService.DefaultWait, second.EffectiveAt - second.RequestedAt);

        var status = (await reader.GetFromJsonAsync<StatusDto>("v1/status"))!;
        Assert.Equal(1, status.PendingReleases);
        Assert.Null(status.ClockSuspicion);
        var releases = (await reader.GetFromJsonAsync<List<ReleaseDto>>("v1/releases"))!;
        Assert.Equal(["cancelled", "pending"], releases.Select(r => r.Status));
    }

    [Fact]
    public async Task A_legal_hold_over_http_refuses_a_release()
    {
        await using var vault = await RunningVault.StartAsync();
        using var admin = vault.Client(vault.AddClient(VaultRole.Admin));
        var tenant = Guid.NewGuid();

        Assert.Equal(HttpStatusCode.OK, (await admin.PostAsJsonAsync("v1/legal-holds", new LegalHoldRequest(tenant, null))).StatusCode);
        var refused = await admin.PostAsJsonAsync("v1/releases", new ReleaseRequest("tenant", tenant, null, null));

        Assert.Equal(HttpStatusCode.Conflict, refused.StatusCode);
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
