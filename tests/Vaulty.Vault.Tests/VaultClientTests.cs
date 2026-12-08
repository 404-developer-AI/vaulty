using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Vaulty.Core.Abstractions;

namespace Vaulty.Vault.Tests;

/// <summary>Pairing, the adapter's object semantics, claims from the write path, and the per-role connection test.</summary>
public sealed class VaultClientTests
{
    private static Dictionary<string, X509Certificate2> NewCertificates() =>
        VaultRoleNames.All.ToDictionary(r => r, r => VaultClientCertificates.Create(r, "test-host", DateTimeOffset.UtcNow));

    private static Uri Address(RunningVault vault) => new($"https://127.0.0.1:{vault.Options.Port}/");

    [Fact]
    public async Task Pairing_with_the_code_from_the_console_trusts_one_certificate_per_role_once()
    {
        await using var vault = await RunningVault.StartAsync();
        var (code, _) = PairingService.Open(vault.Metadata, DateTimeOffset.UtcNow);
        var certificates = NewCertificates();

        var paired = await VaultPairing.PairAsync(Address(vault), code.ToLowerInvariant().Replace("-", " ", StringComparison.Ordinal), certificates);

        Assert.Equal(CertificateThumbprint.Of(vault.ServerCertificate), paired.ServerThumbprint);
        var clients = vault.Metadata.ListClients();
        Assert.Equal(5, clients.Count);
        foreach (var (role, certificate) in certificates)
        {
            var client = Assert.Single(clients, c => c.Thumbprint == CertificateThumbprint.Of(certificate));
            Assert.Equal(role, VaultPermissions.Name(client.Role));
        }
        Assert.Null(vault.Metadata.CurrentPairing());
        Assert.Contains(vault.Metadata.Events(10), e => e.Kind == "paired" && e.Alarm);

        // The code works once.
        var again = await Assert.ThrowsAsync<PairingException>(() => VaultPairing.PairAsync(Address(vault), code, NewCertificates()));
        Assert.Contains("wrong or has expired", again.Message, StringComparison.Ordinal);
        Assert.Equal(5, vault.Metadata.ListClients().Count);

        // And every paired role can do its work, and nothing more.
        foreach (var role in VaultRoleNames.All)
        {
            using var http = new VaultConnection(Address(vault), paired.ServerThumbprint, certificates[role]).CreateHttpClient();
            var checks = await new VaultApi(http).ProbeAsync(role);
            Assert.All(checks, c => Assert.True(c.Passed, $"{role}: {c.Check}: {c.Detail}"));
        }
    }

    [Fact]
    public async Task A_wrong_or_expired_code_pairs_nothing_and_five_wrong_tries_close_the_code()
    {
        var clock = new ManualClock(DateTimeOffset.UtcNow);
        var monotonic = new FakeMonotonicClock();
        await using var vault = await RunningVault.StartAsync(clock: clock, monotonic: monotonic);
        var (code, _) = PairingService.Open(vault.Metadata, clock.GetUtcNow());
        var wrong = PairingProtocol.NewCode();

        for (var i = 0; i < PairingProtocol.MaxAttempts; i++)
        {
            await Assert.ThrowsAsync<PairingException>(() => VaultPairing.PairAsync(Address(vault), wrong, NewCertificates()));
            Assert.Empty(vault.Metadata.ListClients());
        }
        // Closed after the fifth wrong try: now even the right code is refused.
        Assert.Null(vault.Metadata.CurrentPairing());
        await Assert.ThrowsAsync<PairingException>(() => VaultPairing.PairAsync(Address(vault), code, NewCertificates()));
        Assert.Contains(vault.Metadata.Events(20), e => e.Kind == "pairing-refused");

        // A new code that is not used within its lifetime expires.
        var (late, _) = PairingService.Open(vault.Metadata, clock.GetUtcNow());
        clock.Advance(PairingProtocol.CodeLifetime + TimeSpan.FromSeconds(1));
        monotonic.Elapsed += PairingProtocol.CodeLifetime + TimeSpan.FromSeconds(1);
        await Assert.ThrowsAsync<PairingException>(() => VaultPairing.PairAsync(Address(vault), late, NewCertificates()));
        Assert.Empty(vault.Metadata.ListClients());
        Assert.Null(vault.Metadata.CurrentPairing());

        // A malformed code never leaves Vaulty.
        await Assert.ThrowsAsync<PairingException>(() => VaultPairing.PairAsync(Address(vault), "1234", NewCertificates()));
    }

    [Fact]
    public async Task The_proof_is_bound_to_the_vault_certificate_so_a_party_in_between_cannot_relay_it()
    {
        await using var vault = await RunningVault.StartAsync();
        var (code, _) = PairingService.Open(vault.Metadata, DateTimeOffset.UtcNow);
        var key = PairingProtocol.DeriveKey(PairingProtocol.Normalize(code)!);
        var offered = NewCertificates().Select(c => new PairCertificate(c.Key, Convert.ToBase64String(c.Value.RawData))).ToList();
        var nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        // Vaulty connected to someone else's certificate and computed its proof over that one; relayed to the real vault it fails.
        var otherThumbprint = Convert.ToHexStringLower(SHA256.HashData("another certificate"u8));
        var relayed = new PairRequest(nonce, offered, Convert.ToBase64String(PairingProtocol.RequestMac(key, otherThumbprint, nonce, offered)));

        var (outcome, response) = vault.Service<PairingService>().Pair(relayed, vault.ServerCertificate, "test");

        Assert.Equal(PairOutcome.Refused, outcome);
        Assert.Null(response);
        Assert.Empty(vault.Metadata.ListClients());

        // The same request over the real certificate is accepted (the code was right all along).
        var direct = relayed with { Mac = Convert.ToBase64String(PairingProtocol.RequestMac(key, CertificateThumbprint.Of(vault.ServerCertificate), nonce, offered)) };
        Assert.Equal(PairOutcome.Paired, vault.Service<PairingService>().Pair(direct, vault.ServerCertificate, "test").Outcome);
    }

    [Fact]
    public async Task Pairing_is_the_only_endpoint_an_unknown_certificate_reaches()
    {
        await using var vault = await RunningVault.StartAsync();
        using var stranger = vault.Client(TestCertificates.Client("stranger"));
        Assert.Equal(HttpStatusCode.OK, (await stranger.GetAsync("v1/pair")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await stranger.GetAsync("v1/status")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await stranger.GetAsync("v1/pair/../status")).StatusCode);
        // No pairing open: a post is refused like a wrong code.
        var post = await stranger.PostAsync("v1/pair", new StringContent("""{"nonce":"","certificates":[],"mac":""}""", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.Forbidden, post.StatusCode);
    }

    [Fact]
    public async Task The_adapter_writes_once_replaces_only_pointers_and_maps_refusals()
    {
        await using var vault = await RunningVault.StartAsync();
        using var worker = new VaultObjectStore(vault.Connection(vault.AddClient(VaultRole.Worker)));
        using var gc = new VaultObjectStore(vault.Connection(vault.AddClient(VaultRole.Gc)));
        var tenant = Guid.NewGuid();
        var pack = $"tenants/{tenant:D}/packs/ab/{new string('a', 64)}.pack";
        var bytes = RandomNumberGenerator.GetBytes(70_000);

        var stored = await worker.PutAsync(pack, new MemoryStream(bytes), new ObjectPutOptions(DateTimeOffset.UtcNow.AddDays(30), ExpectedSha256: SHA256.HashData(bytes)));
        Assert.Equal(bytes.Length, stored.Size);
        await Assert.ThrowsAsync<ObjectAlreadyExistsException>(() => worker.PutAsync(pack, new MemoryStream(bytes), new ObjectPutOptions(null)));
        await Assert.ThrowsAsync<ObjectIntegrityException>(() =>
            worker.PutAsync($"tenants/{tenant:D}/indexes/x.idx", new MemoryStream(bytes), new ObjectPutOptions(null, ExpectedSha256: new byte[32])));

        await using (var whole = await worker.GetAsync(pack))
        {
            using var copy = new MemoryStream();
            await whole.CopyToAsync(copy);
            Assert.Equal(bytes, copy.ToArray());
        }
        await using (var part = await worker.GetAsync(pack, new ByteRange(1000, 500)))
        {
            using var copy = new MemoryStream();
            await part.CopyToAsync(copy);
            Assert.Equal(bytes.AsSpan(1000, 500).ToArray(), copy.ToArray());
        }
        await Assert.ThrowsAsync<ObjectNotFoundException>(() => worker.GetAsync($"tenants/{tenant:D}/packs/zz/none.pack"));
        Assert.Null(await worker.HeadAsync($"tenants/{tenant:D}/packs/zz/none.pack"));

        // The pointer is the one object a writer may replace.
        var latest = $"tenants/{tenant:D}/snapshots/{Guid.NewGuid():D}/LATEST";
        await worker.PutAsync(latest, new MemoryStream("one"u8.ToArray()), ObjectPutOptions.Mutable);
        await worker.PutAsync(latest, new MemoryStream("two"u8.ToArray()), ObjectPutOptions.Mutable);
        await using (var pointer = await worker.GetAsync(latest))
        {
            Assert.Equal("two", await new StreamReader(pointer).ReadToEndAsync());
        }
        using var raw = vault.Client(vault.AddClient(VaultRole.Worker));
        var replaceOther = new HttpRequestMessage(HttpMethod.Put, $"v1/objects/{pack}") { Content = new ByteArrayContent([1]) };
        replaceOther.Headers.Add(VaultObjectStore.ReplaceHeader, "pointer");
        Assert.Equal(HttpStatusCode.BadRequest, (await raw.SendAsync(replaceOther)).StatusCode);
        var tooLarge = new HttpRequestMessage(HttpMethod.Put, $"v1/objects/{latest}") { Content = new ByteArrayContent(new byte[ObjectKeys.MaxPointerBytes + 1]) };
        tooLarge.Headers.Add(VaultObjectStore.ReplaceHeader, "pointer");
        Assert.Equal(HttpStatusCode.BadRequest, (await raw.SendAsync(tooLarge)).StatusCode);

        // Claims: a missing object fails the whole claim; a complete one locks every object; the lock maps to ObjectLockedException.
        var objectId = Guid.NewGuid();
        var root = $"tenants/{tenant:D}/snapshots/{objectId:D}/{Guid.NewGuid():D}.snap";
        await worker.PutAsync(root, new MemoryStream([1, 2, 3]), new ObjectPutOptions(null));
        var missing = await Assert.ThrowsAsync<ObjectStoreException>(() =>
            worker.ClaimSnapshotAsync(tenant, objectId, Guid.NewGuid(), DateTimeOffset.UtcNow.AddDays(30), [root, pack, $"tenants/{tenant:D}/manifests/no.man"]));
        Assert.Contains("does not hold 1 object", missing.Message, StringComparison.Ordinal);
        Assert.Null((await worker.HeadAsync(pack))!.LockUntil);
        var until = DateTimeOffset.UtcNow.AddDays(30);
        await worker.ClaimSnapshotAsync(tenant, objectId, Guid.NewGuid(), until, [root, pack, latest]);
        Assert.Equal(until.ToUnixTimeMilliseconds(), (await worker.HeadAsync(pack))!.LockUntil!.Value.ToUnixTimeMilliseconds());
        await Assert.ThrowsAsync<ObjectLockedException>(() => gc.DeleteAsync(pack));
        await gc.DeleteAsync($"tenants/{tenant:D}/packs/zz/none.pack");
        await Assert.ThrowsAsync<ObjectStoreAccessDeniedException>(() => worker.DeleteAsync(pack));
        await Assert.ThrowsAsync<ObjectStoreAccessDeniedException>(() => gc.GetAsync(pack));

        var listed = new List<ObjectInfo>();
        await foreach (var info in worker.ListAsync($"tenants/{tenant:D}/")) listed.Add(info);
        Assert.Equal(new[] { latest, pack, root }.Order(StringComparer.Ordinal), listed.Select(i => i.Key).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task The_adapter_refuses_a_vault_with_another_certificate()
    {
        await using var vault = await RunningVault.StartAsync();
        var pinned = Convert.ToHexStringLower(SHA256.HashData("the certificate seen at pairing"u8));
        using var store = new VaultObjectStore(new VaultConnection(Address(vault), pinned, vault.AddClient(VaultRole.Worker)), maxAttempts: 1);
        await Assert.ThrowsAsync<ObjectStoreException>(() => store.HeadAsync("tenants/x"));
    }

    [Fact]
    public async Task Status_shows_the_pool_and_events_and_an_unhealthy_pool_raises_an_alarm()
    {
        var pool = new FakePool { Pool = new PoolInfo("tank", "ONLINE", 1L << 40, 1L << 38, 3L << 38) };
        var channel = new RecordingAlarmChannel();
        await using var vault = await RunningVault.StartAsync(alarmChannels: [channel], pool: pool);
        using var http = vault.Connection(vault.AddClient(VaultRole.Reader)).CreateHttpClient();
        var api = new VaultApi(http);

        var status = await api.StatusAsync();
        Assert.Equal("tank", status.Pool!.Name);
        Assert.Equal("ONLINE", status.Pool.Health);

        pool.Pool = pool.Pool with { Health = "DEGRADED" };
        await vault.Service<VaultMonitor>().TickAsync(CancellationToken.None);
        Assert.Contains("pool-health", channel.Kinds);
        var events = await api.EventsAsync(50);
        Assert.Contains(events, e => e.Kind == "pool-health" && e.Severity == AlarmService.Critical && e.SentAt is not null);
        Assert.Equal("DEGRADED", (await api.StatusAsync()).Pool!.Health);
    }

    [Fact]
    public void Pool_output_is_parsed()
    {
        var pool = ZpoolInspector.Parse("tank\tONLINE\t1099511627776\t274877906944\t824633720832\n");
        Assert.Equal(new PoolInfo("tank", "ONLINE", 1099511627776, 274877906944, 824633720832), pool);
        Assert.Null(ZpoolInspector.Parse(""));
    }

    [Fact]
    public void Codes_are_sixteen_unambiguous_characters()
    {
        var code = PairingProtocol.NewCode();
        Assert.Matches("^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$", code);
        Assert.DoesNotContain(code, c => c is 'O' or 'I' or '0' or '1');
        Assert.Equal(PairingProtocol.Normalize(code), PairingProtocol.Normalize(code.ToLowerInvariant().Replace('-', ' ')));
        Assert.Null(PairingProtocol.Normalize("ABCD-EFGH-JKLM-NPQ0"));
    }
}
