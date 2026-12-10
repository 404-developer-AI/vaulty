using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Vaulty.Vault.Tests;

/// <summary>Two vaults in the test process, confirmed as each other's peer as an operator would on the consoles.</summary>
internal sealed class VaultPair : IAsyncDisposable
{
    public RunningVault Source { get; private init; } = null!;
    public RunningVault Destination { get; private init; } = null!;
    public HttpClient SourceWorker { get; private init; } = null!;
    public HttpClient SourceAdmin { get; private init; } = null!;
    public HttpClient SourceGc { get; private init; } = null!;
    public HttpClient SourceReader { get; private init; } = null!;
    public HttpClient DestinationAdmin { get; private init; } = null!;
    public HttpClient DestinationWorker { get; private init; } = null!;
    public HttpClient DestinationReader { get; private init; } = null!;
    public HttpClient DestinationGc { get; private init; } = null!;
    public RecordingAlarmChannel SourceAlarms { get; private init; } = null!;

    public MoveService Mover => Destination.Service<MoveService>();

    public string SourceIdentity => Source.Service<PeerIdentity>().Thumbprint;

    public string DestinationIdentity => Destination.Service<PeerIdentity>().Thumbprint;

    public static async Task<VaultPair> StartAsync(bool confirm = true)
    {
        var alarms = new RecordingAlarmChannel();
        var source = await RunningVault.StartAsync(admitTenants: false, alarmChannels: [alarms]);
        var destination = await RunningVault.StartAsync(admitTenants: false);
        var pair = new VaultPair
        {
            Source = source,
            Destination = destination,
            SourceAlarms = alarms,
            SourceWorker = source.Client(source.AddClient(VaultRole.Worker)),
            SourceAdmin = source.Client(source.AddClient(VaultRole.Admin)),
            SourceGc = source.Client(source.AddClient(VaultRole.Gc)),
            SourceReader = source.Client(source.AddClient(VaultRole.Reader)),
            DestinationAdmin = destination.Client(destination.AddClient(VaultRole.Admin)),
            DestinationWorker = destination.Client(destination.AddClient(VaultRole.Worker)),
            DestinationReader = destination.Client(destination.AddClient(VaultRole.Reader)),
            DestinationGc = destination.Client(destination.AddClient(VaultRole.Gc)),
        };
        // Vaulty proposes each vault to the other; the operators confirm the fingerprints on both consoles.
        await Propose(pair.SourceAdmin, destination);
        await Propose(pair.DestinationAdmin, source);
        if (confirm)
        {
            Assert.True(source.Metadata.ConfirmPeer(pair.DestinationIdentity, DateTimeOffset.UtcNow));
            Assert.True(destination.Metadata.ConfirmPeer(pair.SourceIdentity, DateTimeOffset.UtcNow));
        }
        return pair;
    }

    private static async Task Propose(HttpClient admin, RunningVault other)
    {
        var identity = other.Service<PeerIdentity>();
        using var response = await admin.PostAsJsonAsync("v1/peers", new PeerProposalDto("other vault", $"https://127.0.0.1:{other.Options.Port}/",
            CertificateThumbprint.Of(other.ServerCertificate), Convert.ToBase64String(identity.Certificate.RawData)));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    /// <summary>Starts a move on the source and has the destination receive it; returns the move id.</summary>
    public async Task<string> StartMoveAsync(Guid tenant, Guid? protectedObject = null)
    {
        using var start = await SourceAdmin.PostAsJsonAsync("v1/moves", new StartMoveRequest(tenant, protectedObject, DestinationIdentity));
        Assert.Equal(HttpStatusCode.Created, start.StatusCode);
        var move = (await start.Content.ReadFromJsonAsync<MoveDto>())!;
        using var receive = await DestinationAdmin.PostAsJsonAsync("v1/moves/incoming", new ReceiveMoveRequest(move.Id, tenant, protectedObject, SourceIdentity));
        Assert.Equal(HttpStatusCode.Created, receive.StatusCode);
        return move.Id;
    }

    /// <summary>Steps the receiver until the move ends (at most <paramref name="rounds"/> rounds).</summary>
    public async Task RunAsync(int rounds = 20)
    {
        for (var i = 0; i < rounds; i++)
        {
            if (await Mover.RunOnceAsync(CancellationToken.None) == 0) return;
        }
        throw new InvalidOperationException("The move did not end.");
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var client in new[] { SourceWorker, SourceAdmin, SourceGc, SourceReader, DestinationAdmin, DestinationWorker, DestinationReader, DestinationGc })
        {
            client.Dispose();
        }
        await Source.DisposeAsync();
        await Destination.DisposeAsync();
    }
}

/// <summary>A tenant with backup data on a vault: objects, claims of two protected objects, a pending release and a legal hold.</summary>
internal sealed record SeededTenant(Guid Tenant, Guid Mailbox, Guid Drive, IReadOnlyDictionary<string, string> Objects, DateTimeOffset MailboxUntil,
    DateTimeOffset DriveUntil)
{
    public static async Task<SeededTenant> CreateAsync(VaultPair pair, int packs = 6)
    {
        var tenant = Guid.NewGuid();
        var mailbox = Guid.NewGuid();
        var drive = Guid.NewGuid();
        pair.Source.Metadata.AdmitTenant(tenant, DateTimeOffset.UtcNow, "test");
        var objects = new Dictionary<string, string>();
        async Task<string> Put(string key, int size)
        {
            var content = RandomNumberGenerator.GetBytes(size);
            using var response = await pair.SourceWorker.PutAsync($"v1/objects/{key}", new ByteArrayContent(content));
            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
            objects[key] = Convert.ToHexStringLower(SHA256.HashData(content));
            return key;
        }
        var prefix = $"tenants/{tenant:D}";
        await Put($"{prefix}/keys/dek-1.json", 200);
        var mailboxKeys = new List<string>();
        var driveKeys = new List<string>();
        for (var i = 0; i < packs; i++)
        {
            var hash = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
            var pack = await Put($"{prefix}/packs/{hash[..2]}/{hash}.pack", 1000 + i * 300);
            var index = await Put($"{prefix}/indexes/{hash}.idx", 100);
            // The first pack is shared: both protected objects use it (deduplication within the tenant).
            if (i % 2 == 0 || i == 1) mailboxKeys.AddRange([pack, index]);
            if (i % 2 == 1 || i == 0) driveKeys.AddRange([pack, index]);
        }
        mailboxKeys.Add(await Put($"{prefix}/manifests/aa/{Guid.NewGuid():N}.manifest", 300));
        driveKeys.Add(await Put($"{prefix}/manifests/bb/{Guid.NewGuid():N}.manifest", 300));
        var mailboxSnapshot = Guid.NewGuid();
        var driveSnapshot = Guid.NewGuid();
        mailboxKeys.Add(await Put($"{prefix}/snapshots/{mailbox:D}/{mailboxSnapshot:D}.json", 150));
        driveKeys.Add(await Put($"{prefix}/snapshots/{drive:D}/{driveSnapshot:D}.json", 150));
        await Put($"{prefix}/snapshots/{mailbox:D}/LATEST", 36);

        var mailboxUntil = DateTimeOffset.FromUnixTimeMilliseconds(DateTimeOffset.UtcNow.AddDays(90).ToUnixTimeMilliseconds());
        var driveUntil = DateTimeOffset.FromUnixTimeMilliseconds(DateTimeOffset.UtcNow.AddDays(400).ToUnixTimeMilliseconds());
        Assert.Equal(HttpStatusCode.OK, (await pair.SourceWorker.PostAsJsonAsync($"v1/tenants/{tenant:D}/protected-objects/{mailbox:D}/snapshots",
            new CommitSnapshotRequest(mailboxSnapshot, mailboxUntil, mailboxKeys))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await pair.SourceWorker.PostAsJsonAsync($"v1/tenants/{tenant:D}/protected-objects/{drive:D}/snapshots",
            new CommitSnapshotRequest(driveSnapshot, driveUntil, driveKeys))).StatusCode);
        // A pending release (its waiting period runs) and a legal hold: both go along with the data.
        Assert.Equal(HttpStatusCode.Created, (await pair.SourceAdmin.PostAsJsonAsync("v1/releases",
            new ReleaseRequest("retention", tenant, mailbox, (long)TimeSpan.FromDays(10).TotalSeconds))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await pair.SourceAdmin.PostAsJsonAsync("v1/legal-holds", new LegalHoldRequest(tenant, drive))).StatusCode);
        return new SeededTenant(tenant, mailbox, drive, objects, mailboxUntil, driveUntil);
    }
}

public sealed class MoveTests
{
    private static async Task<MoveDto> MoveOnAsync(HttpClient client, string id) => (await client.GetFromJsonAsync<MoveDto>($"v1/moves/{id}"))!;

    /// <summary>The source still holds every object of the tenant, with its content, and garbage collection can remove none of it.</summary>
    private static async Task AssertSourceHoldsAllAsync(VaultPair pair, SeededTenant seeded)
    {
        foreach (var (key, sha) in seeded.Objects)
        {
            var stored = pair.Source.Metadata.FindObject(key);
            Assert.NotNull(stored);
            Assert.Equal(sha, Convert.ToHexStringLower(stored.Sha256));
            Assert.True(File.Exists(ObjectKeys.PathOf(pair.Source.Options.DataRoot, key)), key);
        }
        var deletable = (await pair.SourceGc.GetFromJsonAsync<DeletableDto>($"v1/deletable?prefix=tenants/{seeded.Tenant:D}/"))!;
        Assert.Empty(deletable.Keys);
    }

    private static void AssertDestinationHoldsAll(VaultPair pair, SeededTenant seeded)
    {
        foreach (var (key, sha) in seeded.Objects)
        {
            var stored = pair.Destination.Metadata.FindObject(key);
            Assert.NotNull(stored);
            Assert.Equal(sha, Convert.ToHexStringLower(stored.Sha256));
            using var file = File.OpenRead(ObjectKeys.PathOf(pair.Destination.Options.DataRoot, key));
            if (!ObjectKeys.IsPointer(key)) Assert.Equal(sha, Convert.ToHexStringLower(SHA256.HashData(file)));
        }
    }

    [Fact]
    public async Task A_tenant_moves_with_its_end_dates_claims_releases_and_holds_and_the_source_lets_go_only_after_the_receipt()
    {
        await using var pair = await VaultPair.StartAsync();
        var seeded = await SeededTenant.CreateAsync(pair);
        var pendingBefore = Assert.Single(pair.Source.Metadata.ListReleases(pendingOnly: true));
        var id = await pair.StartMoveAsync(seeded.Tenant);
        Assert.Equal(VaultTenantState.Receiving, pair.Destination.Metadata.FindTenant(seeded.Tenant)!.State);

        // First pass: everything is copied, the source serves the tenant as before and nothing of it may go.
        Assert.Equal(1, await pair.Mover.RunOnceAsync(CancellationToken.None));
        Assert.Equal("copying", (await MoveOnAsync(pair.SourceReader, id)).Status);
        using (var read = await pair.SourceWorker.GetAsync($"v1/objects/{seeded.Objects.Keys.First()}")) Assert.Equal(HttpStatusCode.OK, read.StatusCode);
        await AssertSourceHoldsAllAsync(pair, seeded);
        // While copying, Vaulty keeps writing to the source; the next pass takes the new object along.
        var late = $"tenants/{seeded.Tenant:D}/packs/ff/{Guid.NewGuid():N}.pack";
        var lateContent = RandomNumberGenerator.GetBytes(500);
        Assert.Equal(HttpStatusCode.Created, (await pair.SourceWorker.PutAsync($"v1/objects/{late}", new ByteArrayContent(lateContent))).StatusCode);
        var all = new Dictionary<string, string>(seeded.Objects) { [late] = Convert.ToHexStringLower(SHA256.HashData(lateContent)) };
        seeded = seeded with { Objects = all };

        // The receiver caught up: the source freezes; writes for the tenant wait (409, try again), reads go on.
        Assert.Equal(1, await pair.Mover.RunOnceAsync(CancellationToken.None));
        Assert.Equal(1, await pair.Mover.RunOnceAsync(CancellationToken.None));
        Assert.Equal("frozen", (await MoveOnAsync(pair.SourceReader, id)).Status);
        using (var write = await pair.SourceWorker.PutAsync($"v1/objects/tenants/{seeded.Tenant:D}/packs/ee/{Guid.NewGuid():N}.pack", new ByteArrayContent([1])))
        {
            Assert.Equal(HttpStatusCode.Conflict, write.StatusCode);
            Assert.Equal(TenantGate.MovingError, (await write.Content.ReadFromJsonAsync<MoveRefusalDto>())!.Error);
        }
        using (var read = await pair.SourceWorker.GetAsync($"v1/objects/{late}")) Assert.Equal(HttpStatusCode.OK, read.StatusCode);

        await pair.RunAsync();
        var source = await MoveOnAsync(pair.SourceReader, id);
        var destination = await MoveOnAsync(pair.DestinationReader, id);
        Assert.Equal(("completed", "completed"), (source.Status, destination.Status));
        Assert.Equal(source.ReceiptSha256, destination.ReceiptSha256);
        Assert.Equal(seeded.Objects.Count, source.Objects);

        // The destination holds the tenant with the same content, end dates, snapshots, pending release and legal hold.
        Assert.Equal(VaultTenantState.Admitted, pair.Destination.Metadata.FindTenant(seeded.Tenant)!.State);
        Assert.False(pair.Destination.Metadata.FindTenant(seeded.Tenant)!.Partial);
        AssertDestinationHoldsAll(pair, seeded);
        foreach (var key in seeded.Objects.Keys)
        {
            Assert.Equal(pair.Source.Metadata.FindObject(key)!.LockedUntil, pair.Destination.Metadata.FindObject(key)!.LockedUntil);
        }
        var moved = Assert.Single(pair.Destination.Metadata.ListReleases(pendingOnly: true));
        Assert.Equal((pendingBefore.Kind, pendingBefore.ProtectedObject, pendingBefore.ShortenBy, pendingBefore.RequestedAt, pendingBefore.EffectiveAt),
            (moved.Kind, moved.ProtectedObject, moved.ShortenBy, moved.RequestedAt, moved.EffectiveAt));
        Assert.Single(pair.Destination.Metadata.ListLegalHolds(), h => h.Tenant == seeded.Tenant && h.ProtectedObject == seeded.Drive);
        using (var read = await pair.DestinationWorker.GetAsync($"v1/objects/{late}")) Assert.Equal(HttpStatusCode.OK, read.StatusCode);
        Assert.Empty((await pair.DestinationGc.GetFromJsonAsync<DeletableDto>($"v1/deletable?prefix=tenants/{seeded.Tenant:D}/"))!.Keys);

        // The source serves the tenant no more (and says where it went), and only now may its copy go.
        Assert.Equal(VaultTenantState.Moved, pair.Source.Metadata.FindTenant(seeded.Tenant)!.State);
        using (var read = await pair.SourceWorker.GetAsync($"v1/objects/{late}"))
        {
            Assert.Equal((HttpStatusCode)421, read.StatusCode);
            Assert.Equal(TenantGate.TenantMovedError, (await read.Content.ReadFromJsonAsync<UnknownTenantDto>())!.Error);
        }
        Assert.Empty(pair.Source.Metadata.ListReleases(pendingOnly: true));
        var cleanup = (await pair.SourceGc.GetFromJsonAsync<DeletableDto>($"v1/moves/{id}/deletable?limit=1000"))!;
        Assert.Equal(seeded.Objects.Keys.Order(StringComparer.Ordinal), cleanup.Keys.Order(StringComparer.Ordinal));
        foreach (var key in cleanup.Keys)
        {
            Assert.Equal(HttpStatusCode.NoContent, (await pair.SourceGc.DeleteAsync($"v1/objects/{key}")).StatusCode);
        }
        AssertDestinationHoldsAll(pair, seeded);
        Assert.Contains("move-completed", pair.Source.Metadata.Events(50).Select(e => e.Kind));
        // Taking the tenant on again by hand is refused: it only comes back by a move.
        using var admit = await pair.SourceAdmin.PostAsync($"v1/tenants/{seeded.Tenant:D}", null);
        Assert.Equal(HttpStatusCode.Conflict, admit.StatusCode);
    }

    public static TheoryData<string, int> CrashPoints() => new()
    {
        { "copied-object", 1 }, { "copied-object", 7 }, { "frozen", 1 }, { "copied-object", 20 }, { "claims-imported", 1 }, { "verified", 1 },
        { "receipted", 1 }, { "delivered", 1 },
    };

    [Theory]
    [MemberData(nameof(CrashPoints))]
    public async Task A_move_interrupted_at_any_point_always_leaves_at_least_one_complete_copy(string point, int occurrence)
    {
        await using var pair = await VaultPair.StartAsync();
        var seeded = await SeededTenant.CreateAsync(pair, packs: 10);
        var id = await pair.StartMoveAsync(seeded.Tenant);
        var hits = 0;
        var crashed = false;
        pair.Mover.CrashHook = reached =>
        {
            if (reached == point && ++hits == occurrence)
            {
                crashed = true;
                throw new SimulatedMoveCrashException(reached);
            }
            return ValueTask.CompletedTask;
        };
        for (var round = 0; round < 20 && !crashed; round++)
        {
            try
            {
                if (await pair.Mover.RunOnceAsync(CancellationToken.None) == 0) break;
            }
            catch (SimulatedMoveCrashException)
            {
            }
        }
        Assert.True(crashed, $"the move never reached {point} #{occurrence}");
        await AssertOneCompleteCopyAsync(pair, seeded, id);

        // The receiving vault restarts (its own recovery runs) and carries on; the move completes.
        pair.Mover.CrashHook = null;
        await pair.Destination.Service<FileObjectStore>().RecoverAsync(CancellationToken.None);
        await AssertOneCompleteCopyAsync(pair, seeded, id);
        await pair.RunAsync();
        Assert.Equal("completed", (await MoveOnAsync(pair.SourceReader, id)).Status);
        Assert.Equal("completed", (await MoveOnAsync(pair.DestinationReader, id)).Status);
        AssertDestinationHoldsAll(pair, seeded);
        Assert.Equal(VaultTenantState.Admitted, pair.Destination.Metadata.FindTenant(seeded.Tenant)!.State);
    }

    [Fact]
    public async Task A_move_interrupted_at_random_points_many_times_still_completes_with_one_complete_copy_all_along()
    {
        await using var pair = await VaultPair.StartAsync();
        var seeded = await SeededTenant.CreateAsync(pair, packs: 12);
        var id = await pair.StartMoveAsync(seeded.Tenant);
        var random = new Random(20261209);
        pair.Mover.CrashHook = _ => random.Next(4) == 0 ? throw new SimulatedMoveCrashException("random") : ValueTask.CompletedTask;
        for (var round = 0; round < 200; round++)
        {
            try
            {
                if (await pair.Mover.RunOnceAsync(CancellationToken.None) == 0) break;
            }
            catch (SimulatedMoveCrashException)
            {
                await pair.Destination.Service<FileObjectStore>().RecoverAsync(CancellationToken.None);
            }
            await AssertOneCompleteCopyAsync(pair, seeded, id);
        }
        Assert.Equal("completed", (await MoveOnAsync(pair.SourceReader, id)).Status);
        AssertDestinationHoldsAll(pair, seeded);
    }

    /// <summary>
    /// Until the source took a valid receipt it holds everything and nothing of it may go; from then on the destination
    /// holds everything (it signed only for what it checked).
    /// </summary>
    private static async Task AssertOneCompleteCopyAsync(VaultPair pair, SeededTenant seeded, string id)
    {
        var source = pair.Source.Metadata.FindMove(id)!;
        if (source.Status != MoveStatus.Completed)
        {
            await AssertSourceHoldsAllAsync(pair, seeded);
            Assert.Equal(VaultTenantState.Admitted, pair.Source.Metadata.FindTenant(seeded.Tenant)!.State);
            foreach (var key in seeded.Objects.Keys.Take(3))
            {
                Assert.NotEqual(HttpStatusCode.NoContent, (await pair.SourceGc.DeleteAsync($"v1/objects/{key}")).StatusCode);
            }
        }
        else
        {
            AssertDestinationHoldsAll(pair, seeded);
        }
    }

    [Fact]
    public async Task Without_a_valid_receipt_the_source_lets_go_of_nothing_not_even_when_Vaulty_asks()
    {
        await using var pair = await VaultPair.StartAsync();
        var seeded = await SeededTenant.CreateAsync(pair);
        var id = await pair.StartMoveAsync(seeded.Tenant);
        pair.Mover.CrashHook = reached => reached == "verified" ? throw new SimulatedMoveCrashException(reached) : ValueTask.CompletedTask;
        for (var i = 0; i < 5; i++)
        {
            try
            {
                await pair.Mover.RunOnceAsync(CancellationToken.None);
            }
            catch (SimulatedMoveCrashException)
            {
                break;
            }
        }
        Assert.Equal("frozen", (await MoveOnAsync(pair.SourceReader, id)).Status);

        // Everything Vaulty can do with its own certificates: delete, release, lift the hold, claim the move completed
        // with a receipt it made up, cancel and start again. Nothing of the tenant goes.
        foreach (var key in seeded.Objects.Keys)
        {
            Assert.Equal(HttpStatusCode.Conflict, (await pair.SourceGc.DeleteAsync($"v1/objects/{key}")).StatusCode);
        }
        Assert.Empty((await pair.SourceGc.GetFromJsonAsync<DeletableDto>($"v1/moves/{id}/deletable"))!.Keys);
        Assert.Equal(HttpStatusCode.Conflict, (await pair.SourceAdmin.PostAsJsonAsync("v1/releases", new ReleaseRequest("tenant", seeded.Tenant, null, null))).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await pair.SourceAdmin.PostAsJsonAsync("v1/legal-holds/lift", new LegalHoldRequest(seeded.Tenant, seeded.Drive))).StatusCode);
        using (var vaultyKey = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        using (var made = new CertificateRequest("CN=vaulty admin", vaultyKey, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1)))
        {
            var (digest, objects, bytes) = pair.Source.Metadata.ComputeDigest(pair.Source.Metadata.FindMove(id)!);
            var madeUp = MoveReceipts.Sign(new MoveReceiptPayload(MoveReceiptPayload.ReceiptType, id, seeded.Tenant, null, pair.SourceIdentity,
                pair.DestinationIdentity, objects, bytes, digest, DateTimeOffset.UtcNow), made);
            using var response = await pair.SourceAdmin.PostAsJsonAsync($"v1/moves/{id}/receipt", madeUp);
            Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        }
        Assert.Equal(HttpStatusCode.OK, (await pair.SourceAdmin.DeleteAsync($"v1/moves/{id}")).StatusCode);
        Assert.Equal(VaultTenantState.Admitted, pair.Source.Metadata.FindTenant(seeded.Tenant)!.State);
        await AssertSourceHoldsAllAsync(pair, seeded);
        Assert.Contains(pair.Source.Metadata.Events(100), e => e.Kind == "receipt-refused" && e.Severity == "critical");

        // The receiver learns the move was cancelled; the tenant is unknown there again. The source serves it as before.
        pair.Mover.CrashHook = null;
        await pair.RunAsync();
        Assert.Equal("cancelled", (await MoveOnAsync(pair.DestinationReader, id)).Status);
        Assert.Null(pair.Destination.Metadata.FindTenant(seeded.Tenant));
        Assert.Equal(HttpStatusCode.Created,
            (await pair.SourceWorker.PutAsync($"v1/objects/tenants/{seeded.Tenant:D}/packs/ee/{Guid.NewGuid():N}.pack", new ByteArrayContent([1]))).StatusCode);
    }

    [Fact]
    public async Task A_forged_or_reused_receipt_is_refused_with_an_alarm_and_nothing_is_let_go()
    {
        await using var pair = await VaultPair.StartAsync();
        var first = await SeededTenant.CreateAsync(pair);
        var second = await SeededTenant.CreateAsync(pair);

        // A complete move of the first tenant gives a genuine receipt.
        var firstId = await pair.StartMoveAsync(first.Tenant);
        await pair.RunAsync();
        var genuine = MoveReceipts.Deserialize(pair.Source.Metadata.FindMove(firstId)!.Receipt)!;

        // The second move waits for its receipt.
        var secondId = await pair.StartMoveAsync(second.Tenant);
        pair.Mover.CrashHook = reached => reached == "verified" ? throw new SimulatedMoveCrashException(reached) : ValueTask.CompletedTask;
        for (var i = 0; i < 5; i++)
        {
            try
            {
                await pair.Mover.RunOnceAsync(CancellationToken.None);
            }
            catch (SimulatedMoveCrashException)
            {
                break;
            }
        }
        Assert.Equal("frozen", (await MoveOnAsync(pair.SourceReader, secondId)).Status);
        var move = pair.Source.Metadata.FindMove(secondId)!;
        var (digest, objects, bytes) = pair.Source.Metadata.ComputeDigest(move);
        var destinationKey = pair.Destination.Service<PeerIdentity>().Certificate;
        MoveReceiptPayload Payload(string moveId, string digestValue) => new(MoveReceiptPayload.ReceiptType, moveId, second.Tenant, null, pair.SourceIdentity,
            pair.DestinationIdentity, objects, bytes, digestValue, DateTimeOffset.UtcNow);

        using var stranger = TestCertificates.Client("not the destination");
        var forged = new (string Case, MoveReceiptDto Receipt, string Expected)[]
        {
            // Signed by a key that is not the destination's.
            ("other signer", MoveReceipts.Sign(Payload(secondId, digest), stranger), "receipt-refused"),
            // The genuine receipt of the first move, presented for the second.
            ("receipt of another move", genuine, "receipt-refused"),
            // Signed by the destination, but over less than the source holds (an object left out).
            ("digest of less", MoveReceipts.Sign(Payload(secondId, new string('0', 64)), destinationKey), "receipt-refused"),
            // A genuine signature with the payload changed afterwards.
            ("changed payload", MoveReceipts.Sign(Payload(secondId, digest), destinationKey) with
            {
                Payload = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(System.Text.Encoding.UTF8
                    .GetString(Convert.FromBase64String(MoveReceipts.Sign(Payload(secondId, digest), destinationKey).Payload)).Replace(second.Tenant.ToString(), first.Tenant.ToString()))),
            }, "receipt-refused"),
            ("garbage", new MoveReceiptDto("bm90IGpzb24=", "AAAA"), "receipt-refused"),
        };
        foreach (var (name, receipt, expected) in forged)
        {
            // Presented by Vaulty (administration certificate) as well as over the destination's own connection.
            using var response = await pair.SourceAdmin.PostAsJsonAsync($"v1/moves/{secondId}/receipt", receipt);
            Assert.True(response.StatusCode == HttpStatusCode.Conflict, name);
            Assert.Equal(expected, (await response.Content.ReadFromJsonAsync<MoveRefusalDto>())!.Error);
        }
        // Presenting the first move's receipt again, for the first move: it counted once and counts no more.
        using (var replay = await pair.SourceAdmin.PostAsJsonAsync($"v1/moves/{firstId}/receipt", genuine))
        {
            Assert.Equal(HttpStatusCode.Conflict, replay.StatusCode);
            Assert.Equal("already-used", (await replay.Content.ReadFromJsonAsync<MoveRefusalDto>())!.Error);
        }

        Assert.Equal("frozen", (await MoveOnAsync(pair.SourceReader, secondId)).Status);
        Assert.Equal(VaultTenantState.Admitted, pair.Source.Metadata.FindTenant(second.Tenant)!.State);
        await AssertSourceHoldsAllAsync(pair, second);
        var refusals = pair.Source.Metadata.Events(200).Where(e => e.Kind == "receipt-refused").ToList();
        Assert.Equal(forged.Length + 1, refusals.Count);
        Assert.All(refusals, e => Assert.Equal("critical", e.Severity));
        // The alarms leave over the vault's own channel.
        await pair.Source.Service<AlarmService>().SendPendingAsync(CancellationToken.None);
        Assert.Contains("receipt-refused", pair.SourceAlarms.Kinds);

        // The genuine receiver completes the move with its own receipt.
        pair.Mover.CrashHook = null;
        await pair.RunAsync();
        Assert.Equal("completed", (await MoveOnAsync(pair.SourceReader, secondId)).Status);
        AssertDestinationHoldsAll(pair, second);
    }

    [Fact]
    public async Task Only_a_peer_confirmed_on_the_console_can_receive_a_move_or_fetch_its_data()
    {
        await using var pair = await VaultPair.StartAsync(confirm: false);
        var seeded = await SeededTenant.CreateAsync(pair);
        // Proposed by Vaulty, not confirmed on the console: no move starts.
        using (var start = await pair.SourceAdmin.PostAsJsonAsync("v1/moves", new StartMoveRequest(seeded.Tenant, null, pair.DestinationIdentity)))
        {
            Assert.Equal(HttpStatusCode.Conflict, start.StatusCode);
            Assert.Equal("unknown-peer", (await start.Content.ReadFromJsonAsync<MoveRefusalDto>())!.Error);
        }
        Assert.Contains(pair.Source.Metadata.Events(50), e => e.Kind == "peer-proposed");
        // The other vault's identity certificate is no client here: it reaches nothing.
        var identity = pair.Destination.Service<PeerIdentity>().Certificate;
        using var asPeer = pair.Source.Client(identity);
        Assert.Equal(HttpStatusCode.Forbidden, (await asPeer.GetAsync("v1/moves")).StatusCode);

        Assert.True(pair.Source.Metadata.ConfirmPeer(pair.DestinationIdentity, DateTimeOffset.UtcNow));
        Assert.True(pair.Destination.Metadata.ConfirmPeer(pair.SourceIdentity, DateTimeOffset.UtcNow));
        var id = await pair.StartMoveAsync(seeded.Tenant);
        // A confirmed peer reaches the moves it receives, and nothing else: no objects, no status, no other move.
        Assert.Equal(HttpStatusCode.OK, (await asPeer.GetAsync($"v1/moves/{id}/objects")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await asPeer.GetAsync($"v1/objects/{seeded.Objects.Keys.First()}")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await asPeer.GetAsync("v1/status")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await asPeer.PutAsync($"v1/objects/tenants/{seeded.Tenant:D}/packs/aa/x.pack", new ByteArrayContent([1]))).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await asPeer.GetAsync($"v1/moves/{new string('0', 32)}/objects")).StatusCode);
        // Vaulty's certificates cannot fetch a move's data, only the peer can.
        Assert.Equal(HttpStatusCode.Forbidden, (await pair.SourceReader.GetAsync($"v1/moves/{id}/objects")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await pair.SourceAdmin.PostAsync($"v1/moves/{id}/freeze", null)).StatusCode);

        // Removed on the console: the peer reaches nothing any more; the move cannot go on and nothing moves.
        Assert.True(pair.Source.Metadata.RemovePeer(pair.DestinationIdentity, DateTimeOffset.UtcNow));
        Assert.Equal(HttpStatusCode.Forbidden, (await asPeer.GetAsync($"v1/moves/{id}/objects")).StatusCode);
        await pair.Mover.RunOnceAsync(CancellationToken.None);
        Assert.Equal(VaultTenantState.Admitted, pair.Source.Metadata.FindTenant(seeded.Tenant)!.State);
        await AssertSourceHoldsAllAsync(pair, seeded);
    }

    [Fact]
    public async Task One_protected_object_moves_and_the_tenant_is_split_over_both_vaults()
    {
        await using var pair = await VaultPair.StartAsync();
        var seeded = await SeededTenant.CreateAsync(pair);
        var id = await pair.StartMoveAsync(seeded.Tenant, seeded.Drive);
        await pair.RunAsync();
        Assert.Equal("completed", (await MoveOnAsync(pair.SourceReader, id)).Status);

        // The destination holds the tenant partially: the drive, its snapshot, the key files and every object it claims.
        var held = pair.Destination.Metadata.FindTenant(seeded.Tenant)!;
        Assert.Equal((VaultTenantState.Admitted, true), (held.State, held.Partial));
        Assert.True(pair.Destination.Metadata.HoldsObject(seeded.Tenant, seeded.Drive));
        Assert.False(pair.Destination.Metadata.HoldsObject(seeded.Tenant, seeded.Mailbox));
        var tenant = (await pair.DestinationReader.GetFromJsonAsync<VaultTenantDto>($"v1/tenants/{seeded.Tenant:D}"))!;
        Assert.Equal([seeded.Drive], tenant.ProtectedObjects);
        Assert.NotNull(pair.Destination.Metadata.FindObject($"tenants/{seeded.Tenant:D}/keys/dek-1.json"));
        Assert.Null(pair.Destination.Metadata.FindObject($"tenants/{seeded.Tenant:D}/snapshots/{seeded.Mailbox:D}/LATEST"));
        Assert.Single(pair.Destination.Metadata.ListLegalHolds(), h => h.ProtectedObject == seeded.Drive);

        // The source still holds the tenant and the mailbox; a backup of the drive is refused there and goes to the destination.
        Assert.Equal(VaultTenantState.Admitted, pair.Source.Metadata.FindTenant(seeded.Tenant)!.State);
        var source = (await pair.SourceReader.GetFromJsonAsync<VaultTenantDto>($"v1/tenants/{seeded.Tenant:D}"))!;
        Assert.Equal([seeded.Drive], source.MovedObjects);
        var claim = new CommitSnapshotRequest(Guid.NewGuid(), DateTimeOffset.UtcNow.AddDays(30), [$"tenants/{seeded.Tenant:D}/keys/dek-1.json"]);
        using (var refused = await pair.SourceWorker.PostAsJsonAsync($"v1/tenants/{seeded.Tenant:D}/protected-objects/{seeded.Drive:D}/snapshots", claim))
        {
            Assert.Equal((HttpStatusCode)421, refused.StatusCode);
            Assert.Equal(TenantGate.ObjectMovedError, (await refused.Content.ReadFromJsonAsync<UnknownTenantDto>())!.Error);
        }
        Assert.Equal(HttpStatusCode.OK, (await pair.SourceWorker.PostAsJsonAsync($"v1/tenants/{seeded.Tenant:D}/protected-objects/{seeded.Mailbox:D}/snapshots",
            claim with { SnapshotId = Guid.NewGuid() })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await pair.DestinationWorker.PostAsJsonAsync($"v1/tenants/{seeded.Tenant:D}/protected-objects/{seeded.Drive:D}/snapshots",
            claim with { SnapshotId = Guid.NewGuid() })).StatusCode);
        using (var refused = await pair.DestinationWorker.PostAsJsonAsync($"v1/tenants/{seeded.Tenant:D}/protected-objects/{seeded.Mailbox:D}/snapshots",
                   claim with { SnapshotId = Guid.NewGuid() }))
        {
            Assert.Equal((HttpStatusCode)421, refused.StatusCode);
        }

        // On the source, what only the drive used may go now; what the mailbox shares stays.
        var cleanup = (await pair.SourceGc.GetFromJsonAsync<DeletableDto>($"v1/moves/{id}/deletable"))!.Keys;
        var shared = $"tenants/{seeded.Tenant:D}/packs/";
        Assert.NotEmpty(cleanup);
        Assert.Contains($"tenants/{seeded.Tenant:D}/snapshots/{seeded.Drive:D}/", string.Join(' ', cleanup), StringComparison.Ordinal);
        foreach (var key in cleanup)
        {
            Assert.DoesNotContain(key, pair.Source.Metadata.ListObjects(shared, null, 1000).Where(o => o.LockedUntil > DateTimeOffset.UtcNow).Select(o => o.Key));
            Assert.Equal(HttpStatusCode.NoContent, (await pair.SourceGc.DeleteAsync($"v1/objects/{key}")).StatusCode);
        }
        // Everything the mailbox claims is still on the source.
        foreach (var o in pair.Source.Metadata.ListObjects($"tenants/{seeded.Tenant:D}/", null, 1000))
        {
            Assert.True(File.Exists(ObjectKeys.PathOf(pair.Source.Options.DataRoot, o.Key)));
        }
    }

    [Fact]
    public async Task A_tenant_can_move_back_and_the_vault_it_left_takes_it_on_again_only_by_a_move()
    {
        await using var pair = await VaultPair.StartAsync();
        var seeded = await SeededTenant.CreateAsync(pair);
        await pair.StartMoveAsync(seeded.Tenant);
        await pair.RunAsync();

        // Back again: the former destination is now the source.
        using var start = await pair.DestinationAdmin.PostAsJsonAsync("v1/moves", new StartMoveRequest(seeded.Tenant, null, pair.SourceIdentity));
        Assert.Equal(HttpStatusCode.Created, start.StatusCode);
        var back = (await start.Content.ReadFromJsonAsync<MoveDto>())!;
        using var receive = await pair.SourceAdmin.PostAsJsonAsync("v1/moves/incoming", new ReceiveMoveRequest(back.Id, seeded.Tenant, null, pair.DestinationIdentity));
        Assert.Equal(HttpStatusCode.Created, receive.StatusCode);
        var mover = pair.Source.Service<MoveService>();
        for (var i = 0; i < 20 && await mover.RunOnceAsync(CancellationToken.None) > 0; i++)
        {
        }
        Assert.Equal(VaultTenantState.Admitted, pair.Source.Metadata.FindTenant(seeded.Tenant)!.State);
        Assert.Equal(VaultTenantState.Moved, pair.Destination.Metadata.FindTenant(seeded.Tenant)!.State);
        await AssertSourceHoldsAllAsync(pair, seeded);
    }
}
