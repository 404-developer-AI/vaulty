using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.DependencyInjection;

namespace Vaulty.Vault.Tests;

/// <summary>Key volumes per tenant, the key helper's own waiting period and crypto-shredding of a released tenant.</summary>
public sealed class ShredTests
{
    private static readonly DateTimeOffset Start = new(2027, 3, 1, 0, 0, 0, TimeSpan.Zero);

    // ---- the key helper (vaulty-vault-keys)

    /// <summary>A zfs that keeps datasets and their properties in memory, and records every command.</summary>
    private sealed class FakeZfs : ICommandRunner
    {
        public Dictionary<string, Dictionary<string, string>> Datasets { get; } = new(StringComparer.Ordinal);
        public List<string> Commands { get; } = [];

        public Task<(int ExitCode, string Output, string Error)> RunAsync(string program, IReadOnlyList<string> arguments, CancellationToken cancellationToken)
        {
            Commands.Add($"{program} {string.Join(' ', arguments)}");
            if (program != "zfs") return Task.FromResult((0, "", ""));
            var name = arguments[^1];
            switch (arguments[0])
            {
                case "list":
                    return Task.FromResult(Datasets.ContainsKey(name) ? (0, name + "\n", "") : (1, "", "dataset does not exist"));
                case "create":
                    Datasets[name] = new Dictionary<string, string>(StringComparer.Ordinal) { ["mounted"] = "yes" };
                    return Task.FromResult((0, "", ""));
                case "mount":
                    Datasets[name]["mounted"] = "yes";
                    return Task.FromResult((0, "", ""));
                case "get":
                    return Task.FromResult((0, Datasets[name].GetValueOrDefault(arguments[^2], "-") + "\n", ""));
                case "set":
                    var (property, value) = (arguments[1].Split('=')[0], arguments[1].Split('=')[1]);
                    Datasets[name][property] = value;
                    return Task.FromResult((0, "", ""));
                case "inherit":
                    Datasets[name].Remove(arguments[1]);
                    return Task.FromResult((0, "", ""));
                case "destroy":
                    Datasets.Remove(name);
                    return Task.FromResult((0, "", ""));
                default:
                    return Task.FromResult((1, "", "unknown"));
            }
        }
    }

    private static readonly KeyHelperConfig Config = KeyHelperConfig.Parse("""
        # key volumes
        parent=tank/vaulty-keys
        data_root=/srv/vaulty-vault/objects
        owner=vaulty-vault
        wait_days=30
        """);

    [Fact]
    public async Task The_key_helper_creates_a_volume_per_tenant_and_destroys_it_only_after_its_own_waiting_period()
    {
        var zfs = new FakeZfs();
        var clock = new ManualClock(Start);
        var helper = new KeyHelper(Config, zfs, clock);
        var tenant = Guid.NewGuid();
        var dataset = $"tank/vaulty-keys/{tenant:D}";
        var error = new StringWriter();

        Assert.Equal(0, await helper.RunAsync("create", tenant.ToString("D"), error));
        Assert.True(zfs.Datasets.ContainsKey(dataset));
        Assert.Contains(zfs.Commands, c => c.StartsWith($"zfs create -p -o mountpoint=/srv/vaulty-vault/objects/tenants/{tenant:D}/keys", StringComparison.Ordinal));
        Assert.Contains($"chown vaulty-vault:vaulty-vault /srv/vaulty-vault/objects/tenants/{tenant:D}/keys", zfs.Commands);
        Assert.Equal(0, await helper.RunAsync("create", tenant.ToString("D"), error));
        Assert.Single(zfs.Commands, c => c.StartsWith("zfs create", StringComparison.Ordinal));

        // Destroying needs a release first, and then the helper's own wait.
        Assert.Equal(KeyHelper.ExitRefused, await helper.RunAsync("destroy", tenant.ToString("D"), error));
        Assert.Equal(0, await helper.RunAsync("release", tenant.ToString("D"), error));
        clock.Advance(TimeSpan.FromDays(10));
        Assert.Equal(0, await helper.RunAsync("release", tenant.ToString("D"), error));
        Assert.Equal(Start.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture),
            zfs.Datasets[dataset][KeyHelper.ReleaseProperty]);
        clock.Advance(TimeSpan.FromDays(19));
        Assert.Equal(KeyHelper.ExitRefused, await helper.RunAsync("destroy", tenant.ToString("D"), error));
        Assert.Contains("can be destroyed from", error.ToString(), StringComparison.Ordinal);

        // Cancelling clears the release; a new one starts over.
        Assert.Equal(0, await helper.RunAsync("cancel", tenant.ToString("D"), error));
        clock.Advance(TimeSpan.FromDays(2));
        Assert.Equal(KeyHelper.ExitRefused, await helper.RunAsync("destroy", tenant.ToString("D"), error));
        Assert.Equal(0, await helper.RunAsync("release", tenant.ToString("D"), error));
        clock.Advance(TimeSpan.FromDays(29));
        Assert.Equal(KeyHelper.ExitRefused, await helper.RunAsync("destroy", tenant.ToString("D"), error));
        clock.Advance(TimeSpan.FromDays(1));
        Assert.Equal(0, await helper.RunAsync("destroy", tenant.ToString("D"), error));
        Assert.False(zfs.Datasets.ContainsKey(dataset));
        Assert.Contains($"zfs destroy -r {dataset}", zfs.Commands);
        Assert.Equal(0, await helper.RunAsync("destroy", tenant.ToString("D"), error));
    }

    [Fact]
    public async Task The_key_helper_takes_only_a_tenant_id_and_a_known_verb()
    {
        var zfs = new FakeZfs();
        var helper = new KeyHelper(Config, zfs, new ManualClock(Start));
        foreach (var tenant in new[] { "tank/data", "../x", "", Guid.Empty.ToString("D"), "11111111222233334444555555555555" })
        {
            Assert.Equal(2, await helper.RunAsync("destroy", tenant, TextWriter.Null));
        }
        Assert.Equal(2, await helper.RunAsync("rename", Guid.NewGuid().ToString("D"), TextWriter.Null));
        Assert.DoesNotContain(zfs.Commands, c => c.Contains("destroy", StringComparison.Ordinal));

        Assert.Throws<FormatException>(() => KeyHelperConfig.Parse("parent=/tank\ndata_root=/srv\nowner=v"));
        Assert.Throws<FormatException>(() => KeyHelperConfig.Parse("parent=tank/k\ndata_root=relative\nowner=v"));
        Assert.Throws<FormatException>(() => KeyHelperConfig.Parse("parent=tank/k\ndata_root=/srv\nowner=v w"));
        Assert.Throws<FormatException>(() => KeyHelperConfig.Parse("parent=tank/k\ndata_root=/srv\nowner=v\nwait_days=0"));
    }

    // ---- shredding through the vault

    /// <summary>Key volumes that record what the vault asked; destroying can be made to wait.</summary>
    private sealed class RecordingKeyVolumes : IKeyVolumes
    {
        public ConcurrentQueue<string> Calls { get; } = new();
        public bool RefuseDestroy { get; set; }
        public bool Enabled => true;

        public Task EnsureAsync(Guid tenant, CancellationToken cancellationToken) => Record("create", tenant);

        public Task ReleaseAsync(Guid tenant, CancellationToken cancellationToken) => Record("release", tenant);

        public Task CancelAsync(Guid tenant, CancellationToken cancellationToken) => Record("cancel", tenant);

        public Task DestroyAsync(Guid tenant, CancellationToken cancellationToken)
        {
            if (RefuseDestroy) throw new KeyVolumeRefusedException("The key volume can be destroyed from later.");
            return Record("destroy", tenant);
        }

        private Task Record(string verb, Guid tenant)
        {
            Calls.Enqueue($"{verb} {tenant:D}");
            return Task.CompletedTask;
        }
    }

    [Fact]
    public async Task A_tenant_is_shredded_only_after_its_release_took_effect_and_never_under_legal_hold()
    {
        var wall = new ManualClock(Start);
        var monotonic = new FakeMonotonicClock();
        var volumes = new RecordingKeyVolumes();
        await using var vault = await RunningVault.StartAsync(clock: wall, monotonic: monotonic,
            alarmChannels: [], configure: b => b.Services.AddSingleton<IKeyVolumes>(volumes));
        using var workerCertificate = vault.AddClient(VaultRole.Worker);
        using var gcCertificate = vault.AddClient(VaultRole.Gc);
        using var adminCertificate = vault.AddClient(VaultRole.Admin);
        using var readerCertificate = vault.AddClient(VaultRole.Reader);
        using var worker = new VaultObjectStore(vault.Connection(workerCertificate));
        using var gcHttp = vault.Connection(gcCertificate).CreateHttpClient();
        using var adminHttp = vault.Connection(adminCertificate).CreateHttpClient();
        using var readerHttp = vault.Connection(readerCertificate).CreateHttpClient();
        var gc = new VaultApi(gcHttp);
        var admin = new VaultApi(adminHttp);
        var tenant = Guid.NewGuid();
        var other = Guid.NewGuid();

        // The first key file of a tenant gets the tenant's own key volume.
        var keyFile = $"tenants/{tenant:D}/keys/dek-1.json";
        await worker.PutAsync(keyFile, new MemoryStream("{}"u8.ToArray()), new Core.Abstractions.ObjectPutOptions(null));
        await worker.PutAsync($"tenants/{other:D}/keys/dek-1.json", new MemoryStream("{}"u8.ToArray()), new Core.Abstractions.ObjectPutOptions(null));
        Assert.Contains($"create {tenant:D}", volumes.Calls);
        var status = await new VaultApi(readerHttp).StatusAsync();
        Assert.True(status.KeyVolumes);
        Assert.Equal(30, status.ReleaseWaitDays);

        // Nothing is shredded without a release that took effect, and only the gc role may ask.
        Assert.Equal("not-released", (await gc.ShredAsync(tenant))!.Reason);
        using (var asAdmin = await adminHttp.PostAsync($"v1/tenants/{tenant:D}/shred", null)) Assert.Equal(HttpStatusCode.Forbidden, asAdmin.StatusCode);
        Assert.NotNull(await worker.HeadAsync(keyFile));

        // A release starts the helper's wait too; cancelling stops it.
        var first = await admin.RequestReleaseAsync(tenant, null);
        Assert.Contains($"release {tenant:D}", volumes.Calls);
        Assert.NotNull(await admin.CancelReleaseAsync(first.Id));
        Assert.Contains($"cancel {tenant:D}", volumes.Calls);
        var release = await admin.RequestReleaseAsync(tenant, null);
        Assert.Equal(Start.AddDays(30), release.EffectiveAt);
        wall.Advance(TimeSpan.FromDays(29));
        monotonic.Elapsed += TimeSpan.FromDays(29);
        vault.Service<ReleaseService>().ApplyDue(vault.Service<TrustedClock>());
        Assert.Equal("not-released", (await gc.ShredAsync(tenant))!.Reason);

        wall.Advance(TimeSpan.FromDays(1));
        monotonic.Elapsed += TimeSpan.FromDays(1);
        Assert.Equal(1, vault.Service<ReleaseService>().ApplyDue(vault.Service<TrustedClock>()));

        // The helper may still be waiting: the vault says so and keeps the volume.
        volumes.RefuseDestroy = true;
        Assert.Equal("waiting", (await gc.ShredAsync(tenant))!.Reason);
        volumes.RefuseDestroy = false;
        Assert.Null(await gc.ShredAsync(tenant));
        Assert.Contains($"destroy {tenant:D}", volumes.Calls);
        Assert.Null(await worker.HeadAsync(keyFile));
        Assert.NotNull(await worker.HeadAsync($"tenants/{other:D}/keys/dek-1.json"));
        Assert.DoesNotContain($"destroy {other:D}", volumes.Calls);
        Assert.Contains(vault.Metadata.Events(50), e => e.Kind == "tenant-shredded" && e.Message.Contains(tenant.ToString("D"), StringComparison.Ordinal));
        Assert.Null(await gc.ShredAsync(tenant));

        // A legal hold refuses shredding, even after a release took effect.
        await admin.RequestReleaseAsync(other, null);
        wall.Advance(TimeSpan.FromDays(31));
        monotonic.Elapsed += TimeSpan.FromDays(31);
        vault.Service<ReleaseService>().ApplyDue(vault.Service<TrustedClock>());
        await admin.SetLegalHoldAsync(other, null, hold: true);
        Assert.Equal("legal-hold", (await gc.ShredAsync(other))!.Reason);
        Assert.NotNull(await worker.HeadAsync($"tenants/{other:D}/keys/dek-1.json"));
    }

    [Fact]
    public async Task A_release_is_only_for_a_whole_protected_object_or_a_whole_tenant()
    {
        await using var vault = await RunningVault.StartAsync();
        using var adminCertificate = vault.AddClient(VaultRole.Admin);
        using var http = vault.Connection(adminCertificate).CreateHttpClient();
        var tenant = Guid.NewGuid();
        foreach (var request in new object[]
                 {
                     new { kind = "item", tenantId = tenant, protectedObjectId = Guid.NewGuid(), itemId = "AAMkAD" },
                     new { kind = "protected-object", tenantId = tenant },
                     new { kind = "folder", tenantId = tenant, protectedObjectId = Guid.NewGuid() },
                 })
        {
            using var response = await http.PostAsJsonAsync("v1/releases", request);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        }
        Assert.Equal("protected-object", (await new VaultApi(http).RequestReleaseAsync(tenant, Guid.NewGuid())).Kind);
    }
}
