using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Vaulty.Core.Abstractions;
using Vaulty.Core.Crypto;
using Vaulty.Infrastructure.Backup;
using Vaulty.Infrastructure.Database;
using Vaulty.Infrastructure.Restore;
using Vaulty.Infrastructure.Secrets;
using Vaulty.Infrastructure.Storage;
using Vaulty.Integration.Tests.Backup;
using Vaulty.Integration.Tests.Database;
using Vaulty.Integration.Tests.Recover;
using Vaulty.Integration.Tests.Temporal;
using Vaulty.Recover;
using Vaulty.Vault;
using Xunit.Abstractions;

namespace Vaulty.Integration.Tests.Storage;

/// <summary>A vault on this machine: its own directory, a free port, no sealing, no alarms sent.</summary>
internal sealed class LocalVault : IAsyncDisposable
{
    private readonly WebApplication _app;
    private readonly string _root;

    private LocalVault(string root, VaultOptions options, X509Certificate2 certificate, WebApplication app) =>
        (_root, Options, Certificate, _app) = (root, options, certificate, app);

    public VaultOptions Options { get; }
    public X509Certificate2 Certificate { get; }
    public MetadataStore Metadata => _app.Services.GetRequiredService<MetadataStore>();
    public string Address => $"127.0.0.1:{Options.Port}";
    public string Thumbprint => CertificateThumbprint.Of(Certificate);

    /// <param name="clock">The vault's clock (default the system clock); its monotonic count follows it, so moving it never looks suspicious.</param>
    public static async Task<LocalVault> StartAsync(TimeProvider? clock = null, IKeyVolumes? keyVolumes = null)
    {
        var root = Path.Combine(Path.GetTempPath(), "vaulty-vault-it-" + Guid.NewGuid().ToString("N"));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        var options = new VaultOptions
        {
            DataRoot = Path.Combine(root, "objects"),
            StateDirectory = Path.Combine(root, "state"),
            ListenAddress = "127.0.0.1",
            Port = port,
            HealthPort = 0,
            ServerName = "localhost",
            MonitorInterval = TimeSpan.FromHours(12),
            TimeServers = [],
        };
        var certificate = ServerCertificate.LoadOrCreate(Path.Combine(options.StateDirectory, "server.pfx"), options.ServerName, TimeProvider.System);
        var wall = clock ?? TimeProvider.System;
        var app = VaultServer.Build(options, certificate, new NoSealer(), wall, b =>
        {
            b.Logging.ClearProviders();
            if (keyVolumes is not null) b.Services.AddSingleton(keyVolumes);
        }, new FollowingMonotonicClock(wall), alarmChannels: []);
        await app.StartAsync();
        return new LocalVault(root, options, certificate, app);
    }

    /// <summary>Pairs as Vaulty does and returns the client certificates per role.</summary>
    public async Task<Dictionary<string, X509Certificate2>> PairAsync()
    {
        var (code, _) = PairingService.Open(Metadata, DateTimeOffset.UtcNow);
        var certificates = VaultRoleNames.All.ToDictionary(r => r, r => VaultClientCertificates.Create(r, "it", DateTimeOffset.UtcNow));
        await VaultPairing.PairAsync(new Uri($"https://{Address}/"), code, certificates);
        return certificates;
    }

    /// <summary>Applies the releases whose waiting period has ended, as the vault's monitor does every minute.</summary>
    public int ApplyDueReleases() => _app.Services.GetRequiredService<ReleaseService>().ApplyDue(_app.Services.GetRequiredService<TrustedClock>());

    public VaultConnection Connection(X509Certificate2 certificate) => new(new Uri($"https://{Address}/"), Thumbprint, certificate);

    public async ValueTask DisposeAsync()
    {
        await _app.StopAsync();
        await _app.DisposeAsync();
        Certificate.Dispose();
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}

/// <summary>A monotonic count that follows a (test) clock: time moved by the test is time that passed.</summary>
internal sealed class FollowingMonotonicClock(TimeProvider clock) : IMonotonicClock
{
    private readonly DateTimeOffset _start = clock.GetUtcNow();

    public TimeSpan Elapsed => clock.GetUtcNow() - _start;
}

internal sealed class VaultBackupStorage(VaultObjectStore store) : IBackupStorage
{
    public Task<IObjectStore> WorkerStoreAsync(CancellationToken cancellationToken = default) => Task.FromResult<IObjectStore>(store);
    public Task<bool> ReadyAsync(CancellationToken cancellationToken = default) => Task.FromResult(true);
}

public sealed class VaultPairingSetupTests(PostgresDatabase db) : IClassFixture<PostgresDatabase>
{
    [PostgresFact]
    public async Task Pairing_with_a_wrong_or_expired_code_stores_nothing_and_the_right_code_stores_a_tested_vault()
    {
        await using var vault = await LocalVault.StartAsync();
        await using var dataSource = VaultyDataSource.Create(db.Api);
        var secrets = new PostgresSecretStore(dataSource, new SecretCipher(RandomNumberGenerator.GetBytes(32), "host-a"), TimeProvider.System, TimeSpan.Zero);
        var settings = new PlatformSettings(dataSource);
        var setup = new VaultSetup(settings, secrets, new StorageClientFactory(settings, secrets, TimeProvider.System), TimeProvider.System,
            NullLogger<VaultSetup>.Instance);
        async Task<(string? Settings, int Secrets)> StoredAsync() =>
            (await settings.GetAsync<JsonElement?>(StorageSettings.SettingKey) is { } s ? s.GetRawText() : null,
             (await secrets.ListAsync()).Count(x => x.Name.StartsWith("vault.", StringComparison.Ordinal)));
        var before = await StoredAsync();

        // Wrong code.
        PairingService.Open(vault.Metadata, DateTimeOffset.UtcNow);
        var wrong = await Assert.ThrowsAsync<StorageSetupException>(() => setup.PairAsync(vault.Address, PairingProtocol.NewCode(), "user:test"));
        Assert.Contains("wrong or has expired", wrong.Message, StringComparison.Ordinal);
        Assert.Equal(before, await StoredAsync());
        Assert.Empty(vault.Metadata.ListClients());

        // Expired code.
        var (expired, _) = PairingService.Open(vault.Metadata, DateTimeOffset.UtcNow - PairingProtocol.CodeLifetime - TimeSpan.FromMinutes(1));
        await Assert.ThrowsAsync<StorageSetupException>(() => setup.PairAsync(vault.Address, expired, "user:test"));
        Assert.Equal(before, await StoredAsync());
        Assert.Empty(vault.Metadata.ListClients());

        // Nothing listens there: nothing stored either.
        await Assert.ThrowsAsync<StorageSetupException>(() => setup.PairAsync("127.0.0.1:1", PairingProtocol.NewCode(), "user:test"));
        Assert.Equal(before, await StoredAsync());

        // The right code: five certificates in the secret store, the vault in the settings, and every role tested.
        var (code, _) = PairingService.Open(vault.Metadata, DateTimeOffset.UtcNow);
        var paired = await setup.PairAsync(vault.Address, code, "user:test");
        Assert.True(paired.IsVault);
        Assert.True(paired.Ready, string.Join("; ", paired.LastTest!.Checks.Where(c => !c.Passed).Select(c => $"{c.Name}: {c.Detail}")));
        Assert.Equal(vault.Thumbprint, paired.Vault!.ServerThumbprint);
        Assert.Equal(5, (await StoredAsync()).Secrets);
        var reloaded = await settings.GetAsync<StorageSettings>(StorageSettings.SettingKey);
        Assert.Equal(paired.Vault.Certificates.OrderBy(c => c.Key), reloaded!.Vault!.Certificates.OrderBy(c => c.Key));
        Assert.Equal(5, vault.Metadata.ListClients().Count);

        // The portal's view of the vault, and the store each service gets from the factory.
        var overview = await setup.OverviewAsync(reloaded);
        Assert.Contains(overview.Events, e => e.Kind == "paired");
        var factory = new StorageClientFactory(settings, secrets, TimeProvider.System);
        Assert.IsType<VaultObjectStore>(await factory.CreateAsync(StorageRole.Worker));
        var exports = await new ExportStorage(factory, StorageRole.Worker, Path.Combine(vault.Options.StateDirectory, "exports")).StoreAsync();
        await exports.PutAsync("exports/one.zip", new MemoryStream([1, 2, 3]), new ObjectPutOptions(null, FailIfExists: false));
        Assert.NotNull(await exports.HeadAsync("exports/one.zip"));
        await exports.DeleteAsync("exports/one.zip");
        Assert.Null(await exports.HeadAsync("exports/one.zip"));

        // The recovery certificate leaves only with a password, and opens only with it.
        await Assert.ThrowsAsync<StorageSetupException>(() => setup.RecoveryCertificateAsync("short"));
        var pfx = await setup.RecoveryCertificateAsync("a long enough password");
        Assert.ThrowsAny<CryptographicException>(() => X509CertificateLoader.LoadPkcs12(pfx, "wrong password"));
        using var recovery = X509CertificateLoader.LoadPkcs12(pfx, "a long enough password");
        Assert.Equal(paired.Vault.Certificates[VaultRoleNames.Recover], CertificateThumbprint.Of(recovery));
    }
}

/// <summary>
/// The whole path on a vault: workers back up a mailbox through the adapter and claim every object of each snapshot;
/// <c>vaulty-recover</c> rebuilds the tenant from the vault alone, with the recovery certificate and the master key.
/// </summary>
public sealed class VaultBackupRecoverTests(TemporalFixture fixture, ITestOutputHelper output) : IClassFixture<TemporalFixture>
{
    [TemporalFact]
    public async Task A_mailbox_backed_up_to_a_vault_is_claimed_and_recovered_from_the_vault_without_the_database()
    {
        await using var vault = await LocalVault.StartAsync();
        var certificates = await vault.PairAsync();
        using var workerStore = new VaultObjectStore(vault.Connection(certificates[VaultRoleNames.Worker]));
        using var mail = new MailboxSimulator(items: 60, seed: 73);
        await using var harness = new BackupHarness(fixture, mail, new VaultBackupStorage(workerStore));
        await harness.SeedTenantAsync();
        var mailbox = await harness.SeedMailboxAsync();
        harness.StartWorker();
        var (first, firstSnapshot) = await harness.BackupAsync(mailbox);
        Assert.False(first.IsPartial);
        mail.Add("f-inbox", 900);
        var (_, newest) = await harness.BackupAsync(mailbox);

        // Every pack, index, manifest and snapshot of the tenant is claimed until the policy's end date; nothing is unclaimed.
        var tenantPrefix = $"tenants/{harness.Tenant:D}/";
        var stored = new List<ObjectInfo>();
        await foreach (var info in workerStore.ListAsync(tenantPrefix)) stored.Add(info);
        var content = stored.Where(i => i.Key.Contains("/packs/", StringComparison.Ordinal) || i.Key.Contains("/indexes/", StringComparison.Ordinal)
                                        || i.Key.Contains("/manifests/", StringComparison.Ordinal) || i.Key.EndsWith(".snap", StringComparison.Ordinal)).ToList();
        Assert.Contains(content, i => i.Key.EndsWith($"{firstSnapshot:D}.snap", StringComparison.Ordinal));
        Assert.Contains(content, i => i.Key.EndsWith($"{newest:D}.snap", StringComparison.Ordinal));
        Assert.All(content, i => Assert.True(i.LockUntil > DateTimeOffset.UtcNow.AddDays(30), $"{i.Key} is not claimed"));
        Assert.Contains(stored, i => i.Key.EndsWith("/LATEST", StringComparison.Ordinal));
        output.WriteLine($"{stored.Count} objects on the vault, {content.Count} claimed");

        var (_, exported) = await harness.RestoreAsync(mailbox, newest,
            new RestoreSelection([], await RecoverTests.FoldersAsync(harness, mailbox)), RestoreModes.Export);
        Assert.Equal("succeeded", exported.State);
        var platform = await RecoverTests.ZipAsync(harness.ExportStore);

        var work = Path.Combine(Path.GetTempPath(), "vaulty-recover-vault-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(work);
            var keyFile = Path.Combine(work, "master-key");
            await File.WriteAllTextAsync(keyFile, Convert.ToBase64String(harness.MasterKey));
            var certificateFile = Path.Combine(work, "recovery.p12");
            await File.WriteAllBytesAsync(certificateFile, certificates[VaultRoleNames.Recover].Export(X509ContentType.Pkcs12, "recovery password"));
            var outDir = Path.Combine(work, "out");
            using var log = new StringWriter();
            using var errors = new StringWriter();
            var exit = await RecoverCommand.RunAsync(
                ["--tenant", harness.Tenant.ToString(), "--out", outDir, "--master-key-file", keyFile,
                 "--vault", vault.Address, "--vault-thumbprint", vault.Thumbprint, "--vault-certificate", certificateFile],
                log, errors, name => name == RecoverCommand.CertificatePasswordVariable ? "recovery password" : null);
            output.WriteLine(log.ToString());
            Assert.True(exit == 0, errors.ToString());

            var recovered = RecoverTests.Files(Path.Combine(outDir, mailbox.ToString("D"), newest.ToString("D")));
            Assert.Equal(platform.Keys.Order(StringComparer.Ordinal), recovered.Keys.Order(StringComparer.Ordinal));
            foreach (var (path, hash) in platform) Assert.True(hash == recovered[path], $"{path} differs from the platform export");

            // A vault with another certificate than the one given is refused before anything is read.
            using var refusedLog = new StringWriter();
            using var refused = new StringWriter();
            var wrongThumbprint = Convert.ToHexStringLower(SHA256.HashData("not the vault"u8));
            Assert.Equal(1, await RecoverCommand.RunAsync(
                ["--tenant", harness.Tenant.ToString(), "--out", Path.Combine(work, "refused"), "--master-key-file", keyFile,
                 "--vault", vault.Address, "--vault-thumbprint", wrongThumbprint, "--vault-certificate", certificateFile],
                refusedLog, refused, name => name == RecoverCommand.CertificatePasswordVariable ? "recovery password" : null));
        }
        finally
        {
            if (Directory.Exists(work)) Directory.Delete(work, recursive: true);
        }
    }
}
