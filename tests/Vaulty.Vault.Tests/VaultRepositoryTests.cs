using Vaulty.Core.Abstractions;
using Vaulty.Repository.Tests;
using Xunit.Abstractions;

namespace Vaulty.Vault.Tests;

/// <summary>
/// A local vault behind the Vaulty adapter (<see cref="VaultObjectStore"/>), over HTTPS with a client certificate, as
/// the store of the repository engine's own test scenarios. Raw access reads and damages the files on the vault's disk.
/// </summary>
public sealed class VaultStoreUnderTest : IStoreUnderTest
{
    private readonly RunningVault _vault;
    private readonly VaultObjectStore _store;

    private VaultStoreUnderTest(RunningVault vault, VaultObjectStore store) => (_vault, _store) = (vault, store);

    public static async Task<IStoreUnderTest> StartAsync()
    {
        var vault = await RunningVault.StartAsync();
        return new VaultStoreUnderTest(vault, new VaultObjectStore(vault.Connection(vault.AddClient(VaultRole.Worker))));
    }

    public IObjectStore Store => _store;

    public Task<byte[]> RawAsync(string key) => File.ReadAllBytesAsync(ObjectKeys.PathOf(_vault.Options.DataRoot, key));

    public async Task<IReadOnlyList<string>> KeysAsync()
    {
        var keys = new List<string>();
        await foreach (var info in _store.ListAsync("")) keys.Add(info.Key);
        return keys;
    }

    public async Task CorruptBitAsync(string key, long byteOffset, int bit = 0)
    {
        var path = ObjectKeys.PathOf(_vault.Options.DataRoot, key);
        var bytes = await File.ReadAllBytesAsync(path);
        bytes[byteOffset] ^= (byte)(1 << bit);
        await File.WriteAllBytesAsync(path, bytes);
    }

    public async ValueTask DisposeAsync()
    {
        _store.Dispose();
        await _vault.DisposeAsync();
    }
}

public sealed class VaultRoundtripTests(ITestOutputHelper output) : RoundtripScenarios(output)
{
    protected override Task<IStoreUnderTest> CreateStoreAsync() => VaultStoreUnderTest.StartAsync();
}

public sealed class VaultCrashInjectionTests(ITestOutputHelper output) : CrashInjectionScenarios(output)
{
    /// <summary>
    /// Every object on a vault costs an fsync of the file, its directory and the metadata database, so 50 runs take over
    /// half an hour on a developer machine. Ten by default; set VAULTY_VAULT_CRASH_RUNS=50 for the full scenario.
    /// </summary>
    protected override int Runs =>
        int.TryParse(Environment.GetEnvironmentVariable("VAULTY_VAULT_CRASH_RUNS"), out var runs) && runs > 0 ? runs : 10;

    protected override Task<IStoreUnderTest> CreateStoreAsync() => VaultStoreUnderTest.StartAsync();
}

public sealed class VaultGoldenTests : GoldenScenarios
{
    protected override Task<IStoreUnderTest> CreateStoreAsync() => VaultStoreUnderTest.StartAsync();
}
