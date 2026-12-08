using System.Security.Cryptography;
using Microsoft.Extensions.Logging.Abstractions;

namespace Vaulty.Vault.Tests;

public sealed class FileObjectStoreTests : IDisposable
{
    private const string Key = "tenants/11111111-2222-3333-4444-555555555555/packs/ab/abcdef.pack";
    private readonly TempVaultDirs _dirs = new();

    public void Dispose() => _dirs.Dispose();

    private FileObjectStore NewStore(IObjectSealer? sealer = null)
    {
        var options = _dirs.Options();
        return new FileObjectStore(options, new MetadataStore(options.MetadataPath), sealer ?? new NoSealer(), TimeProvider.System,
            NullLogger<FileObjectStore>.Instance);
    }

    private static byte[] Content(int size, int seed = 1)
    {
        var bytes = new byte[size];
        new Random(seed).NextBytes(bytes);
        return bytes;
    }

    [Fact]
    public async Task Put_then_read_back_returns_the_same_bytes_and_hash()
    {
        var store = NewStore();
        var content = Content(300_000);
        var result = await store.PutAsync(Key, new MemoryStream(content), SHA256.HashData(content), CancellationToken.None);

        Assert.True(result.Succeeded);
        Assert.Equal(content.Length, store.Head(Key)!.Size);
        await using var stream = store.Open(Key)!;
        var read = new MemoryStream();
        await stream.CopyToAsync(read);
        Assert.Equal(content, read.ToArray());
    }

    [Fact]
    public async Task Put_on_an_existing_key_is_refused_and_the_original_stays()
    {
        var store = NewStore();
        var original = Content(1000, 1);
        Assert.True((await store.PutAsync(Key, new MemoryStream(original), null, CancellationToken.None)).Succeeded);

        var second = await store.PutAsync(Key, new MemoryStream(Content(1000, 2)), null, CancellationToken.None);

        Assert.Equal(PutRefusal.AlreadyExists, second.Refusal);
        await using var stream = store.Open(Key)!;
        var read = new MemoryStream();
        await stream.CopyToAsync(read);
        Assert.Equal(original, read.ToArray());
        Assert.Empty(Directory.EnumerateFiles(_dirs.Options().TempDirectory));
    }

    [Fact]
    public async Task Concurrent_puts_on_one_key_have_exactly_one_winner()
    {
        var store = NewStore();
        var results = await Task.WhenAll(Enumerable.Range(0, 16).Select(i =>
            Task.Run(() => store.PutAsync(Key, new MemoryStream(Content(50_000, i)), null, CancellationToken.None))));

        Assert.Equal(1, results.Count(r => r.Succeeded));
        Assert.Equal(15, results.Count(r => r.Refusal == PutRefusal.AlreadyExists));
        var winner = results.Single(r => r.Succeeded).Object!;
        await using var stream = store.Open(Key)!;
        Assert.Equal(winner.Sha256, await SHA256.HashDataAsync(stream));
    }

    [Fact]
    public async Task A_wrong_hash_is_refused_and_nothing_is_stored()
    {
        var store = NewStore();
        var result = await store.PutAsync(Key, new MemoryStream(Content(1000)), new byte[32], CancellationToken.None);

        Assert.Equal(PutRefusal.HashMismatch, result.Refusal);
        Assert.Null(store.Head(Key));
        Assert.False(File.Exists(ObjectKeys.PathOf(_dirs.Options().DataRoot, Key)));
    }

    [Fact]
    public async Task An_object_over_the_limit_is_refused_and_nothing_is_stored()
    {
        var store = NewStore();
        var result = await store.PutAsync(Key, new MemoryStream(new byte[_dirs.Options().MaxObjectBytes + 1]), null, CancellationToken.None);

        Assert.Equal(PutRefusal.TooLarge, result.Refusal);
        Assert.Null(store.Head(Key));
        Assert.Empty(Directory.EnumerateFiles(_dirs.Options().TempDirectory));
    }

    [Theory]
    [InlineData("../etc/passwd")]
    [InlineData("tenants/../../x")]
    [InlineData("/absolute")]
    [InlineData("tenants//double")]
    [InlineData("tenants/.hidden")]
    [InlineData(".incoming/x.part")]
    [InlineData("tenants\\back")]
    [InlineData("tenants/with space")]
    [InlineData("")]
    public async Task Invalid_keys_are_refused(string key)
    {
        var store = NewStore();
        var result = await store.PutAsync(key, new MemoryStream([1, 2, 3]), null, CancellationToken.None);
        Assert.Equal(PutRefusal.InvalidKey, result.Refusal);
    }

    [Fact]
    public async Task List_returns_keys_under_a_prefix_in_order_with_paging()
    {
        var store = NewStore();
        foreach (var name in new[] { "a/2", "a/1", "a/3", "b/1", "ab/1" })
        {
            await store.PutAsync(name, new MemoryStream([1]), null, CancellationToken.None);
        }

        Assert.Equal(["a/1", "a/2", "a/3"], store.List("a/", null, 10).Select(o => o.Key));
        Assert.Equal(["a/2", "a/3"], store.List("a/", "a/1", 10).Select(o => o.Key));
        Assert.Equal(["a/1", "a/2", "a/3", "ab/1", "b/1"], store.List("", null, 10).Select(o => o.Key));
    }

    /// <summary>
    /// A crash at every point of a write: after restart and recovery the object either does not exist (and can be written
    /// again) or exists completely with the right hash. A half object never counts as existing.
    /// </summary>
    [Theory]
    [InlineData("TempWritten", false)]
    [InlineData("TempFlushed", false)]
    [InlineData("Renamed", true)]
    [InlineData("DirectoryFlushed", true)]
    [InlineData("Recorded", true)]
    [InlineData("Sealed", true)]
    public async Task A_crash_during_put_never_leaves_a_half_object(string stageName, bool existsAfterRecovery)
    {
        var stage = Enum.Parse<PutStage>(stageName);
        var content = Content(2_000_000);
        var sha = SHA256.HashData(content);
        var crashing = NewStore();
        crashing.CrashHook = reached => reached == stage ? throw new SimulatedCrashException(stage) : ValueTask.CompletedTask;
        await Assert.ThrowsAsync<SimulatedCrashException>(() => crashing.PutAsync(Key, new MemoryStream(content), sha, CancellationToken.None));

        var restarted = NewStore();
        await restarted.RecoverAsync(CancellationToken.None);

        Assert.Empty(Directory.EnumerateFiles(_dirs.Options().TempDirectory));
        var head = restarted.Head(Key);
        if (existsAfterRecovery)
        {
            Assert.NotNull(head);
            Assert.Equal(content.Length, head.Size);
            Assert.Equal(sha, head.Sha256);
            await using var stream = restarted.Open(Key)!;
            Assert.Equal(sha, await SHA256.HashDataAsync(stream));
        }
        else
        {
            Assert.Null(head);
            Assert.True((await restarted.PutAsync(Key, new MemoryStream(content), sha, CancellationToken.None)).Succeeded);
        }
    }

    [Fact]
    public async Task Recovery_removes_a_half_written_temporary_file()
    {
        var options = _dirs.Options();
        var store = NewStore();
        await File.WriteAllBytesAsync(Path.Combine(options.TempDirectory, "0123.part"), Content(1234));

        var report = await store.RecoverAsync(CancellationToken.None);

        Assert.Equal(1, report.TemporaryFilesRemoved);
        Assert.Empty(store.List("", null, 10));
    }

    [Fact]
    public async Task Recovery_seals_objects_that_were_stored_but_not_sealed()
    {
        var sealer = new RecordingSealer { Fail = true };
        var store = NewStore(sealer);
        Assert.True((await store.PutAsync(Key, new MemoryStream([1, 2, 3]), null, CancellationToken.None)).Succeeded);
        Assert.False(store.Head(Key)!.Sealed);

        sealer.Fail = false;
        var report = await NewStore(sealer).RecoverAsync(CancellationToken.None);

        Assert.Equal(1, report.ObjectsSealed);
        Assert.True(NewStore(sealer).Head(Key)!.Sealed);
        Assert.Equal([Key, Key], sealer.Calls);
    }

    private sealed class RecordingSealer : IObjectSealer
    {
        public bool Fail { get; set; }
        public List<string> Calls { get; } = [];
        public bool Enabled => true;

        public Task SealAsync(string key, CancellationToken cancellationToken)
        {
            Calls.Add(key);
            return Fail ? throw new IOException("simulated") : Task.CompletedTask;
        }

        public Task UnsealAsync(string key, CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
