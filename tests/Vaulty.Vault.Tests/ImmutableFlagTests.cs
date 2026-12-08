using System.Diagnostics;
using Microsoft.Extensions.Logging.Abstractions;

namespace Vaulty.Vault.Tests;

/// <summary>
/// The immutable flag for real: runs only on Linux when VAULTY_TEST_SEAL_HELPER names a seal helper that holds
/// CAP_LINUX_IMMUTABLE (CI sets this up on Ubuntu). The test process plays the service user: it owns the file and still
/// cannot change, replace or delete it.
/// </summary>
public sealed class ImmutableFlagTests : IDisposable
{
    private static readonly string? Helper = Environment.GetEnvironmentVariable("VAULTY_TEST_SEAL_HELPER");
    private readonly TempVaultDirs _dirs = new();
    private readonly List<string> _sealed = [];

    public void Dispose()
    {
        // Only root can clear the flag again; CI runs passwordless sudo.
        foreach (var path in _sealed)
        {
            using var process = Process.Start(new ProcessStartInfo("sudo", ["-n", "chattr", "-i", path]) { UseShellExecute = false });
            process?.WaitForExit();
        }
        _dirs.Dispose();
    }

    internal static bool Available => OperatingSystem.IsLinux() && !string.IsNullOrEmpty(Helper);

    [SealFact]
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    public async Task A_sealed_object_cannot_be_changed_or_deleted_by_the_service_user()
    {
        var options = _dirs.Options();
        var store = new FileObjectStore(options, new MetadataStore(options.MetadataPath), new HelperSealer(Helper!, options.DataRoot),
            TimeProvider.System, NullLogger<FileObjectStore>.Instance);
        const string key = "tenants/t/packs/ab/ab01.pack";
        var path = ObjectKeys.PathOf(options.DataRoot, key);

        var result = await store.PutAsync(key, new MemoryStream([1, 2, 3, 4]), null, CancellationToken.None);
        _sealed.Add(path);

        Assert.True(result.Succeeded);
        Assert.True(result.Object!.Sealed);
        Assert.Contains("i", Lsattr(path));
        Assert.ThrowsAny<UnauthorizedAccessException>(() => File.Delete(path));
        Assert.ThrowsAny<UnauthorizedAccessException>(() => File.OpenWrite(path).Dispose());
        Assert.ThrowsAny<UnauthorizedAccessException>(() => File.AppendAllText(path, "x"));
        Assert.ThrowsAny<Exception>(() => File.Move(path, path + ".moved"));
        Assert.ThrowsAny<Exception>(() => File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherWrite));
        Assert.Equal([1, 2, 3, 4], await File.ReadAllBytesAsync(path));
    }

    [SealFact]
    public async Task The_seal_helper_refuses_paths_outside_the_data_root()
    {
        var options = _dirs.Options();
        Directory.CreateDirectory(options.DataRoot);
        var outside = Path.Combine(_dirs.Root, "outside.txt");
        await File.WriteAllTextAsync(outside, "not an object");
        Directory.CreateDirectory(Path.Combine(options.DataRoot, "tenants"));
        File.CreateSymbolicLink(Path.Combine(options.DataRoot, "tenants", "link"), outside);

        foreach (var command in new[] { "seal", "unseal" })
        {
            foreach (var key in new[] { "tenants/link", "../outside.txt" })
            {
                using var process = Process.Start(new ProcessStartInfo(Helper!, [command, options.DataRoot, key]) { UseShellExecute = false, RedirectStandardError = true })!;
                await process.WaitForExitAsync();
                Assert.NotEqual(0, process.ExitCode);
            }
        }
        Assert.DoesNotContain("i", Lsattr(outside).Split(' ')[0]);
        File.Delete(outside);
    }

    [SealFact]
    public async Task A_sealed_object_is_unsealed_and_deleted_only_when_its_claims_have_ended()
    {
        var options = _dirs.Options();
        var clock = new Microsoft.Extensions.Time.Testing.FakeTimeProvider(DateTimeOffset.UtcNow);
        var metadata = new MetadataStore(options.MetadataPath);
        var store = new FileObjectStore(options, metadata, new HelperSealer(Helper!, options.DataRoot), clock, NullLogger<FileObjectStore>.Instance);
        var tenant = Guid.NewGuid();
        var key = $"{ObjectKeys.TenantPrefix(tenant)}packs/ab/ab02.pack";
        var path = ObjectKeys.PathOf(options.DataRoot, key);
        Assert.True((await store.PutAsync(key, new MemoryStream([5, 6, 7]), null, CancellationToken.None)).Object!.Sealed);
        _sealed.Add(path);
        new LockService(metadata, clock).Claim(tenant, Guid.NewGuid(), Guid.NewGuid(), clock.GetUtcNow().AddDays(7), [key]);

        Assert.Equal(DeleteOutcome.Locked, (await store.DeleteAsync(key, CancellationToken.None)).Outcome);
        Assert.Contains("i", Lsattr(path));

        clock.Advance(TimeSpan.FromDays(8));
        Assert.Equal(DeleteOutcome.Deletable, (await store.DeleteAsync(key, CancellationToken.None)).Outcome);
        Assert.False(File.Exists(path));
    }

    [Fact]
    public void Ci_on_linux_never_skips_the_immutable_flag_tests()
    {
        // A missing helper in CI would turn the tests above into silent skips.
        if (OperatingSystem.IsLinux() && Environment.GetEnvironmentVariable("CI") == "true") Assert.True(Available, "VAULTY_TEST_SEAL_HELPER is not set in CI.");
    }

    private static string Lsattr(string path)
    {
        using var process = Process.Start(new ProcessStartInfo("lsattr", ["-d", path]) { RedirectStandardOutput = true, UseShellExecute = false })!;
        var output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        return output.Split(' ')[0];
    }
}

/// <summary>A test that needs the real seal helper; skipped elsewhere (CI on Ubuntu always runs it).</summary>
public sealed class SealFactAttribute : FactAttribute
{
    public SealFactAttribute()
    {
        if (!ImmutableFlagTests.Available) Skip = "Needs Linux and VAULTY_TEST_SEAL_HELPER (a seal helper with CAP_LINUX_IMMUTABLE).";
    }
}
