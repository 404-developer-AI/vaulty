using System.Diagnostics;

namespace Vaulty.Vault;

/// <summary>Sets the immutable flag on a stored object, so even the storage service cannot change or remove it.</summary>
public interface IObjectSealer
{
    /// <summary>False when sealing is turned off (development and tests only).</summary>
    bool Enabled { get; }

    Task SealAsync(string key, CancellationToken cancellationToken);
}

/// <summary>No sealing: for development on Windows and for tests. A vault never runs with it (<c>vaulty doctor</c>).</summary>
public sealed class NoSealer : IObjectSealer
{
    public bool Enabled => false;

    public Task SealAsync(string key, CancellationToken cancellationToken) => Task.CompletedTask;
}

/// <summary>
/// Runs the seal helper, the only program on the vault with CAP_LINUX_IMMUTABLE. The service itself never holds that
/// capability, so a compromised service cannot clear the flag of an object.
/// </summary>
public sealed class HelperSealer(string helperPath, string dataRoot) : IObjectSealer
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    public bool Enabled => true;

    public async Task SealAsync(string key, CancellationToken cancellationToken)
    {
        var start = new ProcessStartInfo(helperPath) { RedirectStandardError = true, UseShellExecute = false };
        start.ArgumentList.Add("seal");
        start.ArgumentList.Add(dataRoot);
        start.ArgumentList.Add(key);
        using var process = Process.Start(start) ?? throw new IOException("The seal helper did not start.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(Timeout);
        var error = process.StandardError.ReadToEndAsync(timeout.Token);
        try
        {
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            process.Kill();
            throw new IOException($"The seal helper did not finish for '{key}'.");
        }
        if (process.ExitCode != 0)
        {
            throw new IOException($"The seal helper failed for '{key}' (exit {process.ExitCode}): {(await error.ConfigureAwait(false)).Trim()}");
        }
    }
}
