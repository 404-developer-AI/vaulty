using System.Diagnostics;
using System.Globalization;

namespace Vaulty.Vault;

public interface IPoolInspector
{
    /// <summary>The pool, or null when no pool is configured or it cannot be read.</summary>
    Task<PoolInfo?> InspectAsync(CancellationToken cancellationToken);
}

/// <summary>Reads a ZFS pool with <c>zpool list</c>. Without a configured pool (development) it reports nothing.</summary>
public sealed class ZpoolInspector(VaultOptions options, ILogger<ZpoolInspector> logger) : IPoolInspector
{
    public async Task<PoolInfo?> InspectAsync(CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(options.Pool) || !OperatingSystem.IsLinux()) return null;
        try
        {
            var start = new ProcessStartInfo("zpool", ["list", "-H", "-p", "-o", "name,health,size,alloc,free", options.Pool])
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            using var process = Process.Start(start)!;
            var output = await process.StandardOutput.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            if (process.ExitCode != 0) return new PoolInfo(options.Pool, "UNAVAILABLE", 0, 0, 0);
            return Parse(output);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException)
        {
            logger.LogWarning(ex, "Cannot read pool {Pool}", options.Pool);
            return new PoolInfo(options.Pool, "UNAVAILABLE", 0, 0, 0);
        }
    }

    internal static PoolInfo? Parse(string output)
    {
        var fields = output.Trim().Split('\t');
        if (fields.Length < 5) return null;
        static long Number(string value) => long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : 0;
        return new PoolInfo(fields[0], fields[1], Number(fields[2]), Number(fields[3]), Number(fields[4]));
    }
}
