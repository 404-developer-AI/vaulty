using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;

namespace Vaulty.Vault;

public interface IPoolInspector
{
    /// <summary>The pool, or null when no pool is configured or it cannot be read.</summary>
    Task<PoolInfo?> InspectAsync(CancellationToken cancellationToken);

    /// <summary>The output of <c>zpool status -p</c> for the pool, or null when there is no pool (development).</summary>
    Task<string?> StatusAsync(CancellationToken cancellationToken) => Task.FromResult<string?>(null);

    /// <summary>The snapshots of <paramref name="datasets"/> (<c>dataset@name</c>), or null when they cannot be listed.</summary>
    Task<IReadOnlyCollection<string>?> SnapshotsAsync(IReadOnlyList<string> datasets, CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyCollection<string>?>(null);
}

/// <summary>Reads a ZFS pool with <c>zpool</c> and <c>zfs</c>. Without a configured pool (development) it reports nothing.</summary>
public sealed class ZpoolInspector(VaultOptions options, ILogger<ZpoolInspector> logger) : IPoolInspector
{
    public async Task<PoolInfo?> InspectAsync(CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(options.Pool) || !OperatingSystem.IsLinux()) return null;
        var (exit, output) = await RunAsync("zpool", ["list", "-H", "-p", "-o", "name,health,size,alloc,free", options.Pool], cancellationToken).ConfigureAwait(false);
        return exit != 0 ? new PoolInfo(options.Pool, "UNAVAILABLE", 0, 0, 0) : Parse(output);
    }

    public async Task<string?> StatusAsync(CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(options.Pool) || !OperatingSystem.IsLinux()) return null;
        var (exit, output) = await RunAsync("zpool", ["status", "-p", options.Pool], cancellationToken).ConfigureAwait(false);
        return exit == 0 ? output : null;
    }

    public async Task<IReadOnlyCollection<string>?> SnapshotsAsync(IReadOnlyList<string> datasets, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(options.Pool) || !OperatingSystem.IsLinux() || datasets.Count == 0) return null;
        var (exit, output) = await RunAsync("zfs", ["list", "-H", "-t", "snapshot", "-o", "name", "-d", "1", .. datasets], cancellationToken).ConfigureAwait(false);
        return exit == 0 ? output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToHashSet(StringComparer.Ordinal) : null;
    }

    private async Task<(int Exit, string Output)> RunAsync(string program, string[] arguments, CancellationToken cancellationToken)
    {
        try
        {
            var start = new ProcessStartInfo(program, arguments)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            using var process = Process.Start(start)!;
            var output = await process.StandardOutput.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
            await process.StandardError.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            return (process.ExitCode, output);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException)
        {
            logger.LogWarning(ex, "Cannot run {Program} for pool {Pool}", program, options.Pool);
            return (-1, "");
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

/// <summary>What <c>zpool status -p</c> says about the last scrub and the error counters of the devices.</summary>
/// <param name="Scan">The scan line as ZFS writes it (identifies one scrub), or null when the pool was never scrubbed.</param>
/// <param name="ScrubRunning">A scrub is in progress.</param>
/// <param name="ScrubErrors">Errors the last finished scrub could not repair.</param>
/// <param name="ScrubRepairedBytes">Bytes the last finished scrub repaired from parity (damage found on a disk).</param>
/// <param name="DeviceErrors">Devices with read, write or checksum errors, as "name (read/write/checksum)".</param>
/// <param name="DataErrors">The "errors:" line names permanent data errors.</param>
/// <param name="ScrubFinishedAt">When the last scrub finished, if ZFS says so.</param>
public sealed partial record PoolScrubStatus(string? Scan, bool ScrubRunning, long ScrubErrors, long ScrubRepairedBytes, IReadOnlyList<string> DeviceErrors,
    bool DataErrors, DateTimeOffset? ScrubFinishedAt)
{
    public bool HasErrors => ScrubErrors > 0 || ScrubRepairedBytes > 0 || DeviceErrors.Count > 0 || DataErrors;

    public static PoolScrubStatus Parse(string status)
    {
        ArgumentNullException.ThrowIfNull(status);
        var lines = status.Replace("\r", "", StringComparison.Ordinal).Split('\n');
        string? scan = null;
        var running = false;
        long errors = 0, repaired = 0;
        DateTimeOffset? finished = null;
        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i].Trim();
            if (!line.StartsWith("scan:", StringComparison.Ordinal)) continue;
            scan = line["scan:".Length..].Trim();
            if (scan.StartsWith("none requested", StringComparison.Ordinal)) scan = null;
            else if (scan.Contains("in progress", StringComparison.Ordinal)) running = true;
            else if (ScrubLine().Match(scan) is { Success: true } m)
            {
                repaired = Size(m.Groups["repaired"].Value);
                errors = long.Parse(m.Groups["errors"].Value, CultureInfo.InvariantCulture);
                if (DateTimeOffset.TryParseExact(Spaces().Replace(m.Groups["at"].Value.Trim(), " "), "ddd MMM d HH:mm:ss yyyy", CultureInfo.InvariantCulture,
                        DateTimeStyles.AssumeLocal, out var at))
                {
                    finished = at;
                }
            }
        }

        var devices = new List<string>();
        var inConfig = false;
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.StartsWith("NAME", StringComparison.Ordinal) && line.Contains("CKSUM", StringComparison.Ordinal))
            {
                inConfig = true;
                continue;
            }
            if (!inConfig) continue;
            // The device table ends at the first empty line.
            if (line.Length == 0 || line.StartsWith("errors:", StringComparison.Ordinal)) break;
            var fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length < 5) continue;
            long Count(string value) => long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : 1;
            var (read, write, checksum) = (Count(fields[2]), Count(fields[3]), Count(fields[4]));
            if (read + write + checksum > 0) devices.Add($"{fields[0]} ({read}/{write}/{checksum})");
        }

        var errorsLine = lines.Select(l => l.Trim()).FirstOrDefault(l => l.StartsWith("errors:", StringComparison.Ordinal)) ?? "";
        var dataErrors = errorsLine.Length > 0 && !errorsLine.Contains("No known data errors", StringComparison.Ordinal);
        return new PoolScrubStatus(scan, running, errors, repaired, devices, dataErrors, finished);
    }

    /// <summary>A size as ZFS prints it: bytes with -p ("4096"), or with a unit ("4.50M", "0B").</summary>
    internal static long Size(string value)
    {
        var match = SizeValue().Match(value.Trim());
        if (!match.Success) return 0;
        var number = double.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture);
        var power = match.Groups[2].Value.ToUpperInvariant() switch { "K" => 1, "M" => 2, "G" => 3, "T" => 4, "P" => 5, _ => 0 };
        return (long)(number * Math.Pow(1024, power));
    }

    [GeneratedRegex(@"^scrub repaired (?<repaired>\S+) in \S+ with (?<errors>\d+) errors on (?<at>.+)$")]
    private static partial Regex ScrubLine();

    [GeneratedRegex(@"^([0-9]+(?:\.[0-9]+)?)\s*([KMGTP]?)B?$", RegexOptions.IgnoreCase)]
    private static partial Regex SizeValue();

    [GeneratedRegex(@"\s+")]
    private static partial Regex Spaces();
}
