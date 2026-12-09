using System.Globalization;

namespace Vaulty.Cli;

/// <summary>One of the three disks of a Vaulty host: what it is for, where it is mounted and its smallest accepted size.</summary>
/// <param name="MinimumBytes">
/// The nominal size with some room: a disk sized "64 GB" in decimal gigabytes is smaller than one sized in binary
/// gigabytes, and both are accepted.
/// </param>
public sealed record DiskRequirement(string Role, string Title, int NominalGb, long MinimumBytes, string MountPoint, string? MapperName)
{
    public string Nominal => $"{NominalGb} GB";
}

public sealed record BlockDevice(string Name, string Type, long Size);

/// <summary>
/// The disk layout of a Vaulty host: a system disk, a disk for PostgreSQL and a disk for the temporary work space. A new
/// installation refuses to start without it; an existing installation with one disk gets a warning and a migration path.
/// </summary>
public static class DiskLayout
{
    public static readonly DiskRequirement System = new("system", "system disk", 64, 60_000_000_000, "/", null);
    public static readonly DiskRequirement Postgres = new("postgresql", "PostgreSQL disk", 256, 240_000_000_000, Paths.Data, "vaulty-data");
    public static readonly DiskRequirement Staging = new("staging", "work space disk", 128, 120_000_000_000, Paths.Staging, "vaulty-staging");
    public static readonly IReadOnlyList<DiskRequirement> All = [System, Postgres, Staging];

    public const string MigrationHint = "See \"Moving to three disks\" in the installation guide (deploy/install/README.md).";

    public static string Explanation =>
        $"A new Vaulty installation needs three disks: a system disk of {System.Nominal} (/), an empty disk of {Postgres.Nominal} for PostgreSQL " +
        $"({Postgres.MountPoint}) and an empty disk of {Staging.Nominal} for the work space ({Staging.MountPoint}). Separate disks keep a growing database " +
        "from filling the system, and let each one be enlarged on its own. Add the two disks to this host and name them in the answers file " +
        "(disks.postgresql and disks.staging) or in the wizard.";

    /// <summary>The problems that stop a new installation on this host, none when the layout is right.</summary>
    public static async Task<IReadOnlyList<string>> CheckNewAsync(IHostShell shell, InstallAnswers answers, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(shell);
        ArgumentNullException.ThrowIfNull(answers);
        if (answers.DataDisk is null || answers.StagingDisk is null)
        {
            var named = answers.DataDisk is null && answers.StagingDisk is null ? "only the system disk was named" : $"only {answers.DataDisk ?? answers.StagingDisk} was named";
            return [$"{Explanation} ({named}.)"];
        }
        var problems = new List<string>();
        var system = await SystemDiskAsync(shell, ct).ConfigureAwait(false);
        if (system.Size < System.MinimumBytes)
        {
            problems.Add($"The system disk is {Gb(system.Size)}; at least {System.Nominal} is needed.");
        }
        if (string.Equals(answers.DataDisk, answers.StagingDisk, StringComparison.Ordinal))
        {
            problems.Add($"The PostgreSQL disk and the work space disk are both {answers.DataDisk}; they must be two different disks.");
            return problems;
        }
        foreach (var (requirement, device) in new[] { (Postgres, answers.DataDisk), (Staging, answers.StagingDisk) })
        {
            problems.AddRange(await CheckDeviceAsync(shell, requirement, device, system.Name, answers.Environment == "development", ct).ConfigureAwait(false));
        }
        return problems;
    }

    private static async Task<IReadOnlyList<string>> CheckDeviceAsync(IHostShell shell, DiskRequirement requirement, string device, string? systemDisk, bool development,
        CancellationToken ct)
    {
        var what = $"The {requirement.Title} {device}";
        var info = await DescribeAsync(shell, device, ct).ConfigureAwait(false);
        if (info is null) return [$"{what} does not exist on this host."];
        // Loop devices stand in for disks on a test runner; a real host gets real disks.
        if (info.Type != "disk" && !(development && info.Type == "loop"))
        {
            var kind = info.Type switch
            {
                "part" => "a partition", "loop" => "a loop device", "lvm" => "a logical volume", "crypt" => "an encrypted volume", "rom" => "a CD or DVD drive",
                _ => $"a {info.Type}",
            };
            return [$"{what} is {kind}, not a whole disk; give a disk such as /dev/sdb."];
        }
        if (info.Name == systemDisk) return [$"{what} is the system disk; give an empty, separate disk."];
        var problems = new List<string>();
        if (info.Size < requirement.MinimumBytes) problems.Add($"{what} is {Gb(info.Size)}; at least {requirement.Nominal} is needed.");
        var tree = await shell.RunAsync("lsblk", ["-nr", "-o", "NAME,MOUNTPOINTS", device], cancellationToken: ct).ConfigureAwait(false);
        var rows = tree.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(r => r.Split(' ', 2)).ToList();
        var ours = requirement.MapperName;
        if (rows.Count(r => r[0] != ours) > 1) problems.Add($"{what} has partitions; Vaulty uses a whole, empty disk.");
        foreach (var row in rows.Where(r => r.Length == 2 && r[1].Trim().Length > 0))
        {
            var mounted = row[1].Trim().Replace("\\x0a", ", ", StringComparison.Ordinal);
            if (mounted != requirement.MountPoint) problems.Add($"{what} is in use (mounted at {mounted}).");
        }
        // Vaulty formats only an empty disk, or one it formatted itself in an earlier run that did not finish.
        var type = await shell.RunAsync("blkid", ["-p", "-o", "value", "-s", "TYPE", device], cancellationToken: ct).ConfigureAwait(false);
        if (type.Succeeded && type.Output.Trim().Length > 0)
        {
            var label = (await shell.RunAsync("blkid", ["-p", "-o", "value", "-s", "LABEL", device], cancellationToken: ct).ConfigureAwait(false)).Output.Trim();
            if (label != ours)
            {
                problems.Add($"{what} holds data ({type.Output.Trim()}{(label.Length > 0 ? $", label {label}" : "")}). Vaulty formats only an empty disk; " +
                             $"if everything on it may be erased, clear it first with: wipefs -a {device}");
            }
        }
        return problems;
    }

    /// <summary>The whole disk below a block device (through partitions, LVM and LUKS), or null when there is none.</summary>
    public static async Task<BlockDevice?> DescribeAsync(IHostShell shell, string device, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(shell);
        var result = await shell.RunAsync("lsblk", ["-bndr", "-o", "NAME,TYPE,SIZE", device], cancellationToken: ct).ConfigureAwait(false);
        if (!result.Succeeded) return null;
        var parts = result.Output.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length == 3 && long.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var size) ? new BlockDevice(parts[0], parts[1], size) : null;
    }

    /// <summary>The disk that holds /: its name and size, or the size of the root file system when the disk cannot be found.</summary>
    public static async Task<(string? Name, long Size)> SystemDiskAsync(IHostShell shell, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(shell);
        var source = (await shell.RunAsync("findmnt", ["-n", "-o", "SOURCE", "/"], cancellationToken: ct).ConfigureAwait(false)).Output.Trim();
        if (source.Length > 0)
        {
            // -s walks from the root file system down to the disks it lives on.
            var chain = await shell.RunAsync("lsblk", ["-bnrs", "-o", "NAME,TYPE,SIZE", source], cancellationToken: ct).ConfigureAwait(false);
            foreach (var row in chain.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var parts = row.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length == 3 && parts[1] == "disk" && long.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var size)) return (parts[0], size);
            }
        }
        var df = (await shell.RunAsync("df", ["-B1", "--output=size", "/"], cancellationToken: ct).ConfigureAwait(false)).Output.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        return (null, df.Length >= 2 && long.TryParse(df[^1].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var fs) ? fs : 0);
    }

    /// <summary>
    /// The layout of an installed host: which of the PostgreSQL and work space directories are a file system of their own.
    /// Empty when the host has the three disks; otherwise one line per directory that shares the system disk.
    /// </summary>
    public static async Task<IReadOnlyList<string>> SharedWithSystemAsync(IHostShell shell, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(shell);
        var shared = new List<string>();
        foreach (var requirement in new[] { Postgres, Staging })
        {
            var target = (await shell.RunAsync("findmnt", ["-n", "-o", "TARGET", "-T", requirement.MountPoint], cancellationToken: ct).ConfigureAwait(false)).Output.Trim();
            if (target != requirement.MountPoint) shared.Add($"{requirement.MountPoint} is on the system disk, not on a {requirement.Title} of its own");
        }
        return shared;
    }

    public static string Gb(long bytes) => $"{(bytes / 1e9).ToString("0.#", CultureInfo.InvariantCulture)} GB";
}
