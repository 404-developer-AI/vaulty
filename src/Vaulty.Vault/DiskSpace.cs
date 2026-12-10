namespace Vaulty.Vault;

/// <summary>The size and free space of the file system that holds the objects.</summary>
public interface IDiskSpace
{
    (long FreeBytes, long TotalBytes) Measure();
}

/// <summary>The real file system under the data root.</summary>
public sealed class DriveDiskSpace(VaultOptions options) : IDiskSpace
{
    public (long FreeBytes, long TotalBytes) Measure()
    {
        var drive = DriveOf(Path.GetFullPath(options.DataRoot));
        return (drive.AvailableFreeSpace, drive.TotalSize);
    }

    /// <summary>
    /// The file system a path is on. On Linux a drive is a mount point, and a directory that is not one itself has no
    /// drive of its own: take the mount point with the longest prefix of the path.
    /// </summary>
    internal static DriveInfo DriveOf(string path)
    {
        if (OperatingSystem.IsWindows()) return new DriveInfo(path);
        var full = path.TrimEnd('/') + "/";
        var (best, length) = (new DriveInfo("/"), 1);
        foreach (var drive in DriveInfo.GetDrives())
        {
            var root = drive.RootDirectory.FullName.TrimEnd('/') + "/";
            if (root.Length > length && full.StartsWith(root, StringComparison.Ordinal)) (best, length) = (drive, root.Length);
        }
        return best;
    }
}
