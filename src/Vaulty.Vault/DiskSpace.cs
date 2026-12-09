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
        var drive = new DriveInfo(Path.GetFullPath(options.DataRoot));
        return (drive.AvailableFreeSpace, drive.TotalSize);
    }
}
