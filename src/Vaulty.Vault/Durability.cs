using System.Runtime.InteropServices;

namespace Vaulty.Vault;

/// <summary>Atomic moves that never replace, and flushing a directory entry to disk so a rename survives a power loss (Linux).</summary>
internal static partial class Durability
{
    private const int ORdOnly = 0;
    private const int ODirectory = 0x10000;
    private const int OCloExec = 0x80000;

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int open(string path, int flags);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int fsync(int fd);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int close(int fd);

    private const int AtFdCwd = -100;
    private const uint RenameNoReplace = 1;
    private const int EExist = 17;
    private const int EInval = 22;
    private const int ENoSys = 38;
    private const int ENotSup = 95;

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int renameat2(int oldDirFd, string oldPath, int newDirFd, string newPath, uint flags);

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int link(string oldPath, string newPath);

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int unlink(string path);

    /// <summary>
    /// Moves <paramref name="source"/> to <paramref name="destination"/> only when nothing is there, as one atomic step:
    /// of several writers racing for one name exactly one gets it. Returns false when the destination exists.
    /// .NET's File.Move without overwrite checks and then renames on Linux, which lets a second writer replace the
    /// first; renameat2 with RENAME_NOREPLACE decides in the kernel, and where a file system lacks it, link(2) does.
    /// </summary>
    public static bool MoveNoReplace(string source, string destination)
    {
        if (!OperatingSystem.IsLinux())
        {
            // Elsewhere (development) a move without replace is already exclusive (MoveFileEx without the replace flag).
            try
            {
                File.Move(source, destination, overwrite: false);
                return true;
            }
            catch (IOException) when (File.Exists(destination))
            {
                return false;
            }
        }
        if (renameat2(AtFdCwd, source, AtFdCwd, destination, RenameNoReplace) == 0) return true;
        var error = Marshal.GetLastPInvokeError();
        if (error == EExist) return false;
        if (error is not (EInval or ENoSys or ENotSup)) throw new IOException($"Cannot move '{source}' to '{destination}' (errno {error}).");
        if (link(source, destination) != 0)
        {
            error = Marshal.GetLastPInvokeError();
            if (error == EExist) return false;
            throw new IOException($"Cannot link '{source}' to '{destination}' (errno {error}).");
        }
        _ = unlink(source);
        return true;
    }

    public static void FlushDirectory(string directory)
    {
        if (!OperatingSystem.IsLinux()) return;
        var fd = open(directory, ORdOnly | ODirectory | OCloExec);
        if (fd < 0) throw new IOException($"Cannot open directory '{directory}' to flush it (errno {Marshal.GetLastPInvokeError()}).");
        try
        {
            if (fsync(fd) != 0) throw new IOException($"Cannot flush directory '{directory}' (errno {Marshal.GetLastPInvokeError()}).");
        }
        finally
        {
            _ = close(fd);
        }
    }
}

/// <summary>Options for a new file that only the service user can read and write (0600 on Linux).</summary>
internal static class PrivateFile
{
    public static FileStreamOptions CreateOptions(FileOptions options)
    {
        var result = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None, Options = options };
        if (!OperatingSystem.IsWindows()) result.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        return result;
    }
}
