using System.Runtime.InteropServices;
using Vaulty.Vault;

// vaulty-vault-seal seal|unseal <data root> <object key>
//
// Sets or clears the immutable flag (FS_IMMUTABLE_FL) on one stored object. The storage service seals each object after
// writing it and unseals only an object it has decided to delete under its lock rules. This is the only program on a vault that holds
// CAP_LINUX_IMMUTABLE (a file capability set by the installer). It refuses keys that are not valid object keys, paths that resolve outside the data root, symbolic
// links and anything that is not a regular file.

if (!OperatingSystem.IsLinux())
{
    Console.Error.WriteLine("vaulty-vault-seal runs on Linux only.");
    return 2;
}
if (args.Length != 3 || args[0] is not ("seal" or "unseal"))
{
    Console.Error.WriteLine("Usage: vaulty-vault-seal seal|unseal <data root> <object key>");
    return 2;
}
if (!ObjectKeys.IsValid(args[2]))
{
    Console.Error.WriteLine("Invalid object key.");
    return 2;
}

var root = Native.RealPath(args[1]);
var target = Native.RealPath(ObjectKeys.PathOf(args[1], args[2]));
if (root is null || target is null)
{
    Console.Error.WriteLine("The data root or the object does not exist.");
    return 1;
}
if (!target.StartsWith(root.TrimEnd('/') + "/", StringComparison.Ordinal) || target != Path.Combine(root, args[2]))
{
    Console.Error.WriteLine("The object resolves outside the data root.");
    return 1;
}
return Native.SetImmutable(target, args[0] == "seal");

internal static partial class Native
{
    private const int ORdOnly = 0;
    private const int ONoFollow = 0x20000;
    private const int OCloExec = 0x80000;
    private const ulong FsIocGetFlags = 0x80086601;
    private const ulong FsIocSetFlags = 0x40086602;
    private const int FsImmutableFl = 0x10;

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int open(string path, int flags);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int close(int fd);

    [LibraryImport("libc", EntryPoint = "ioctl", SetLastError = true)]
    private static partial int Ioctl(int fd, ulong request, ref int flags);

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial IntPtr realpath(string path, IntPtr resolved);

    [LibraryImport("libc")]
    private static partial void free(IntPtr pointer);

    public static string? RealPath(string path)
    {
        var resolved = realpath(path, IntPtr.Zero);
        if (resolved == IntPtr.Zero) return null;
        try
        {
            return Marshal.PtrToStringUTF8(resolved);
        }
        finally
        {
            free(resolved);
        }
    }

    public static int SetImmutable(string path, bool immutable)
    {
        if ((File.GetAttributes(path) & FileAttributes.Directory) != 0)
        {
            Console.Error.WriteLine("Not a regular file.");
            return 1;
        }
        var fd = open(path, ORdOnly | ONoFollow | OCloExec);
        if (fd < 0)
        {
            Console.Error.WriteLine($"Cannot open the object (errno {Marshal.GetLastPInvokeError()}).");
            return 1;
        }
        try
        {
            var flags = 0;
            if (Ioctl(fd, FsIocGetFlags, ref flags) != 0)
            {
                Console.Error.WriteLine($"Cannot read the flags (errno {Marshal.GetLastPInvokeError()}).");
                return 1;
            }
            flags = immutable ? flags | FsImmutableFl : flags & ~FsImmutableFl;
            if (Ioctl(fd, FsIocSetFlags, ref flags) != 0)
            {
                Console.Error.WriteLine($"Cannot change the immutable flag (errno {Marshal.GetLastPInvokeError()}); does the helper hold CAP_LINUX_IMMUTABLE?");
                return 1;
            }
            return 0;
        }
        finally
        {
            _ = close(fd);
        }
    }
}
