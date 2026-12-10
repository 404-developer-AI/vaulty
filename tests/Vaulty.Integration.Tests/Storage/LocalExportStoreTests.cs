using Vaulty.Core.Abstractions;
using Vaulty.Infrastructure.Restore;

namespace Vaulty.Integration.Tests.Storage;

public sealed class LocalExportStoreTests
{
    private const UnixFileMode GroupShared = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                                             | UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute;

    [Fact]
    public async Task Exports_land_in_directories_the_web_app_can_read_without_a_set_group_id_bit()
    {
        var root = Path.Combine(Path.GetTempPath(), "vaulty-exports-" + Guid.NewGuid().ToString("N"), "staging", "exports");
        try
        {
            var store = new LocalExportStore(root);
            var key = $"tenants/{Guid.NewGuid():D}/exports/{Guid.NewGuid():N}.zip";
            await store.PutAsync(key, new MemoryStream([1, 2, 3]), new ObjectPutOptions(null, FailIfExists: false));
            Assert.Equal(3, (await store.HeadAsync(key))!.Size);
            if (!OperatingSystem.IsWindows())
            {
                // The services' sandbox refuses the set-group-id bit (RestrictSUIDSGID) and their umask is 0077: every
                // directory the store makes gets group access explicitly, and the zip is readable by the group.
                for (var directory = Path.GetDirectoryName(Path.Combine(root, key))!; directory.Length >= root.Length; directory = Path.GetDirectoryName(directory)!)
                {
                    Assert.Equal(GroupShared, File.GetUnixFileMode(directory));
                }
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead, File.GetUnixFileMode(Path.Combine(root, key)));
            }
            await store.DeleteAsync(key);
            Assert.Null(await store.HeadAsync(key));
        }
        finally
        {
            Directory.Delete(Path.GetDirectoryName(Path.GetDirectoryName(root))!, recursive: true);
        }
    }
}
