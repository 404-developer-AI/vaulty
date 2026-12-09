using Vaulty.Vault;

// vaulty-vault-keys create|release|cancel|destroy <tenant id>
// vaulty-vault-keys <verb>-<tenant id>      the same, as the instance of the unit vaulty-vault-keys@.service
//
// Manages the key volume of one tenant: a ZFS dataset of its own, with its own snapshots, mounted where the vault keeps
// the tenant's key files. Destroying it removes the key files and every snapshot of them at once (crypto-shredding), and
// is refused until the release started at least the configured waiting period ago; cancel clears the release. The
// dataset, mount point, owner and waiting period come from /etc/vaulty-vault/keys.conf, a file only root may change.

const string ConfigPath = "/etc/vaulty-vault/keys.conf";

if (!OperatingSystem.IsLinux())
{
    Console.Error.WriteLine("vaulty-vault-keys runs on Linux only.");
    return 2;
}
// The systemd unit passes its instance name, "<verb>-<tenant id>", as one argument.
if (args.Length == 1 && args[0].IndexOf('-', StringComparison.Ordinal) is > 0 and var dash)
{
    args = [args[0][..dash], args[0][(dash + 1)..]];
}
if (args.Length != 2)
{
    Console.Error.WriteLine("Usage: vaulty-vault-keys create|release|cancel|destroy <tenant id>");
    return 2;
}
if (Environment.UserName != "root")
{
    Console.Error.WriteLine("vaulty-vault-keys runs as root (as its systemd unit).");
    return 2;
}
const UnixFileMode Writable = UnixFileMode.GroupWrite | UnixFileMode.OtherWrite;
if (!File.Exists(ConfigPath) || (File.GetUnixFileMode(ConfigPath) & Writable) != 0
    || (File.GetUnixFileMode(Path.GetDirectoryName(ConfigPath)!) & Writable) != 0)
{
    Console.Error.WriteLine($"{ConfigPath} is missing or writable by others than its owner.");
    return 2;
}
KeyHelperConfig config;
try
{
    config = KeyHelperConfig.Parse(File.ReadAllText(ConfigPath));
}
catch (FormatException e)
{
    Console.Error.WriteLine($"{ConfigPath}: {e.Message}");
    return 2;
}
return await new KeyHelper(config, new ProcessCommandRunner(), TimeProvider.System).RunAsync(args[0], args[1], Console.Error);
