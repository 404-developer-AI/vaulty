namespace Vaulty.Cli;

/// <summary>Where everything lives on a Vaulty host.</summary>
public static class Paths
{
    public const string Root = "/opt/vaulty";
    public const string Releases = "/opt/vaulty/releases";
    public const string Current = "/opt/vaulty/current";
    public const string Previous = "/opt/vaulty/previous";
    public const string Etc = "/etc/vaulty";
    public const string Config = "/etc/vaulty/vaulty.json";
    public const string Credentials = "/etc/vaulty/credentials";
    public const string Lock = "/etc/vaulty/install.lock";
    public const string Lib = "/var/lib/vaulty";
    public const string State = "/var/lib/vaulty/state";
    public const string InstallState = "/var/lib/vaulty/state/install.json";
    public const string PendingReport = "/var/lib/vaulty/state/pending-report.cred";
    public const string Staging = "/var/lib/vaulty/staging";
    public const string Data = "/srv/vaulty-data";
    public const string PgData = "/srv/vaulty-data/postgresql/17/main";
    public const string PgConf = "/etc/postgresql/17/main";
    public const string Units = "/etc/systemd/system";

    /// <summary>The <c>vaulty</c> command on root's PATH, a link to the current release's CLI (it follows updates and rollbacks).</summary>
    public const string Command = "/usr/local/bin/vaulty";
    public const string CommandTarget = "/opt/vaulty/current/bin/vaulty";

    /// <summary>
    /// Puts <c>vaulty</c> on the PATH. A link that already points to the current release is left alone, and so is a file
    /// of the administrator's own at that path.
    /// </summary>
    public static void LinkCommand(IHostShell shell)
    {
        ArgumentNullException.ThrowIfNull(shell);
        var link = shell.ReadLink(Command);
        if (link == CommandTarget || (link is null && shell.FileExists(Command))) return;
        shell.Symlink(Command, CommandTarget);
    }

    /// <summary>
    /// The link for a host installed before Vaulty made it: set by the commands an administrator runs with the full path
    /// (status, doctor, update). Not being able to set it is no reason to fail those commands.
    /// </summary>
    public static void EnsureCommand(IHostShell shell)
    {
        ArgumentNullException.ThrowIfNull(shell);
        if (shell.ReadLink(Current) is null) return;
        try
        {
            LinkCommand(shell);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InstallException)
        {
            // Not root, or a file of the administrator's own at that path: leave it.
        }
    }

    /// <summary>Removes the <c>vaulty</c> link, only when it is Vaulty's own.</summary>
    public static void UnlinkCommand(IHostShell shell)
    {
        ArgumentNullException.ThrowIfNull(shell);
        if (shell.ReadLink(Command) == CommandTarget) shell.DeleteFile(Command);
    }

    /// <summary>Joins host paths with '/', whatever platform the CLI was built or tested on.</summary>
    public static string Join(params string[] parts) =>
        string.Join('/', parts.Select((p, i) => i == 0 ? p.TrimEnd('/') : p.Trim('/')).Where(p => p.Length > 0 || parts.Length == 1));

    public static string Parent(string path) => path[..path.TrimEnd('/').LastIndexOf('/')];

    public static string Credential(string name) => $"{Credentials}/{name}.cred";

    public static readonly string[] ServiceUsers = ["vaulty-web", "vaulty-api", "vaulty-worker", "vaulty-gc", "vaulty-migrator"];

    public static readonly string[] UnitTemplates =
    [
        "vaulty.target", "vaulty-migrate.service", "vaulty-web.service", "vaulty-api.service", "vaulty-worker@.service", "vaulty-gc.service",
        "vaulty-temporal.service", "vaulty-update-check.service", "vaulty-update-check.timer",
    ];

    /// <summary>The Vaulty services in start order (temporal first, gc last); stop order is the reverse.</summary>
    public static IReadOnlyList<string> Services(int workers) =>
        ["vaulty-temporal.service", "vaulty-api.service", "vaulty-web.service", .. Enumerable.Range(1, workers).Select(i => $"vaulty-worker@{i}.service"), "vaulty-gc.service"];
}
