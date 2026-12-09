using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;

namespace Vaulty.Vault;

/// <summary>Thrown when the key helper refuses to destroy a tenant's key volume: its own waiting period has not passed.</summary>
public sealed class KeyVolumeRefusedException(string message) : Exception(message);

/// <summary>
/// The key files of each tenant (<c>tenants/{tenant}/keys/</c>) live on a volume of their own: a ZFS dataset per tenant,
/// with its own snapshots. Shredding a tenant destroys that volume together with its snapshots, so no copy of the wrapped
/// key stays behind on the vault, while every other tenant keeps its safety net. A separate helper does the work and
/// keeps its own waiting period: it destroys a volume only when its release started at least the helper's wait ago. A
/// compromised storage service can therefore not shred a tenant at once, and cancelling is always possible.
/// </summary>
public interface IKeyVolumes
{
    /// <summary>False during development and in tests without ZFS: key files then stay on the data volume.</summary>
    bool Enabled { get; }

    /// <summary>Creates the tenant's key volume when it does not exist yet. Called before the first key file is written.</summary>
    Task EnsureAsync(Guid tenant, CancellationToken cancellationToken);

    /// <summary>Starts the helper's own waiting period for the tenant (asking again keeps the first start).</summary>
    Task ReleaseAsync(Guid tenant, CancellationToken cancellationToken);

    /// <summary>Stops the helper's waiting period for the tenant.</summary>
    Task CancelAsync(Guid tenant, CancellationToken cancellationToken);

    /// <summary>Destroys the tenant's key volume and all its snapshots. Throws <see cref="KeyVolumeRefusedException"/> before the helper's wait has passed.</summary>
    Task DestroyAsync(Guid tenant, CancellationToken cancellationToken);
}

public sealed class NoKeyVolumes : IKeyVolumes
{
    public bool Enabled => false;

    public Task EnsureAsync(Guid tenant, CancellationToken cancellationToken) => Task.CompletedTask;

    public Task ReleaseAsync(Guid tenant, CancellationToken cancellationToken) => Task.CompletedTask;

    public Task CancelAsync(Guid tenant, CancellationToken cancellationToken) => Task.CompletedTask;

    public Task DestroyAsync(Guid tenant, CancellationToken cancellationToken) => Task.CompletedTask;
}

/// <summary>
/// Starts the key helper as a root systemd unit of its own, <c>{unit}@{verb}-{tenant}.service</c>, outside this
/// service: the helper then mounts the tenant's key volume where the whole host sees it, and the service keeps a tight
/// capability bounding set. A polkit rule set up by the installer allows the service user to start exactly these units.
/// The unit's exit status tells a refusal (<see cref="KeyHelper.ExitRefused"/>) from a failure.
/// </summary>
public sealed class SystemdKeyVolumes(string unit, ICommandRunner runner) : IKeyVolumes
{
    private readonly ConcurrentDictionary<Guid, bool> _ensured = new();

    public bool Enabled => true;

    public async Task EnsureAsync(Guid tenant, CancellationToken cancellationToken)
    {
        if (_ensured.ContainsKey(tenant)) return;
        await RunAsync("create", tenant, cancellationToken).ConfigureAwait(false);
        _ensured[tenant] = true;
    }

    public Task ReleaseAsync(Guid tenant, CancellationToken cancellationToken) => RunAsync("release", tenant, cancellationToken);

    public Task CancelAsync(Guid tenant, CancellationToken cancellationToken) => RunAsync("cancel", tenant, cancellationToken);

    public async Task DestroyAsync(Guid tenant, CancellationToken cancellationToken)
    {
        await RunAsync("destroy", tenant, cancellationToken).ConfigureAwait(false);
        _ensured.TryRemove(tenant, out _);
    }

    public static string UnitName(string unit, string verb, Guid tenant) => $"{unit}@{verb}-{tenant:D}.service";

    private async Task RunAsync(string verb, Guid tenant, CancellationToken cancellationToken)
    {
        var name = UnitName(unit, verb, tenant);
        // A oneshot unit: systemctl start returns when the helper has finished, and fails when it failed.
        var started = await runner.RunAsync("systemctl", ["start", name], cancellationToken).ConfigureAwait(false);
        if (started.ExitCode == 0) return;
        var shown = await runner.RunAsync("systemctl", ["show", "-p", "ExecMainStatus", "--value", name], cancellationToken).ConfigureAwait(false);
        var status = int.TryParse(shown.Output.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var s) ? s : -1;
        if (status == KeyHelper.ExitRefused)
        {
            throw new KeyVolumeRefusedException($"The key helper refused '{verb}' for tenant {tenant:D}: its own waiting period has not passed (see journalctl -u {name}).");
        }
        throw new IOException($"The key helper failed '{verb}' for tenant {tenant:D} (status {status}): {started.Error.Trim()} (see journalctl -u {name}).");
    }
}

/// <summary>Runs the key helper as a command (<c>vaulty-vault-keys</c> as root, for example through sudo). Kept for development set-ups.</summary>
public sealed class HelperKeyVolumes(string command) : IKeyVolumes
{
    private static readonly TimeSpan Timeout = TimeSpan.FromMinutes(2);
    private readonly ConcurrentDictionary<Guid, bool> _ensured = new();

    public bool Enabled => true;

    public async Task EnsureAsync(Guid tenant, CancellationToken cancellationToken)
    {
        if (_ensured.ContainsKey(tenant)) return;
        await RunAsync("create", tenant, cancellationToken).ConfigureAwait(false);
        _ensured[tenant] = true;
    }

    public Task ReleaseAsync(Guid tenant, CancellationToken cancellationToken) => RunAsync("release", tenant, cancellationToken);

    public Task CancelAsync(Guid tenant, CancellationToken cancellationToken) => RunAsync("cancel", tenant, cancellationToken);

    public async Task DestroyAsync(Guid tenant, CancellationToken cancellationToken)
    {
        await RunAsync("destroy", tenant, cancellationToken).ConfigureAwait(false);
        _ensured.TryRemove(tenant, out _);
    }

    private async Task RunAsync(string verb, Guid tenant, CancellationToken cancellationToken)
    {
        var parts = command.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var start = new ProcessStartInfo(parts[0]) { RedirectStandardError = true, RedirectStandardOutput = true, UseShellExecute = false };
        foreach (var part in parts.Skip(1)) start.ArgumentList.Add(part);
        start.ArgumentList.Add(verb);
        start.ArgumentList.Add(tenant.ToString("D"));
        using var process = Process.Start(start) ?? throw new IOException("The key helper did not start.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(Timeout);
        var error = process.StandardError.ReadToEndAsync(timeout.Token);
        await process.StandardOutput.ReadToEndAsync(timeout.Token).ConfigureAwait(false);
        try
        {
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            throw new IOException($"The key helper did not finish '{verb}' in time.");
        }
        var message = (await error.ConfigureAwait(false)).Trim();
        if (process.ExitCode == KeyHelper.ExitRefused) throw new KeyVolumeRefusedException(message);
        if (process.ExitCode != 0) throw new IOException($"The key helper failed '{verb}' ({process.ExitCode}): {message}");
    }
}

/// <summary>The fixed configuration of the key helper, in a file only root can change.</summary>
/// <param name="Parent">The dataset under which each tenant gets <c>{Parent}/{tenant}</c>.</param>
/// <param name="DataRoot">The vault's data root; a tenant's volume is mounted on <c>{DataRoot}/tenants/{tenant}/keys</c>.</param>
/// <param name="Owner">The user and group of the storage service, owner of the mounted volume.</param>
/// <param name="WaitDays">The helper's own waiting period between release and destroy.</param>
public sealed record KeyHelperConfig(string Parent, string DataRoot, string Owner, int WaitDays)
{
    public const int MinWaitDays = 1;

    /// <summary>Lines <c>name=value</c>: parent, data_root, owner, wait_days (default 30). Lines starting with '#' are ignored.</summary>
    public static KeyHelperConfig Parse(string text)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            var at = line.IndexOf('=', StringComparison.Ordinal);
            if (at <= 0) throw new FormatException($"Invalid line: {line}");
            values[line[..at].Trim()] = line[(at + 1)..].Trim();
        }
        var parent = values.GetValueOrDefault("parent") ?? throw new FormatException("parent is required.");
        var root = values.GetValueOrDefault("data_root") ?? throw new FormatException("data_root is required.");
        var owner = values.GetValueOrDefault("owner") ?? throw new FormatException("owner is required.");
        var wait = values.TryGetValue("wait_days", out var w) ? int.Parse(w, CultureInfo.InvariantCulture) : 30;
        if (!IsDatasetName(parent)) throw new FormatException("parent is not a dataset name.");
        if (!root.StartsWith('/') || root.Contains("..", StringComparison.Ordinal)) throw new FormatException("data_root must be an absolute path.");
        if (owner.Length == 0 || !owner.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_')) throw new FormatException("owner is not a user name.");
        if (wait < MinWaitDays) throw new FormatException($"wait_days is at least {MinWaitDays}.");
        return new KeyHelperConfig(parent, root.TrimEnd('/'), owner, wait);
    }

    private static bool IsDatasetName(string name) =>
        name.Length > 0 && !name.StartsWith('/') && !name.EndsWith('/') && name.Split('/').All(s => s.Length > 0 && s[0] != '.' &&
            s.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.'));
}

/// <summary>Runs a program and returns its exit code and output; the key helper runs zfs, chown and chmod through it.</summary>
public interface ICommandRunner
{
    Task<(int ExitCode, string Output, string Error)> RunAsync(string program, IReadOnlyList<string> arguments, CancellationToken cancellationToken);
}

/// <summary>
/// The work of <c>vaulty-vault-keys</c>: create (or mount again), release, cancel and destroy the key volume of one tenant. It takes a
/// tenant id and nothing else from its caller; the dataset, mount point, owner and waiting period come from its own
/// configuration. The start of a release is a user property on the dataset, which the storage service cannot change.
/// </summary>
public sealed class KeyHelper(KeyHelperConfig config, ICommandRunner runner, TimeProvider clock)
{
    public const int ExitRefused = 3;
    public const string ReleaseProperty = "vaulty:release-at";
    private const string Zfs = "zfs";

    public async Task<int> RunAsync(string verb, string tenantArgument, TextWriter error, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(error);
        if (!Guid.TryParseExact(tenantArgument, "D", out var tenant) || tenant == Guid.Empty)
        {
            await error.WriteLineAsync("Invalid tenant id.").ConfigureAwait(false);
            return 2;
        }
        var dataset = $"{config.Parent}/{tenant:D}";
        var exists = (await ZfsAsync(["list", "-H", "-o", "name", dataset], cancellationToken).ConfigureAwait(false)).ExitCode == 0;
        switch (verb)
        {
            case "create":
            {
                if (exists)
                {
                    // A volume that exists but is not mounted (unmounted by hand) would let key files land beside it.
                    var mounted = await ZfsAsync(["get", "-H", "-o", "value", "mounted", dataset], cancellationToken).ConfigureAwait(false);
                    if (mounted.Output.Trim() == "yes") return 0;
                    var mount = await ZfsAsync(["mount", dataset], cancellationToken).ConfigureAwait(false);
                    return mount.ExitCode != 0 ? await FailAsync(error, "zfs mount", mount.Error).ConfigureAwait(false) : 0;
                }
                var mountpoint = $"{config.DataRoot}/tenants/{tenant:D}/keys";
                var created = await ZfsAsync(["create", "-p", "-o", $"mountpoint={mountpoint}", "-o", "setuid=off", "-o", "exec=off", "-o", "devices=off", dataset],
                    cancellationToken).ConfigureAwait(false);
                if (created.ExitCode != 0) return await FailAsync(error, "zfs create", created.Error).ConfigureAwait(false);
                var chown = await runner.RunAsync("chown", [$"{config.Owner}:{config.Owner}", mountpoint], cancellationToken).ConfigureAwait(false);
                if (chown.ExitCode != 0) return await FailAsync(error, "chown", chown.Error).ConfigureAwait(false);
                var chmod = await runner.RunAsync("chmod", ["0750", mountpoint], cancellationToken).ConfigureAwait(false);
                return chmod.ExitCode != 0 ? await FailAsync(error, "chmod", chmod.Error).ConfigureAwait(false) : 0;
            }
            case "release":
            {
                if (!exists) return 0;
                if (await ReleasedAtAsync(dataset, cancellationToken).ConfigureAwait(false) is not null) return 0;
                var set = await ZfsAsync(["set", $"{ReleaseProperty}={clock.GetUtcNow().ToUnixTimeSeconds()}", dataset], cancellationToken).ConfigureAwait(false);
                return set.ExitCode != 0 ? await FailAsync(error, "zfs set", set.Error).ConfigureAwait(false) : 0;
            }
            case "cancel":
            {
                if (!exists) return 0;
                var inherit = await ZfsAsync(["inherit", ReleaseProperty, dataset], cancellationToken).ConfigureAwait(false);
                return inherit.ExitCode != 0 ? await FailAsync(error, "zfs inherit", inherit.Error).ConfigureAwait(false) : 0;
            }
            case "destroy":
            {
                if (!exists) return 0;
                if (await ReleasedAtAsync(dataset, cancellationToken).ConfigureAwait(false) is not { } at)
                {
                    await error.WriteLineAsync($"The key volume of tenant {tenant:D} was not released; it is not destroyed.").ConfigureAwait(false);
                    return ExitRefused;
                }
                var from = at.AddDays(config.WaitDays);
                if (clock.GetUtcNow() < from)
                {
                    await error.WriteLineAsync($"The key volume of tenant {tenant:D} can be destroyed from {from:u}.").ConfigureAwait(false);
                    return ExitRefused;
                }
                var destroyed = await ZfsAsync(["destroy", "-r", dataset], cancellationToken).ConfigureAwait(false);
                return destroyed.ExitCode != 0 ? await FailAsync(error, "zfs destroy", destroyed.Error).ConfigureAwait(false) : 0;
            }
            default:
                await error.WriteLineAsync("Usage: vaulty-vault-keys create|release|cancel|destroy <tenant id>").ConfigureAwait(false);
                return 2;
        }
    }

    private async Task<DateTimeOffset?> ReleasedAtAsync(string dataset, CancellationToken cancellationToken)
    {
        var get = await ZfsAsync(["get", "-H", "-p", "-o", "value", ReleaseProperty, dataset], cancellationToken).ConfigureAwait(false);
        var value = get.Output.Trim();
        return get.ExitCode == 0 && long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds)
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
            : null;
    }

    private Task<(int ExitCode, string Output, string Error)> ZfsAsync(IReadOnlyList<string> arguments, CancellationToken cancellationToken) =>
        runner.RunAsync(Zfs, arguments, cancellationToken);

    private static async Task<int> FailAsync(TextWriter error, string step, string message)
    {
        await error.WriteLineAsync($"{step} failed: {message.Trim()}").ConfigureAwait(false);
        return 1;
    }
}

/// <summary>Runs programs found on the fixed system path, never through a shell.</summary>
public sealed class ProcessCommandRunner : ICommandRunner
{
    private static readonly string[] SystemPath = ["/usr/sbin", "/usr/bin", "/sbin", "/bin"];

    public async Task<(int ExitCode, string Output, string Error)> RunAsync(string program, IReadOnlyList<string> arguments, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        var path = SystemPath.Select(d => Path.Combine(d, program)).FirstOrDefault(File.Exists) ?? throw new FileNotFoundException($"{program} not found.");
        var start = new ProcessStartInfo(path) { RedirectStandardError = true, RedirectStandardOutput = true, UseShellExecute = false };
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        start.Environment.Clear();
        start.Environment["PATH"] = string.Join(':', SystemPath);
        using var process = Process.Start(start) ?? throw new IOException($"{program} did not start.");
        var output = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var error = process.StandardError.ReadToEndAsync(cancellationToken);
        await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        return (process.ExitCode, await output.ConfigureAwait(false), await error.ConfigureAwait(false));
    }
}
