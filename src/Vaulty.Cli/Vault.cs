using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Vaulty.Cli;

/// <summary>Where everything lives on a vault (profile <c>vault</c>). Releases, /etc/vaulty and the install state are shared with a Vaulty host.</summary>
public static class VaultPaths
{
    public const string Etc = "/etc/vaulty-vault";
    public const string Config = "/etc/vaulty-vault/vault.json";
    public const string KeysConfig = "/etc/vaulty-vault/keys.conf";
    public const string State = "/var/lib/vaulty-vault";
    public const string LedgerDirectory = "/var/lib/vaulty-vault-snapshots";
    public const string Ledger = "/var/lib/vaulty-vault-snapshots/expected";
    public const string Objects = "/srv/vaulty-vault/objects";
    public const string StateCopies = "/srv/vaulty-vault/state";
    public const string Pool = "vaulty";
    public const string ObjectsDataset = "vaulty/objects";
    public const string KeysDataset = "vaulty/keys";
    public const string StateDataset = "vaulty/state";
    public const string User = "vaulty-vault";
    public const string Service = "vaulty-vault.service";
    public const string KeysUnit = "vaulty-vault-keys";
    public const string Polkit = "/etc/polkit-1/rules.d/50-vaulty-vault-keys.rules";
    public const string Chrony = "/etc/chrony/chrony.conf";
    public const string SealHelper = "/opt/vaulty/current/bin/vaulty-vault-seal";
    public const string Program = "/opt/vaulty/current/bin/vaulty-vault";

    /// <summary>The datasets whose snapshots the storage service checks (the tenants' key volumes are destroyed on purpose when shredded).</summary>
    public static readonly string[] SnapshotDatasets = [Pool, ObjectsDataset, StateDataset];

    public static readonly string[] UnitTemplates =
    [
        "vaulty-vault.service", "vaulty-vault-keys@.service", "vaulty-vault-snapshot.service", "vaulty-vault-snapshot.timer", "vaulty-vault-scrub.service",
        "vaulty-vault-scrub.timer",
    ];

    public static readonly string[] Timers = ["vaulty-vault-snapshot.timer", "vaulty-vault-scrub.timer"];

    public static string Seal(string release) => Paths.Join(release, "bin", "vaulty-vault-seal");
}

/// <summary>The disks of a new vault's pool: whole, empty disks that are not the system disk (files on a test runner).</summary>
public static class VaultLayout
{
    /// <summary>The smallest device ZFS accepts in a pool.</summary>
    public const long MinimumBytes = 64L * 1024 * 1024;

    public static async Task<IReadOnlyList<string>> CheckNewAsync(IHostShell shell, InstallAnswers answers, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(shell);
        ArgumentNullException.ThrowIfNull(answers);
        var vault = answers.Vault ?? throw new InstallException("The vault profile needs a vault block.");
        var development = answers.Environment == "development";
        var problems = new List<string>();
        var system = await DiskLayout.SystemDiskAsync(shell, ct).ConfigureAwait(false);
        foreach (var disk in vault.Disks)
        {
            if (!disk.StartsWith("/dev/", StringComparison.Ordinal))
            {
                // A file that stands in for a disk (development only, enforced by the answers).
                if (!shell.FileExists(disk)) problems.Add($"The pool disk {disk} does not exist.");
                else
                {
                    var size = (await shell.RunAsync("stat", ["-c", "%s", disk], cancellationToken: ct).ConfigureAwait(false)).Output.Trim();
                    if (!long.TryParse(size, NumberStyles.None, CultureInfo.InvariantCulture, out var bytes) || bytes < MinimumBytes)
                    {
                        problems.Add($"The pool disk {disk} is smaller than 64 MB.");
                    }
                }
                continue;
            }
            var what = $"The pool disk {disk}";
            var info = await DiskLayout.DescribeAsync(shell, disk, ct).ConfigureAwait(false);
            if (info is null)
            {
                problems.Add($"{what} does not exist on this host.");
                continue;
            }
            if (info.Type != "disk" && !(development && info.Type == "loop"))
            {
                problems.Add($"{what} is a {info.Type}, not a whole disk; ZFS gets whole disks (an HBA, no hardware RAID).");
                continue;
            }
            if (info.Name == system.Name)
            {
                problems.Add($"{what} is the system disk.");
                continue;
            }
            if (info.Size < MinimumBytes) problems.Add($"{what} is too small ({DiskLayout.Gb(info.Size)}).");
            var tree = await shell.RunAsync("lsblk", ["-nr", "-o", "NAME,MOUNTPOINTS", disk], cancellationToken: ct).ConfigureAwait(false);
            var rows = tree.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(r => r.Split(' ', 2)).ToList();
            if (rows.Count > 1) problems.Add($"{what} has partitions; the pool uses whole, empty disks.");
            if (rows.Any(r => r.Length == 2 && r[1].Trim().Length > 0)) problems.Add($"{what} is in use (mounted).");
            var type = await shell.RunAsync("blkid", ["-p", "-o", "value", "-s", "TYPE", disk], cancellationToken: ct).ConfigureAwait(false);
            if (type.Succeeded && type.Output.Trim().Length > 0)
            {
                problems.Add($"{what} holds data ({type.Output.Trim()}). The installer only uses empty disks; if everything on it may be erased, clear it first with: wipefs -a {disk}");
            }
        }
        if (shell.FileExists("/usr/sbin/zpool") && (await shell.RunAsync("zpool", ["list", "-H", "-o", "name", VaultPaths.Pool], cancellationToken: ct).ConfigureAwait(false)).Succeeded)
        {
            problems.Add($"A ZFS pool named {VaultPaths.Pool} already exists on this host. The installer makes a new pool only; import or destroy the existing one yourself first.");
        }
        return problems;
    }

    /// <summary>The arguments of zpool create: one RAID-Z2 group per <see cref="VaultAnswers.GroupWidth"/> disks.</summary>
    public static string[] CreateArguments(VaultAnswers vault)
    {
        ArgumentNullException.ThrowIfNull(vault);
        var args = new List<string>
        {
            "create", "-o", "ashift=12", "-O", "compression=off", "-O", "dedup=off", "-O", "atime=off", "-O", "xattr=sa", "-O", "acltype=posixacl",
            "-O", "mountpoint=none", "-O", "canmount=off", VaultPaths.Pool,
        };
        foreach (var group in vault.Disks.Chunk(vault.GroupWidth))
        {
            args.Add("raidz2");
            args.AddRange(group);
        }
        return [.. args];
    }
}

/// <summary>The installation of a vault: the storage server that holds backup data (profile <c>vault</c>).</summary>
public static class VaultSteps
{
    public static IReadOnlyList<IInstallStep> All { get; } =
    [
        new Step(InstallSteps.PreflightName, PreflightAsync),
        new Step("os packages, firewall and time", OsAsync),
        new Step("users and directories", UsersAsync),
        new Step("zfs pool", PoolAsync),
        new Step("release", ReleaseAsync),
        new Step("vault service", ServiceAsync),
        new Step("health check", HealthAsync),
        new Step("ssh off", SshAsync),
        new Step("report and pairing code", ReportAsync),
    ];

    private sealed class Step(string name, Func<InstallContext, CancellationToken, Task> run) : IInstallStep
    {
        public string Name { get; } = name;
        public Task RunAsync(InstallContext context, CancellationToken cancellationToken) => run(context, cancellationToken);
    }

    private const UnixFileMode Rw = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode RwR = Rw | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
    private const UnixFileMode Rwx = Rw | UnixFileMode.UserExecute;
    private const UnixFileMode RwxRx = Rwx | UnixFileMode.GroupRead | UnixFileMode.GroupExecute;
    private const UnixFileMode Public = RwxRx | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;

    internal static async Task PreflightAsync(InstallContext c, CancellationToken ct)
    {
        var h = c.Host;
        if (h.OsId != "ubuntu" || h.OsVersion != "24.04") throw new InstallException($"Ubuntu 24.04 LTS is required (found {h.OsId} {h.OsVersion}).");
        if (h.Architecture != "x86_64") throw new InstallException($"x86-64 is required (found {h.Architecture}).");
        if (h.Vcpu < 2) throw new InstallException($"At least 2 CPU cores are required (found {h.Vcpu}).");
        if (h.RamMb < 3 * 1024) throw new InstallException($"At least 4 GB of memory is required (found {h.RamMb} MB); ZFS uses free memory as its cache.");
        var problems = c.Answers.Validate(h.Vcpu);
        if (problems.Count > 0) throw new InstallException("The answers are not valid: " + string.Join(" ", problems));
        var vault = c.Answers.Vault!;
        foreach (var port in new[] { vault.Port, VaultAnswers.HealthPort })
        {
            var listening = await c.Shell.RunAsync("ss", ["-ltnH", $"sport = :{port}"], cancellationToken: ct).ConfigureAwait(false);
            if (listening.Output.Trim().Length > 0) throw new InstallException($"Port {port} is in use by another program; the vault needs it.");
        }
        var disks = await VaultLayout.CheckNewAsync(c.Shell, c.Answers, ct).ConfigureAwait(false);
        if (disks.Count > 0) throw new InstallException(string.Join(" ", disks));
        if (c.Answers.Alarms is null)
        {
            await c.Log.WriteLineAsync("  No alarm channel in the answers: after pairing, add one in Vaulty under Settings > Storage. Until then this vault cannot warn anyone.")
                .ConfigureAwait(false);
        }
    }

    internal static async Task OsAsync(InstallContext c, CancellationToken ct)
    {
        await InstallSteps.AptGetAsync(c, ct, ["update", "-qq"]).ConfigureAwait(false);
        await InstallSteps.AptGetAsync(c, ct, ["install", "-y", "-qq", "--no-install-recommends", "zfsutils-linux", "chrony", "ufw", "unattended-upgrades", "needrestart",
            "polkitd", "libcap2-bin", "ca-certificates", "curl", "tar"]).ConfigureAwait(false);
        c.Shell.WriteFile("/etc/apt/apt.conf.d/52vaulty-unattended-upgrades",
            "Unattended-Upgrade::Allowed-Origins { \"${distro_id}:${distro_codename}-security\"; };\nUnattended-Upgrade::Automatic-Reboot \"false\";\n", RwR);
        c.Shell.WriteFile("/etc/needrestart/conf.d/50-vaulty.conf", "$nrconf{restart} = 'a';\n", RwR);
        c.Shell.WriteFile("/etc/sysctl.d/60-vaulty.conf",
            "kernel.yama.ptrace_scope = 2\nkernel.kptr_restrict = 2\nkernel.dmesg_restrict = 1\nfs.protected_hardlinks = 1\nfs.protected_symlinks = 1\n" +
            "fs.protected_fifos = 2\nfs.protected_regular = 2\nnet.ipv4.conf.all.rp_filter = 1\nnet.ipv4.conf.all.accept_redirects = 0\n" +
            "net.ipv6.conf.all.accept_redirects = 0\nnet.ipv4.conf.all.send_redirects = 0\n", RwR);
        await c.Shell.RunCheckedAsync("sysctl", ["--system"], cancellationToken: ct).ConfigureAwait(false);

        // The resolver answers name lookups for this host only, never on the network (no LLMNR, no multicast DNS).
        c.Shell.CreateDirectory("/etc/systemd/resolved.conf.d", Public);
        c.Shell.WriteFile("/etc/systemd/resolved.conf.d/60-vaulty.conf", "[Resolve]\nLLMNR=no\nMulticastDNS=no\n", RwR);
        await c.Shell.RunAsync("systemctl", ["try-restart", "systemd-resolved"], cancellationToken: ct).ConfigureAwait(false);

        var vault = c.Answers.Vault!;
        c.Shell.WriteFile(VaultPaths.Chrony, Templates.Render(c.Shell.ReadFile(c.Template("vault/chrony.conf.template")), new Dictionary<string, string>
        {
            ["TIME_SERVER_LINES"] = string.Join('\n', vault.TimeServers.Select(s => $"server {s} iburst")),
        }, "chrony.conf"), RwR);
        await c.Shell.SystemctlAsync("enable", "chrony").ConfigureAwait(false);
        await c.Shell.SystemctlAsync("restart", "chrony").ConfigureAwait(false);

        foreach (var rule in FirewallRules(c.Answers))
        {
            await c.Shell.RunCheckedAsync("ufw", rule, cancellationToken: ct).ConfigureAwait(false);
        }
        await c.Shell.SystemctlAsync("enable", "--now", "unattended-upgrades").ConfigureAwait(false);
        if (c.Answers.TimeZone is { } zone) await c.Shell.RunCheckedAsync("timedatectl", ["set-timezone", zone], cancellationToken: ct).ConfigureAwait(false);
    }

    /// <summary>
    /// In: only the Vaulty hosts (and the peer vaults), only to the storage port. Out: name resolution, the address lease,
    /// time, the package mirrors, the alarm channel (443 also carries a webhook) and the peer vaults' storage ports.
    /// Everything else is refused both ways.
    /// </summary>
    public static IReadOnlyList<string[]> FirewallRules(InstallAnswers answers)
    {
        ArgumentNullException.ThrowIfNull(answers);
        var vault = answers.Vault!;
        var rules = new List<string[]>
        {
            new[] { "--force", "reset" },
            new[] { "default", "deny", "incoming" },
            new[] { "default", "deny", "outgoing" },
            new[] { "default", "deny", "routed" },
            new[] { "allow", "out", "53", "comment", "dns" },
            new[] { "allow", "out", "67/udp", "comment", "dhcp" },
            new[] { "allow", "out", "123/udp", "comment", "ntp" },
            new[] { "allow", "out", "80/tcp", "comment", "packages" },
            new[] { "allow", "out", "443/tcp", "comment", "packages and alarm webhook" },
        };
        if (answers.Alarms?.MailPort is { } mail && mail is not (80 or 443)) rules.Add(["allow", "out", $"{mail}/tcp", "comment", "alarm mail"]);
        foreach (var source in vault.AllowFrom)
        {
            rules.Add(["allow", "in", "from", source, "to", vault.ListenAddress, "port", vault.Port.ToString(CultureInfo.InvariantCulture), "proto", "tcp", "comment", "vaulty"]);
        }
        // Other vaults, for moving tenants: the receiving vault fetches from the one that holds the tenant, so each may reach
        // the other's storage port, and nothing else.
        foreach (var (address, port) in vault.PeerEndpoints)
        {
            rules.Add(["allow", "in", "from", address, "to", vault.ListenAddress, "port", vault.Port.ToString(CultureInfo.InvariantCulture), "proto", "tcp", "comment", "vault peer"]);
            rules.Add(["allow", "out", "to", address, "port", port.ToString(CultureInfo.InvariantCulture), "proto", "tcp", "comment", "vault peer"]);
        }
        rules.Add(["--force", "enable"]);
        return rules;
    }

    internal static async Task UsersAsync(InstallContext c, CancellationToken ct)
    {
        if (!(await c.Shell.RunAsync("getent", ["group", VaultPaths.User], cancellationToken: ct).ConfigureAwait(false)).Succeeded)
        {
            await c.Shell.RunCheckedAsync("groupadd", ["--system", VaultPaths.User], cancellationToken: ct).ConfigureAwait(false);
        }
        if (!(await c.Shell.RunAsync("id", ["-u", VaultPaths.User], cancellationToken: ct).ConfigureAwait(false)).Succeeded)
        {
            await c.Shell.RunCheckedAsync("useradd", ["--system", "--gid", VaultPaths.User, "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin",
                VaultPaths.User], cancellationToken: ct).ConfigureAwait(false);
        }
        c.Shell.CreateDirectory(Paths.Etc, Public);
        c.Shell.CreateDirectory(Paths.Releases, Public);
        c.Shell.CreateDirectory(Paths.Lib, Public);
        c.Shell.CreateDirectory(Paths.State, Rwx);
        c.Shell.CreateDirectory(VaultPaths.Etc, RwxRx);
        await c.Shell.RunCheckedAsync("chgrp", [VaultPaths.User, VaultPaths.Etc], cancellationToken: ct).ConfigureAwait(false);
        await c.Shell.RunCheckedAsync("chmod", ["0750", VaultPaths.Etc], cancellationToken: ct).ConfigureAwait(false);
        // The metadata database lives on the system disk (the SSD), owned by the service alone.
        c.Shell.CreateDirectory(VaultPaths.State, Rwx);
        await c.Shell.RunCheckedAsync("chown", [$"{VaultPaths.User}:{VaultPaths.User}", VaultPaths.State], cancellationToken: ct).ConfigureAwait(false);
        await c.Shell.RunCheckedAsync("chmod", ["0700", VaultPaths.State], cancellationToken: ct).ConfigureAwait(false);
        c.Shell.CreateDirectory(VaultPaths.LedgerDirectory, Public);
    }

    internal static async Task PoolAsync(InstallContext c, CancellationToken ct)
    {
        var vault = c.Answers.Vault!;
        if (!(await c.Shell.RunAsync("zpool", ["list", "-H", "-o", "name", VaultPaths.Pool], cancellationToken: ct).ConfigureAwait(false)).Succeeded)
        {
            await c.Shell.RunCheckedAsync("zpool", VaultLayout.CreateArguments(vault), cancellationToken: ct).ConfigureAwait(false);
        }
        // Packs arrive compressed and encrypted: compression and deduplication would only cost time. Large records suit packs.
        await CreateDatasetAsync(c, VaultPaths.ObjectsDataset, ct, "mountpoint=" + VaultPaths.Objects, "recordsize=1M", "compression=off", "dedup=off", "atime=off",
            "exec=off", "setuid=off", "devices=off").ConfigureAwait(false);
        // The parent of the tenants' key volumes, which the key helper creates (keys.conf).
        await CreateDatasetAsync(c, VaultPaths.KeysDataset, ct, "canmount=off", "mountpoint=none").ConfigureAwait(false);
        await CreateDatasetAsync(c, VaultPaths.StateDataset, ct, "mountpoint=" + VaultPaths.StateCopies, "exec=off", "setuid=off", "devices=off").ConfigureAwait(false);
        await c.Shell.RunCheckedAsync("zfs", ["set", "recordsize=1M", "compression=off", "dedup=off", VaultPaths.ObjectsDataset], cancellationToken: ct).ConfigureAwait(false);
        // Ubuntu's own monthly scrub of every pool would come on top of the vault's own schedule.
        await c.Shell.RunCheckedAsync("zfs", ["set", "org.debian:periodic-scrub=disable", VaultPaths.Pool], cancellationToken: ct).ConfigureAwait(false);
        foreach (var directory in new[] { VaultPaths.Objects, VaultPaths.StateCopies })
        {
            await c.Shell.RunCheckedAsync("chown", [$"{VaultPaths.User}:{VaultPaths.User}", directory], cancellationToken: ct).ConfigureAwait(false);
            await c.Shell.RunCheckedAsync("chmod", ["0750", directory], cancellationToken: ct).ConfigureAwait(false);
        }
    }

    private static async Task CreateDatasetAsync(InstallContext c, string dataset, CancellationToken ct, params string[] properties)
    {
        if ((await c.Shell.RunAsync("zfs", ["list", "-H", "-o", "name", dataset], cancellationToken: ct).ConfigureAwait(false)).Succeeded) return;
        await c.Shell.RunCheckedAsync("zfs", ["create", .. properties.SelectMany(p => new[] { "-o", p }), dataset], cancellationToken: ct).ConfigureAwait(false);
    }

    internal static async Task ReleaseAsync(InstallContext c, CancellationToken ct)
    {
        await PrepareReleaseAsync(c.Shell, c.ReleaseDirectory, ct).ConfigureAwait(false);
        c.Shell.Symlink(Paths.Current, c.ReleaseDirectory);
        Paths.LinkCommand(c.Shell);
    }

    /// <summary>
    /// The seal helper of a release gets its one capability, CAP_LINUX_IMMUTABLE, as a file capability. A release is
    /// prepared like this before it becomes current, at installation and at every update.
    /// </summary>
    public static async Task PrepareReleaseAsync(IHostShell shell, string release, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(shell);
        var seal = VaultPaths.Seal(release);
        if (!shell.FileExists(seal)) throw new InstallException($"The release {release} has no seal helper (bin/vaulty-vault-seal).");
        await shell.RunCheckedAsync("chown", ["root:root", seal], cancellationToken: ct).ConfigureAwait(false);
        await shell.RunCheckedAsync("chmod", ["0755", seal], cancellationToken: ct).ConfigureAwait(false);
        await shell.RunCheckedAsync("setcap", ["cap_linux_immutable+ep", seal], cancellationToken: ct).ConfigureAwait(false);
    }

    internal static async Task ServiceAsync(InstallContext c, CancellationToken ct)
    {
        var existing = c.Shell.FileExists(VaultPaths.Config) ? c.Shell.ReadFile(VaultPaths.Config) : null;
        c.Shell.WriteFile(VaultPaths.Config, VaultConfigJson(c.Answers, existing), Rw | UnixFileMode.GroupRead);
        await c.Shell.RunCheckedAsync("chgrp", [VaultPaths.User, VaultPaths.Config], cancellationToken: ct).ConfigureAwait(false);
        // The key helper reads its fixed configuration from a file only root may change; it checks that itself.
        c.Shell.WriteFile(VaultPaths.KeysConfig,
            $"# Key volumes of the tenants (vaulty-vault-keys). Written by the installer; only root may change it.\nparent={VaultPaths.KeysDataset}\n" +
            $"data_root={VaultPaths.Objects}\nowner={VaultPaths.User}\nwait_days=30\n", RwR);
        c.Shell.CreateDirectory(Paths.Parent(VaultPaths.Polkit), Public);
        c.Shell.WriteFile(VaultPaths.Polkit, c.Shell.ReadFile(c.Template("vault/50-vaulty-vault-keys.rules")), RwR);
        await InstallUnitsAsync(c, c.ReleaseDirectory, ct).ConfigureAwait(false);
        // The first snapshot, so the storage service has a schedule to check from its first minute.
        await VaultSnapshots.RunAsync(c.Shell, DateTimeOffset.UtcNow, c.Log, ct).ConfigureAwait(false);
        await c.Shell.SystemctlAsync("enable", VaultPaths.Service).ConfigureAwait(false);
        try
        {
            await c.Shell.SystemctlAsync("restart", VaultPaths.Service).ConfigureAwait(false);
        }
        catch (InstallException ex)
        {
            // What the service itself said is the only way to tell why it did not start: show it with the failure.
            var journal = await c.Shell.RunAsync("journalctl", ["-u", VaultPaths.Service, "-n", "40", "--no-pager", "-o", "cat"], cancellationToken: ct)
                .ConfigureAwait(false);
            throw new InstallException($"{ex.Message}\nLast lines of the storage service's log:\n{Redaction.Apply(journal.Output.Trim())}");
        }
        await c.Shell.SystemctlAsync(["enable", "--now", .. VaultPaths.Timers]).ConfigureAwait(false);
    }

    /// <summary>The unit files of a release and the host configuration in /etc/vaulty/vaulty.json (no secrets).</summary>
    public static async Task InstallUnitsAsync(InstallContext c, string release, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(c);
        var values = new Dictionary<string, string>(StringComparer.Ordinal) { ["SCRUB_CALENDAR"] = c.Answers.Vault!.ScrubCalendar };
        foreach (var unit in VaultPaths.UnitTemplates)
        {
            var template = Paths.Join(release, "templates", "vault", unit);
            c.Shell.WriteFile(Paths.Join(Paths.Units, unit), Templates.Render(c.Shell.ReadFile(template), values, unit), RwR);
        }
        c.Shell.WriteFile(Paths.Config, HostConfigJson(c), RwR);
        await c.Shell.SystemctlAsync("daemon-reload").ConfigureAwait(false);
    }

    public static string HostConfigJson(InstallContext c)
    {
        ArgumentNullException.ThrowIfNull(c);
        var v = c.Answers.Vault!;
        var config = new JsonObject
        {
            ["Vaulty"] = new JsonObject { ["HostId"] = c.Host.Hostname, ["Environment"] = c.Answers.Environment },
            ["Install"] = new JsonObject
            {
                ["Profile"] = "vault",
                ["Fqdn"] = c.Answers.Fqdn,
                ["Workers"] = 0,
                ["AutoUpdate"] = "none",
                ["InstalledVersion"] = c.Version,
                ["SignatureVerified"] = c.SignatureVerified,
                ["Vault"] = JsonSerializer.SerializeToNode(v),
            },
        };
        return config.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n";
    }

    /// <summary>
    /// The storage service's own configuration. It holds the SMTP password of the alarm channel, if any, so it is readable
    /// by root and the service only. A run that is resumed keeps the password of the first run.
    /// </summary>
    public static string VaultConfigJson(InstallAnswers answers, string? existing)
    {
        ArgumentNullException.ThrowIfNull(answers);
        var v = answers.Vault!;
        var a = answers.Alarms;
        var password = a?.SmtpPassword;
        if (password is null && existing is not null)
        {
            password = JsonNode.Parse(existing)?["Vault"]?["Alarms"]?["SmtpPassword"]?.GetValue<string>();
        }
        var alarms = new JsonObject();
        if (a?.Webhook is { } webhook) alarms["WebhookUrl"] = webhook;
        // Mail through Microsoft 365 is set up on the console (vaulty vault alarm-mail), never from the answers: keep it.
        if (existing is not null && JsonNode.Parse(existing)?["Vault"]?["Alarms"] is JsonObject old && old["GraphCertificate"] is not null && a is not { Mail: true })
        {
            foreach (var key in new[] { "MailFrom", "MailTo", "GraphTenantId", "GraphClientId", "GraphCertificate" })
            {
                if (old[key] is { } value) alarms[key] = value.DeepClone();
            }
        }
        if (a is { Microsoft365: true } && alarms["GraphCertificate"] is null)
        {
            if (a.MailTo is { } recipient) alarms["MailTo"] = recipient;
        }
        if (a is { Mail: true })
        {
            alarms["SmtpHost"] = a.SmtpHost;
            alarms["SmtpPort"] = a.SmtpPort;
            alarms["SmtpSecurity"] = a.SmtpSecurity;
            if (a.SmtpUserName is { } user) alarms["SmtpUserName"] = user;
            if (password is not null) alarms["SmtpPassword"] = password;
            alarms["MailFrom"] = a.MailFrom ?? a.MailTo;
            alarms["MailTo"] = a.MailTo;
        }
        var config = new JsonObject
        {
            ["Vault"] = new JsonObject
            {
                ["DataRoot"] = VaultPaths.Objects,
                ["StateDirectory"] = VaultPaths.State,
                ["ListenAddress"] = v.ListenAddress,
                ["Port"] = v.Port,
                ["HealthPort"] = VaultAnswers.HealthPort,
                ["ServerName"] = answers.Fqdn,
                ["SealHelper"] = VaultPaths.SealHelper,
                ["KeyHelperUnit"] = VaultPaths.KeysUnit,
                ["Pool"] = VaultPaths.Pool,
                ["TimeServers"] = new JsonArray([.. v.TimeServers.Select(s => (JsonNode)s)]),
                ["SnapshotLedger"] = VaultPaths.Ledger,
                ["SnapshotDatasets"] = new JsonArray([.. VaultPaths.SnapshotDatasets.Select(s => (JsonNode)s)]),
                ["MetadataCopyDirectory"] = VaultPaths.StateCopies,
                ["Alarms"] = alarms,
            },
        };
        return config.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n";
    }

    internal static async Task HealthAsync(InstallContext c, CancellationToken ct)
    {
        var failures = await VaultHealth.CheckAsync(c.Shell, TimeSpan.FromMinutes(2), ct).ConfigureAwait(false);
        if (failures.Count > 0) throw new InstallException("Health check failed: " + string.Join("; ", failures));
    }

    /// <summary>The vault is managed at its console only: SSH is stopped, disabled and masked, so an update does not bring it back.</summary>
    internal static async Task SshAsync(InstallContext c, CancellationToken ct)
    {
        if (c.Shell.FileExists("/etc/ssh/sshd_config") && Environment.GetEnvironmentVariable("SSH_CONNECTION") is { Length: > 0 })
        {
            await c.Log.WriteLineAsync("  This session came in over SSH; it keeps running, but no new SSH session is possible from now on. Use the console.").ConfigureAwait(false);
        }
        foreach (var unit in new[] { "ssh.socket", "ssh.service" })
        {
            await c.Shell.RunAsync("systemctl", ["disable", "--now", unit], cancellationToken: ct).ConfigureAwait(false);
            await c.Shell.RunCheckedAsync("systemctl", ["mask", unit], cancellationToken: ct).ConfigureAwait(false);
        }
    }

    internal static async Task ReportAsync(InstallContext c, CancellationToken ct)
    {
        var path = $"/root/vaulty-vault-install-report-{DateTimeOffset.UtcNow:yyyyMMdd-HHmm}.txt";
        var report = await RenderReportAsync(c, path, ct).ConfigureAwait(false);
        c.Shell.WriteFile(path, report, Rw);
        await c.Log.WriteLineAsync().ConfigureAwait(false);
        await c.Log.WriteLineAsync(report).ConfigureAwait(false);
        await c.Log.WriteLineAsync($"The report above is saved to {path} (mode 0600).").ConfigureAwait(false);
        c.Shell.WriteFile($"{Paths.State}/version", c.Version + "\n", RwR);
        await TestAlarmAsync(c, ct).ConfigureAwait(false);
        // The pairing code is shown on the console only, never written to a file.
        var pairing = await PairAsync(c.Shell, ct).ConfigureAwait(false);
        await c.Log.WriteLineAsync(pairing).ConfigureAwait(false);
    }

    /// <summary>
    /// A test message over every alarm channel, so a channel that does not work (a refused server certificate, a wrong
    /// port, a closed relay) shows up now and not on the day a real alarm needs it. Never stops the installation.
    /// </summary>
    internal static async Task TestAlarmAsync(InstallContext c, CancellationToken ct)
    {
        if (c.Answers.Alarms is null) return;
        if (c.Answers.Alarms is { Microsoft365: true } m365)
        {
            await c.Log.WriteLineAsync(
                $"Alarm mail through Microsoft 365 is not connected yet. Run {VaultAlarmMail.Script} on a computer with PowerShell 7, then on this console: " +
                $"vaulty vault alarm-mail --to {m365.MailTo}").ConfigureAwait(false);
            if (m365.Webhook is null) return;
        }
        var result = await c.Shell.RunAsync("runuser", ["-u", VaultPaths.User, "--", VaultPaths.Program, "test-alarm"], cancellationToken: ct).ConfigureAwait(false);
        var lines = Redaction.Apply((result.Output + "\n" + result.Error).Trim());
        await c.Log.WriteLineAsync(result.Succeeded
            ? $"Test alarm:\n{lines}\nCheck that it arrived."
            : $"WARNING: the test alarm could not be sent:\n{lines}\nFix the alarm channel in {VaultPaths.Config}, restart {VaultPaths.Service}, then run: vaulty vault test-alarm")
            .ConfigureAwait(false);
    }

    /// <summary>A pairing code from the storage service, as the service user (the database stays the service's own).</summary>
    public static Task<string> PairAsync(IHostShell shell, CancellationToken ct) => AsServiceAsync(shell, ["pair"], ct);

    /// <summary>Runs <c>vaulty-vault</c> as the service user, for the commands of the vault's console.</summary>
    public static Task<string> AsServiceAsync(IHostShell shell, IReadOnlyList<string> args, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(shell);
        return shell.RunCheckedAsync("runuser", ["-u", VaultPaths.User, "--", VaultPaths.Program, .. args], cancellationToken: ct);
    }

    public static async Task<string> RenderReportAsync(InstallContext c, string path, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(c);
        var v = c.Answers.Vault!;
        var a = c.Answers.Alarms;
        var alarm = new List<string>();
        if (a is { Mail: true }) alarm.Add($"mail to {a.MailTo} through {a.SmtpHost}:{a.SmtpPort} ({a.SmtpSecurity})");
        if (a is { Microsoft365: true }) alarm.Add($"mail to {a.MailTo} through Microsoft 365 (connect it: vaulty vault alarm-mail --to {a.MailTo})");
        if (a?.Webhook is { } hook) alarm.Add($"webhook {new Uri(hook).GetLeftPart(UriPartial.Authority)}");
        var pool = (await c.Shell.RunAsync("zpool", ["list", "-H", "-o", "size,health", VaultPaths.Pool], cancellationToken: ct).ConfigureAwait(false)).Output.Trim().Split('\t');
        var service = (await c.Shell.RunAsync("systemctl", ["is-active", VaultPaths.Service], cancellationToken: ct).ConfigureAwait(false)).Output.Trim();
        var score = await VaultDoctor.ScoreAsync(c.Shell, ct).ConfigureAwait(false);
        var values = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["GENERATED_AT"] = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture),
            ["HOSTNAME"] = c.Host.Hostname,
            ["VERSION"] = c.Version,
            ["ENVIRONMENT"] = c.Answers.Environment,
            ["REPORT_PATH"] = path,
            ["POOL_SUMMARY"] = $"{VaultPaths.Pool}: {v.Groups} x RAID-Z2 of {v.GroupWidth} disks ({string.Join(' ', v.Disks)})" +
                               (pool.Length == 2 ? $", {pool[0]}, {pool[1]}" : ""),
            ["OBJECTS_SUMMARY"] = $"{VaultPaths.ObjectsDataset} at {VaultPaths.Objects}: recordsize 1M, compression and deduplication off, immutable flag per object",
            ["KEYS_DATASET"] = VaultPaths.KeysDataset,
            ["STATE_DATASET"] = VaultPaths.StateDataset,
            ["SCRUB_SUMMARY"] = v.Scrub == "weekly" ? "every Saturday at 06:00" : "the first Saturday of the month at 06:00",
            ["FQDN"] = c.Answers.Fqdn,
            ["PORT"] = v.Port.ToString(CultureInfo.InvariantCulture),
            ["LISTEN_ADDRESS"] = v.ListenAddress,
            ["ALLOW_FROM"] = string.Join(", ", v.AllowFrom),
            ["FIREWALL_SUMMARY"] = $"ufw: in only from the Vaulty hosts{(v.Peers.Count > 0 ? " and the peer vaults" : "")} to port {v.Port}; out only DNS, DHCP, NTP, package mirrors (80, 443)" +
                                   (a?.MailPort is { } mp and not (80 or 443) ? $" and mail ({mp})" : "") +
                                   (v.Peers.Count > 0 ? $" and the peer vaults ({string.Join(", ", v.Peers)})" : ""),
            ["TIME_SERVERS"] = string.Join(", ", v.TimeServers),
            ["ALARM_SUMMARY"] = alarm.Count == 0 ? "NONE (development only; this vault cannot warn anyone)" : string.Join("; ", alarm),
            ["SERVICE_STATE"] = service.Length == 0 ? "unknown" : service,
            ["RELEASE_DIR"] = c.ReleaseDirectory,
            ["SEAL_SUMMARY"] = "vaulty-vault-seal holds CAP_LINUX_IMMUTABLE, the only capability the storage service can reach",
            ["HARDENING_SUMMARY"] = score is { } s ? $"systemd-analyze security exposure {s.ToString("0.0", CultureInfo.InvariantCulture)}" : "not measured",
            ["SIGNATURE_SUMMARY"] = c.SignatureVerified ? "verified with cosign (release workflow of the public repository, issuer GitHub Actions)"
                : "NOT verified (VAULTY_SKIP_SIGNATURE_CHECK was set; development only)",
        };
        return Templates.Render(c.Shell.ReadFile(c.Template("vault/report.template.txt")), values, "vault report");
    }
}

/// <summary>Is the storage service running and answering its local health check?</summary>
public static class VaultHealth
{
    public static async Task<IReadOnlyList<string>> CheckAsync(IHostShell shell, TimeSpan timeout, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(shell);
        var until = DateTimeOffset.UtcNow + timeout;
        while (true)
        {
            var failures = new List<string>();
            var active = (await shell.RunAsync("systemctl", ["is-active", VaultPaths.Service], cancellationToken: ct).ConfigureAwait(false)).Output.Trim();
            if (active != "active") failures.Add($"{VaultPaths.Service} is {(active.Length == 0 ? "not running" : active)}");
            var health = await shell.RunAsync("curl", ["-fsS", "--max-time", "5", $"http://127.0.0.1:{VaultAnswers.HealthPort}/healthz"], cancellationToken: ct)
                .ConfigureAwait(false);
            if (!health.Succeeded) failures.Add("the storage service does not answer its health check");
            if (failures.Count == 0 || DateTimeOffset.UtcNow > until) return failures;
            await Task.Delay(TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
        }
    }
}

/// <summary>
/// The vault's own ZFS snapshots (run every hour by vaulty-vault-snapshot.timer, as root): one recursive snapshot of
/// the pool per hour, kept 48 hours, and one per day, kept 30 days. Every snapshot made is added to the ledger and
/// removed from it before it is pruned; the storage service reports a listed snapshot that no longer exists.
/// </summary>
public static class VaultSnapshots
{
    public static readonly TimeSpan KeepHourly = TimeSpan.FromHours(48);
    public static readonly TimeSpan KeepDaily = TimeSpan.FromDays(30);

    public sealed record Entry(string Name, DateTimeOffset CreatedAt);

    public static IReadOnlyList<Entry> ReadLedger(IHostShell shell)
    {
        ArgumentNullException.ThrowIfNull(shell);
        if (!shell.FileExists(VaultPaths.Ledger)) return [];
        var entries = new List<Entry>();
        foreach (var line in shell.ReadFile(VaultPaths.Ledger).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length == 2 && long.TryParse(fields[1], NumberStyles.None, CultureInfo.InvariantCulture, out var seconds))
            {
                entries.Add(new Entry(fields[0], DateTimeOffset.FromUnixTimeSeconds(seconds)));
            }
        }
        return entries;
    }

    private static void WriteLedger(IHostShell shell, IEnumerable<Entry> entries) =>
        shell.WriteFile(VaultPaths.Ledger,
            string.Concat(entries.OrderBy(e => e.CreatedAt).Select(e => $"{e.Name} {e.CreatedAt.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture)}\n")),
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);

    public static async Task RunAsync(IHostShell shell, DateTimeOffset now, TextWriter log, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(shell);
        ArgumentNullException.ThrowIfNull(log);
        var ledger = ReadLedger(shell).ToList();
        var utc = now.ToUniversalTime();
        var wanted = new List<string> { $"hourly-{utc:yyyyMMdd-HHmm}" };
        if (!ledger.Any(e => e.Name.StartsWith("daily-", StringComparison.Ordinal) && e.CreatedAt.UtcDateTime.Date == utc.UtcDateTime.Date))
        {
            wanted.Add($"daily-{utc:yyyyMMdd}");
        }
        foreach (var name in wanted.Where(n => ledger.All(e => e.Name != n)))
        {
            await shell.RunCheckedAsync("zfs", ["snapshot", "-r", $"{VaultPaths.Pool}@{name}"], cancellationToken: ct).ConfigureAwait(false);
            ledger.Add(new Entry(name, utc));
            WriteLedger(shell, ledger);
            await log.WriteLineAsync($"snapshot {VaultPaths.Pool}@{name}").ConfigureAwait(false);
        }
        var expired = ledger.Where(e => (e.Name.StartsWith("hourly-", StringComparison.Ordinal) && utc - e.CreatedAt > KeepHourly)
                                        || (e.Name.StartsWith("daily-", StringComparison.Ordinal) && utc - e.CreatedAt > KeepDaily)).ToList();
        foreach (var entry in expired)
        {
            // Out of the ledger first: a snapshot the schedule prunes is never reported as deleted by someone else.
            ledger.Remove(entry);
            WriteLedger(shell, ledger);
            var destroyed = await shell.RunAsync("zfs", ["destroy", "-r", $"{VaultPaths.Pool}@{entry.Name}"], cancellationToken: ct).ConfigureAwait(false);
            await log.WriteLineAsync(destroyed.Succeeded ? $"pruned {VaultPaths.Pool}@{entry.Name}" : $"could not prune {VaultPaths.Pool}@{entry.Name}: {destroyed.Error.Trim()}")
                .ConfigureAwait(false);
        }
    }
}

/// <summary>vaulty doctor on a vault: the hardening of §8 and the state of pool, snapshots, scrubs and alarms, as findings.</summary>
public static partial class VaultDoctor
{
    public const double MaxExposure = 2.0;

    public static async Task<(IReadOnlyList<string> Findings, IReadOnlyList<string> Lines)> CheckAsync(IHostShell shell, InstallAnswers answers, DateTimeOffset now,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(shell);
        ArgumentNullException.ThrowIfNull(answers);
        var findings = new List<string>();
        var lines = new List<string>();
        var vault = answers.Vault ?? throw new InstallException("The vault answers are missing from the configuration.");
        async Task<string> Out(string file, params string[] args) => (await shell.RunAsync(file, args, cancellationToken: ct).ConfigureAwait(false)).Output.Trim();

        // The storage service and its configuration.
        var health = await VaultHealth.CheckAsync(shell, TimeSpan.Zero, ct).ConfigureAwait(false);
        findings.AddRange(health);
        if (!shell.FileExists(VaultPaths.Config)) findings.Add($"{VaultPaths.Config} is missing");
        else
        {
            var config = JsonNode.Parse(shell.ReadFile(VaultPaths.Config))?["Vault"];
            string Text(string name) => config?[name]?.GetValue<string>() ?? "";
            if (Text("SealHelper").Length == 0) findings.Add("the storage service has no seal helper: stored objects would not get the immutable flag");
            if (Text("KeyHelperUnit").Length == 0) findings.Add("the storage service has no key helper: tenant keys would stay in the pool's snapshots after shredding");
            if (Text("Pool").Length == 0) findings.Add("the storage service does not watch the pool");
            if (Text("SnapshotLedger").Length == 0) findings.Add("the storage service does not check the ZFS snapshots");
            var alarms = config?["Alarms"] as JsonObject;
            // Mail through Microsoft 365 stops on the day its certificate expires.
            if (AlarmMailConnection.Expiry(alarms) is { } expiry)
            {
                if (expiry == DateTimeOffset.MinValue) findings.Add("the certificate for alarm mail through Microsoft 365 is unreadable; run vault-alarm-mail.ps1 and vaulty vault alarm-mail again");
                else if (expiry - DateTimeOffset.UtcNow < TimeSpan.FromDays(30))
                {
                    findings.Add($"the certificate for alarm mail through Microsoft 365 expires on {expiry:yyyy-MM-dd}; remove its app registration, run vault-alarm-mail.ps1 and vaulty vault alarm-mail again");
                }
            }
            var mode = await Out("stat", "-c", "%a %U %G", VaultPaths.Config).ConfigureAwait(false);
            if (mode != $"640 root {VaultPaths.User}") findings.Add($"{VaultPaths.Config} is {mode}, expected 640 root {VaultPaths.User}");
        }
        if (shell.FileExists(Paths.Config) && SecretLike().IsMatch(shell.ReadFile(Paths.Config))) findings.Add($"{Paths.Config} contains something that looks like a secret");

        var seal = shell.ReadLink(Paths.Current) is { } current ? VaultPaths.Seal(current) : VaultPaths.SealHelper;
        var capability = await Out("getcap", seal).ConfigureAwait(false);
        if (!capability.Contains("cap_linux_immutable=ep", StringComparison.Ordinal)) findings.Add($"the seal helper {seal} does not hold CAP_LINUX_IMMUTABLE");
        // A service that runs with no-new-privileges cannot pass the file capability on to the seal helper: every
        // object would stay unsealed although the helper holds its capability.
        var pid = await Out("systemctl", "show", "-p", "MainPID", "--value", VaultPaths.Service).ConfigureAwait(false);
        if (int.TryParse(pid, NumberStyles.None, CultureInfo.InvariantCulture, out var mainPid) && mainPid > 0 &&
            NoNewPrivileges(await Out("cat", $"/proc/{mainPid.ToString(CultureInfo.InvariantCulture)}/status").ConfigureAwait(false)))
        {
            findings.Add($"{VaultPaths.Service} runs with no-new-privileges, so the seal helper cannot set the immutable flag; update the vault to restore its unit file");
        }
        var sealMode = await Out("stat", "-c", "%U %a", seal).ConfigureAwait(false);
        if (sealMode != "root 755") findings.Add($"the seal helper is {sealMode}, expected root 755");
        var keysMode = await Out("stat", "-c", "%a %U", VaultPaths.KeysConfig).ConfigureAwait(false);
        if (keysMode != "644 root") findings.Add($"{VaultPaths.KeysConfig} is {(keysMode.Length == 0 ? "missing" : keysMode)}, expected 644 root");
        if (!shell.FileExists(VaultPaths.Polkit)) findings.Add($"{VaultPaths.Polkit} is missing: the storage service cannot start its key helper");
        if (await ScoreAsync(shell, ct).ConfigureAwait(false) is { } score)
        {
            lines.Add($"{VaultPaths.Service}: exposure {score.ToString("0.0", CultureInfo.InvariantCulture)}");
            if (score > MaxExposure) findings.Add($"{VaultPaths.Service}: systemd-analyze security exposure {score.ToString("0.0", CultureInfo.InvariantCulture)} (more than 2.0)");
        }

        // The pool, its datasets, scrubs and snapshots.
        var status = await shell.RunAsync("zpool", ["status", "-p", VaultPaths.Pool], cancellationToken: ct).ConfigureAwait(false);
        if (!status.Succeeded) findings.Add($"the pool {VaultPaths.Pool} cannot be read");
        else
        {
            var pool = PoolLayout.Parse(status.Output, VaultPaths.Pool);
            lines.Add($"pool: {pool.Describe()}");
            findings.AddRange(pool.Findings());
        }
        var properties = (await Out("zfs", "get", "-H", "-p", "-o", "value", "recordsize,compression,dedup", VaultPaths.ObjectsDataset).ConfigureAwait(false))
            .Split('\n', StringSplitOptions.TrimEntries);
        if (properties.Length != 3 || properties[0] != "1048576" || properties[1] != "off" || properties[2] != "off")
        {
            findings.Add($"{VaultPaths.ObjectsDataset} is not recordsize 1M with compression and deduplication off ({string.Join(", ", properties)})");
        }
        var mounted = await Out("findmnt", "-n", "-o", "SOURCE", VaultPaths.Objects).ConfigureAwait(false);
        if (mounted != VaultPaths.ObjectsDataset) findings.Add($"{VaultPaths.Objects} is not the dataset {VaultPaths.ObjectsDataset}");
        foreach (var timer in VaultPaths.Timers)
        {
            if (await Out("systemctl", "is-active", timer).ConfigureAwait(false) != "active") findings.Add($"{timer} is not active");
        }
        var snapshots = (await Out("zfs", ["list", "-H", "-p", "-t", "snapshot", "-o", "name,creation", "-d", "1", .. VaultPaths.SnapshotDatasets]).ConfigureAwait(false))
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(l => l.Split('\t')).Where(f => f.Length == 2).ToList();
        var existing = snapshots.Select(f => f[0]).ToHashSet(StringComparer.Ordinal);
        var ledger = VaultSnapshots.ReadLedger(shell);
        if (ledger.Count == 0) findings.Add("the vault has no snapshots of its own yet (vaulty-vault-snapshot.timer)");
        else
        {
            var newest = ledger.MaxBy(e => e.CreatedAt)!;
            lines.Add($"snapshots: {ledger.Count} kept, the newest {newest.Name}");
            if (now - newest.CreatedAt > TimeSpan.FromHours(2)) findings.Add($"the newest ZFS snapshot is from {newest.CreatedAt:u}; the hourly schedule has stopped");
            var missing = ledger.SelectMany(e => VaultPaths.SnapshotDatasets.Select(d => $"{d}@{e.Name}")).Where(n => !existing.Contains(n)).ToList();
            if (missing.Count > 0) findings.Add($"{missing.Count} ZFS snapshot(s) were deleted outside the schedule: {string.Join(", ", missing.Take(5))}");
        }

        // Access: firewall, listening sockets, SSH, time.
        findings.AddRange(FirewallFindings(await Out("ufw", "status", "verbose").ConfigureAwait(false), vault.Port));
        findings.AddRange(ListenerFindings(await Out("ss", "-H", "-lntu").ConfigureAwait(false), vault.Port));
        foreach (var unit in new[] { "ssh.socket", "ssh.service" })
        {
            if (await Out("systemctl", "is-active", unit).ConfigureAwait(false) == "active") findings.Add($"{unit} is running; the vault is managed at its console only");
            if (await Out("systemctl", "is-enabled", unit).ConfigureAwait(false) is "enabled" or "enabled-runtime") findings.Add($"{unit} is enabled");
        }
        if (await Out("systemctl", "is-active", "chrony").ConfigureAwait(false) != "active") findings.Add("chrony (time) is not running");
        var chrony = shell.FileExists(VaultPaths.Chrony) ? shell.ReadFile(VaultPaths.Chrony) : "";
        var sources = chrony.Split('\n').Count(l => l.TrimStart().StartsWith("server ", StringComparison.Ordinal) || l.TrimStart().StartsWith("pool ", StringComparison.Ordinal));
        if (sources < 3) findings.Add($"chrony has {sources} time source(s); the vault needs at least three independent ones");
        var leap = (await Out("chronyc", "-n", "tracking").ConfigureAwait(false)).Split('\n').FirstOrDefault(l => l.StartsWith("Leap status", StringComparison.Ordinal));
        lines.Add($"time: {(leap is null ? "chrony does not answer" : leap.Split(':', 2)[1].Trim() == "Normal" ? "synchronised" : "not synchronised yet")}");

        // Every alarm channel, from vault.json and from the portal: none at all, or one that fails, is a finding.
        var channels = await shell.RunAsync("runuser", ["-u", VaultPaths.User, "--", VaultPaths.Program, "alarm-channels"], cancellationToken: ct).ConfigureAwait(false);
        findings.AddRange(AlarmChannelFindings(channels.ExitCode, channels.Output, answers.Environment == "development", lines));

        // Alarms that could not be sent: the channel is broken, and nobody hears about it except here.
        if (health.Count == 0)
        {
            var events = await shell.RunAsync("runuser", ["-u", VaultPaths.User, "--", VaultPaths.Program, "events", "200"], cancellationToken: ct).ConfigureAwait(false);
            var unsent = UnsentAlarms(events.Output, now);
            if (unsent > 0 && lines.All(l => !l.StartsWith("alarms:", StringComparison.Ordinal)))
            {
                findings.Add($"{unsent} alarm(s) older than 15 minutes could not be sent over the alarm channel");
            }
        }
        return (findings, lines);
    }

    public static async Task<double?> ScoreAsync(IHostShell shell, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(shell);
        var output = (await shell.RunAsync("systemd-analyze", ["security", "--no-pager", VaultPaths.Service], cancellationToken: ct).ConfigureAwait(false)).Output;
        return Exposure().Match(output) is { Success: true } m ? double.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture) : null;
    }

    /// <summary>ufw must be active, refuse everything by default both ways, and let in only the storage port.</summary>
    public static IReadOnlyList<string> FirewallFindings(string ufwVerbose, int port)
    {
        ArgumentNullException.ThrowIfNull(ufwVerbose);
        var findings = new List<string>();
        if (!ufwVerbose.Contains("Status: active", StringComparison.Ordinal)) return ["the firewall (ufw) is not active"];
        if (!Regex.IsMatch(ufwVerbose, @"Default: deny \(incoming\), deny \(outgoing\)")) findings.Add("the firewall does not refuse incoming and outgoing traffic by default");
        foreach (var rule in ufwVerbose.Split('\n').Where(l => l.Contains("ALLOW IN", StringComparison.Ordinal) || l.Contains("LIMIT IN", StringComparison.Ordinal)))
        {
            if (!rule.Contains($" {port}/tcp", StringComparison.Ordinal)) findings.Add($"the firewall lets in more than the storage port: {Regex.Replace(rule.Trim(), @"\s+", " ")}");
        }
        if (!ufwVerbose.Contains($" {port}/tcp", StringComparison.Ordinal)) findings.Add($"the firewall does not let the Vaulty hosts in on port {port}");
        return findings;
    }

    /// <summary>
    /// Sockets that listen beyond the vault itself (<c>ss -H -lntu</c>): only the storage port may. Loopback is the vault's
    /// own business; the DHCP client's sockets (68, 546) only receive answers to its own requests.
    /// </summary>
    public static IReadOnlyList<string> ListenerFindings(string ss, int port)
    {
        ArgumentNullException.ThrowIfNull(ss);
        var findings = new List<string>();
        foreach (var line in ss.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length < 5) continue;
            var (protocol, local) = (fields[0], fields[4]);
            var colon = local.LastIndexOf(':');
            if (colon <= 0) continue;
            var address = local[..colon].Trim('[', ']');
            var at = address.IndexOf('%', StringComparison.Ordinal);
            if (at >= 0) address = address[..at];
            if (!int.TryParse(local[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var listening)) continue;
            if (address.StartsWith("127.", StringComparison.Ordinal) || address is "::1" or "::ffff:127.0.0.1") continue;
            if (protocol == "udp" && listening is 68 or 546) continue;
            if (protocol == "tcp" && listening == port) continue;
            findings.Add($"{protocol} port {listening} listens on {(address is "*" or "0.0.0.0" or "::" ? "every address" : address)}; only {port}/tcp may");
        }
        return findings;
    }

    /// <summary>
    /// What <c>vaulty-vault alarm-channels</c> says: no channel at all (exit code 1) is a finding outside development, and so
    /// is every channel whose last attempt failed.
    /// </summary>
    public static IReadOnlyList<string> AlarmChannelFindings(int exitCode, string output, bool development, List<string> lines)
    {
        ArgumentNullException.ThrowIfNull(lines);
        var findings = new List<string>();
        if (exitCode == 1 || (output ?? "").Contains("No alarm channel", StringComparison.Ordinal))
        {
            if (development) lines.Add("alarms: no alarm channel (development)");
            else findings.Add("the vault has no alarm channel: add one in Vaulty under Settings > Storage");
            return findings;
        }
        foreach (var line in (output ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var failing = line.IndexOf("FAILING since", StringComparison.Ordinal);
            if (failing <= 0) continue;
            // "portal   webhook Teams   FAILING since ...: reason": the channel's name without where it was set.
            var name = line[..failing].Trim();
            if (name.StartsWith("portal ", StringComparison.Ordinal) || name.StartsWith("console ", StringComparison.Ordinal)) name = name[(name.IndexOf(' ', StringComparison.Ordinal) + 1)..].Trim();
            findings.Add($"alarm channel {name} fails: {line[(failing + "FAILING ".Length)..]}");
        }
        return findings;
    }

    /// <summary>Lines of <c>vaulty-vault events</c> for alarms not sent yet, older than 15 minutes.</summary>
    public static int UnsentAlarms(string events, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(events);
        var count = 0;
        foreach (var line in events.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            if (!line.Contains(" unsent ", StringComparison.Ordinal) || line.Length < 20) continue;
            if (DateTimeOffset.TryParse(line[..20], CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at) && now - at > TimeSpan.FromMinutes(15)) count++;
        }
        return count;
    }

    [GeneratedRegex(@"Overall exposure level for \S+:\s*([0-9]+\.[0-9])")]
    private static partial Regex Exposure();

    [GeneratedRegex(@"(?i)(password|passwd|secret|requirepass|api[_-]?key|access[_-]?key|private[_-]?key)\s*[""']?\s*[:=]\s*[""']?[^\s""',}{]{6,}|-----BEGIN [A-Z ]*PRIVATE KEY")]
    private static partial Regex SecretLike();

    /// <summary>True when a /proc/{pid}/status text says the process runs with no-new-privileges.</summary>
    public static bool NoNewPrivileges(string status) =>
        status.Split('\n').Any(l => l.StartsWith("NoNewPrivs:", StringComparison.Ordinal) && l["NoNewPrivs:".Length..].Trim() == "1");
}

/// <summary>The data groups of a pool and the state of its last scrub, from <c>zpool status -p</c>.</summary>
public sealed partial record PoolLayout(string Health, IReadOnlyList<(string Type, int Disks)> Groups, string? Scan, long ScrubErrors, bool DataErrors,
    IReadOnlyList<string> DeviceErrors)
{
    public static PoolLayout Parse(string status, string pool)
    {
        ArgumentNullException.ThrowIfNull(status);
        var lines = status.Replace("\r", "", StringComparison.Ordinal).Split('\n');
        var health = lines.Select(l => l.Trim()).FirstOrDefault(l => l.StartsWith("state:", StringComparison.Ordinal))?["state:".Length..].Trim() ?? "UNKNOWN";
        var scan = lines.Select(l => l.Trim()).FirstOrDefault(l => l.StartsWith("scan:", StringComparison.Ordinal))?["scan:".Length..].Trim();
        var errors = scan is not null && ScrubErrorsPattern().Match(scan) is { Success: true } m ? long.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture) : 0;
        var groups = new List<(string Type, int Disks)>();
        var devices = new List<string>();
        var section = "";
        var inTable = false;
        foreach (var raw in lines)
        {
            if (raw.Trim().StartsWith("NAME", StringComparison.Ordinal) && raw.Contains("CKSUM", StringComparison.Ordinal)) { inTable = true; continue; }
            if (!inTable) continue;
            if (raw.Trim().Length == 0) break;
            var text = raw.TrimStart('\t');
            var level = (text.Length - text.TrimStart(' ').Length) / 2;
            var fields = text.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (level == 0)
            {
                section = fields[0] == pool ? "data" : fields[0];
                continue;
            }
            if (fields.Length >= 5 && (long.TryParse(fields[2], out var r) ? r : 1) + (long.TryParse(fields[3], out var w) ? w : 1) + (long.TryParse(fields[4], out var k) ? k : 1) > 0)
            {
                devices.Add($"{fields[0]} ({fields[2]}/{fields[3]}/{fields[4]})");
            }
            if (section != "data") continue;
            if (level == 1)
            {
                var name = fields[0];
                var dash = name.LastIndexOf('-');
                var type = name.StartsWith("raidz", StringComparison.Ordinal) || name.StartsWith("mirror", StringComparison.Ordinal) || name.StartsWith("draid", StringComparison.Ordinal)
                    ? dash > 0 ? name[..dash] : name : "disk";
                groups.Add((type, type == "disk" ? 1 : 0));
            }
            else if (level == 2 && groups.Count > 0)
            {
                groups[^1] = (groups[^1].Type, groups[^1].Disks + 1);
            }
        }
        var dataErrors = lines.Select(l => l.Trim()).FirstOrDefault(l => l.StartsWith("errors:", StringComparison.Ordinal)) is { } e && !e.Contains("No known data errors", StringComparison.Ordinal);
        return new PoolLayout(health, groups, scan, errors, dataErrors, devices);
    }

    public string Describe()
    {
        var shape = Groups.Count > 0 && Groups.All(g => g == Groups[0])
            ? $"{Groups.Count} x {Name(Groups[0].Type)} of {Groups[0].Disks} disks"
            : string.Join(" + ", Groups.Select(g => $"{Name(g.Type)} of {g.Disks}"));
        return $"{Health}, {shape}; last scrub: {Scan ?? "none yet"}";
    }

    public IEnumerable<string> Findings()
    {
        if (Health != "ONLINE") yield return $"the pool is {Health}";
        if (Groups.Count == 0) yield return "the pool has no data groups";
        foreach (var group in Groups.Where(g => g.Type != "raidz2")) yield return $"the pool has a {Name(group.Type)} group; a vault uses RAID-Z2 groups only";
        if (ScrubErrors > 0) yield return $"the last scrub found {ScrubErrors} error(s) it could not repair";
        if (DataErrors) yield return "the pool reports permanent data errors (zpool status -v)";
        if (DeviceErrors.Count > 0) yield return $"disks report errors (read/write/checksum): {string.Join(", ", DeviceErrors)}; after replacing or checking them: zpool clear {VaultPaths.Pool}";
    }

    private static string Name(string type) => type switch { "raidz2" => "RAID-Z2", "raidz1" or "raidz" => "RAID-Z1", "raidz3" => "RAID-Z3", "mirror" => "mirror", _ => type };

    [GeneratedRegex(@"with (\d+) errors")]
    private static partial Regex ScrubErrorsPattern();
}
