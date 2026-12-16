using System.Text.Json;
using Vaulty.Cli;

namespace Vaulty.Integration.Tests.Cli;

/// <summary>The installer profile vault: pool, datasets, storage service, hardening, snapshots, doctor, update and uninstall.</summary>
public sealed class VaultCliTests
{
    private static readonly string[] PoolDisks = [.. "bcdefghijklm".Select(c => $"/dev/sd{c}")];

    private static readonly InstallAnswers Answers = new()
    {
        Profile = "vault",
        Environment = "production",
        Fqdn = "vault1.example.com",
        Vault = new VaultAnswers(PoolDisks, 6, "10.20.0.10", 8475, ["10.20.0.5"], "monthly", VaultAnswers.DefaultTimeServers),
        Alarms = new AlarmAnswers("alarms@example.com", null, "smtp.example.com", 587, "starttls", "vault1@example.com", "example-password", null),
    };

    private static readonly HostFacts Host = new("vault1.example.com", 10, 96000, false, "ubuntu", "24.04", "x86_64");

    private const string Pairing = "\n  Pairing code:  K7Q2-M9XD-4TRW\n  Valid until:   2027-02-01 10:15:00Z\n";

    private static InstallContext Context(FakeHost host, TextWriter? log = null, InstallAnswers? answers = null) =>
        new(host, answers ?? Answers, Host, FakeHost.Release, "0.1.0", log ?? TextWriter.Null) { SignatureVerified = true };

    /// <summary>A host with twelve empty 10 TB disks and a ZFS that keeps its pool and datasets in memory.</summary>
    private static FakeHost VaultHost()
    {
        var host = new FakeHost();
        foreach (var disk in PoolDisks) host.BlockDevices[disk] = ("disk", 10_000_000_000_000);
        foreach (var release in new[] { FakeHost.Release, FakeHost.NextRelease }) host.Files[$"{release}/bin/vaulty-vault-seal"] = "seal helper";
        var pool = false;
        var datasets = new HashSet<string>(StringComparer.Ordinal);
        host.Script = (file, a) => (file, a.FirstOrDefault()) switch
        {
            ("zpool", "list") when a.Contains("name") => new ProcessResult(pool ? 0 : 1, pool ? "vaulty\n" : "", pool ? "" : "cannot open 'vaulty': no such pool"),
            ("zpool", "create") => Do(() => pool = true),
            ("zpool", "list") => new ProcessResult(0, "109T\tONLINE\n", ""),
            ("zfs", "list") when a.Length == 5 => new ProcessResult(datasets.Contains(a[^1]) ? 0 : 1, "", ""),
            ("zfs", "create") => Do(() => datasets.Add(a[^1])),
            ("runuser", _) when a.Contains("pair") => new ProcessResult(0, Pairing, ""),
            ("runuser", _) when a.Contains("test-alarm") => new ProcessResult(0, "  mail: test alarm sent\n", ""),
            _ => null,
        };
        return host;
    }

    private static ProcessResult Do(Action action)
    {
        action();
        return new ProcessResult(0, "", "");
    }

    private static async Task<FakeHost> InstalledAsync()
    {
        var host = VaultHost();
        using var log = new StringWriter();
        Assert.True(await Installer.For(Answers).RunAsync(Context(host, log), resume: false) == 0, log.ToString());
        host.Commands.Clear();
        return host;
    }

    [Fact]
    public async Task A_vault_gets_two_raidz2_groups_its_datasets_a_hardened_service_and_ssh_off()
    {
        var host = VaultHost();
        using var log = new StringWriter();
        Assert.True(await Installer.For(Answers).RunAsync(Context(host, log), resume: false) == 0, log.ToString());
        var lines = host.CommandLines.ToList();
        int At(string text) => lines.FindIndex(l => l.Contains(text, StringComparison.Ordinal));

        // The pool: two RAID-Z2 groups of six whole disks, compression and deduplication off from the root.
        var create = host.Commands.Single(c => c.File == "zpool" && c.Args[0] == "create").Args;
        Assert.Equal(2, create.Count(a => a == "raidz2"));
        Assert.Equal(PoolDisks[..6], create.SkipWhile(a => a != "raidz2").Skip(1).Take(6));
        Assert.Contains("compression=off", create);
        Assert.Contains("dedup=off", create);
        var objects = host.Commands.Single(c => c.File == "zfs" && c.Args[0] == "create" && c.Args[^1] == "vaulty/objects").Args;
        Assert.Contains("recordsize=1M", objects);
        Assert.Contains("compression=off", objects);
        Assert.Contains("dedup=off", objects);
        Assert.Contains("mountpoint=/srv/vaulty-vault/objects", objects);
        Assert.Contains("zfs create -o canmount=off -o mountpoint=none vaulty/keys", lines);
        Assert.Contains("zfs set org.debian:periodic-scrub=disable vaulty", lines);

        // The firewall: in only from Vaulty to the storage port, out only what the vault needs; enabled last.
        var ufw = host.Commands.Where(c => c.File == "ufw").Select(c => string.Join(' ', c.Args)).ToList();
        Assert.Equal("--force reset", ufw[0]);
        Assert.Equal("--force enable", ufw[^1]);
        Assert.Contains("default deny incoming", ufw);
        Assert.Contains("default deny outgoing", ufw);
        Assert.Contains("allow in from 10.20.0.5 to 10.20.0.10 port 8475 proto tcp comment vaulty", ufw);
        Assert.Contains("allow out 587/tcp comment alarm mail", ufw);
        Assert.DoesNotContain(ufw, r => r.Contains("22", StringComparison.Ordinal) || (r.StartsWith("allow in", StringComparison.Ordinal) && !r.Contains("8475", StringComparison.Ordinal)));
        Assert.Contains("LLMNR=no", host.Files["/etc/systemd/resolved.conf.d/60-vaulty.conf"], StringComparison.Ordinal);

        // Time from four independent sources; no time service or command port on the network.
        var chrony = host.Files[VaultPaths.Chrony];
        Assert.Equal(4, chrony.Split('\n').Count(l => l.StartsWith("server ", StringComparison.Ordinal)));
        Assert.Contains("\nport 0\n", chrony, StringComparison.Ordinal);
        Assert.Contains("\ncmdport 0\n", chrony, StringComparison.Ordinal);

        // The seal helper gets its capability before the release becomes current.
        Assert.Contains($"setcap cap_linux_immutable+ep {FakeHost.Release}/bin/vaulty-vault-seal", lines);
        Assert.Equal(FakeHost.Release, host.Links[Paths.Current]);

        // The storage service's configuration: sealing, the key helper unit, the pool, snapshots; the SMTP password only here.
        using (var vault = JsonDocument.Parse(host.Files[VaultPaths.Config]))
        {
            var v = vault.RootElement.GetProperty("Vault");
            Assert.Equal(VaultPaths.SealHelper, v.GetProperty("SealHelper").GetString());
            Assert.Equal("vaulty-vault-keys", v.GetProperty("KeyHelperUnit").GetString());
            Assert.Equal("vaulty", v.GetProperty("Pool").GetString());
            Assert.Equal("10.20.0.10", v.GetProperty("ListenAddress").GetString());
            Assert.Equal("example-password", v.GetProperty("Alarms").GetProperty("SmtpPassword").GetString());
            Assert.Equal(3, v.GetProperty("SnapshotDatasets").GetArrayLength());
        }
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead, host.Modes[VaultPaths.Config]);
        Assert.Contains($"chgrp vaulty-vault {VaultPaths.Config}", lines);
        Assert.DoesNotContain("example-password", host.Files[Paths.Config], StringComparison.Ordinal);
        Assert.DoesNotContain(lines, l => l.Contains("example-password", StringComparison.Ordinal));
        Assert.Contains("\"Profile\": \"vault\"", host.Files[Paths.Config], StringComparison.Ordinal);
        Assert.Contains("parent=vaulty/keys", host.Files[VaultPaths.KeysConfig], StringComparison.Ordinal);
        Assert.Contains("vaulty-vault-keys@(create|release|cancel|destroy)", host.Files[VaultPaths.Polkit], StringComparison.Ordinal);

        // Units rendered completely; the scrub runs on the first Saturday of the month.
        foreach (var unit in VaultPaths.UnitTemplates) Assert.Empty(Templates.PlaceholdersOf(host.Files[$"/etc/systemd/system/{unit}"]));
        Assert.Contains("OnCalendar=Sat *-*-01..07 06:00:00", host.Files["/etc/systemd/system/vaulty-vault-scrub.timer"], StringComparison.Ordinal);
        Assert.Contains("CapabilityBoundingSet=CAP_LINUX_IMMUTABLE\n", host.Files["/etc/systemd/system/vaulty-vault.service"], StringComparison.Ordinal);
        // systemd forces no-new-privileges on a filter that blocks capset or the setuid family, and that would strip the
        // seal helper of its file capability.
        var deny = host.Files["/etc/systemd/system/vaulty-vault.service"].Split('\n').Where(l => l.StartsWith("SystemCallFilter=~", StringComparison.Ordinal))
            .SelectMany(l => l["SystemCallFilter=~".Length..].Split(' ', StringSplitOptions.RemoveEmptyEntries)).ToList();
        Assert.NotEmpty(deny);
        Assert.DoesNotContain(deny, d => d is "@privileged" or "@setuid" or "capset" || d.StartsWith("set", StringComparison.Ordinal) && d.Contains("id", StringComparison.Ordinal));
        Assert.Contains("NoNewPrivileges=no\n", host.Files["/etc/systemd/system/vaulty-vault.service"], StringComparison.Ordinal);

        // The first snapshots exist before the service starts; SSH goes off after the health check.
        Assert.Equal(2, host.Files[VaultPaths.Ledger].Split('\n', StringSplitOptions.RemoveEmptyEntries).Length);
        Assert.True(At("zfs snapshot -r vaulty@hourly-") < At("restart vaulty-vault.service"));
        Assert.True(At("curl -fsS --max-time 5 http://127.0.0.1:8476/healthz") < At("mask ssh.socket"));
        Assert.Contains("systemctl mask ssh.service", lines);

        // The report: 0600, complete, without the pairing code, which is shown on the console only.
        var report = Assert.Single(host.Files, f => f.Key.StartsWith("/root/vaulty-vault-install-report-", StringComparison.Ordinal));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, host.Modes[report.Key]);
        Assert.Empty(Templates.PlaceholdersOf(report.Value));
        Assert.Contains("2 x RAID-Z2 of 6 disks", report.Value, StringComparison.Ordinal);
        Assert.DoesNotContain("K7Q2-M9XD-4TRW", report.Value, StringComparison.Ordinal);
        Assert.Contains("Pairing code:  K7Q2-M9XD-4TRW", log.ToString(), StringComparison.Ordinal);
        Assert.Contains("runuser -u vaulty-vault -- /opt/vaulty/current/bin/vaulty-vault pair", lines);
        Assert.False(host.FileExists(Paths.InstallState));
    }

    [Theory]
    [InlineData("count", "give a multiple of 6")]
    [InlineData("system", "is the system disk")]
    [InlineData("data", "holds data (ext4)")]
    [InlineData("partition", "is a part, not a whole disk")]
    [InlineData("webhook", "alarms.webhook must be an https:// address")]
    [InlineData("everyone", "not every address")]
    [InlineData("files", "is not a disk")]
    [InlineData("pool", "A ZFS pool named vaulty already exists")]
    public async Task A_vault_with_wrong_disks_or_answers_is_refused_before_anything_changes(string problem, string expected)
    {
        var host = VaultHost();
        var answers = Answers;
        var vault = Answers.Vault!;
        switch (problem)
        {
            case "count": answers = Answers with { Vault = vault with { Disks = PoolDisks[..11] } }; break;
            case "system": answers = Answers with { Vault = vault with { Disks = ["/dev/sda", .. PoolDisks[1..]] } }; host.BlockDevices["/dev/sda"] = ("disk", 64L << 30); break;
            case "partition": host.BlockDevices["/dev/sdc"] = ("part", 10_000_000_000_000); break;
            case "webhook": answers = Answers with { Alarms = Answers.Alarms! with { Webhook = "http://alarms.example.com/hook" } }; break;
            case "everyone": answers = Answers with { Vault = vault with { AllowFrom = ["0.0.0.0/0"] } }; break;
            case "files": answers = Answers with { Vault = vault with { Disks = [.. Enumerable.Range(1, 12).Select(i => $"/var/tmp/disk{i}.img")] } }; break;
            case "pool": host.Files["/usr/sbin/zpool"] = ""; break;
            case "data":
                var inner = host.Script;
                host.Script = (file, a) => file == "blkid" && a.Contains("TYPE") && a[^1] == "/dev/sdd" ? new ProcessResult(0, "ext4\n", "") : inner(file, a);
                break;
        }
        if (problem == "pool")
        {
            var inner = host.Script;
            host.Script = (file, a) => file == "zpool" && a[0] == "list" ? new ProcessResult(0, "vaulty\n", "") : inner(file, a);
        }
        using var log = new StringWriter();
        Assert.Equal(1, await Installer.For(answers).RunAsync(Context(host, log, answers), resume: false));
        Assert.Contains(expected, log.ToString(), StringComparison.Ordinal);
        Assert.Contains("nothing on this host was changed", log.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(host.Commands, c => c.File is "zpool" or "zfs" or "ufw" or "apt-get" && c.Args[0] is not "list");
        Assert.False(host.FileExists(Paths.InstallState));
    }

    [Fact]
    public void The_example_answers_file_is_a_valid_vault_and_files_stand_in_for_disks_only_in_development()
    {
        var example = InstallAnswers.Parse(File.ReadAllText(Path.Combine(FakeHost.Repository, "deploy", "install", "vault-answers.example.yaml")));
        Assert.True(example.IsVault);
        Assert.Empty(example.Validate(10));
        Assert.Equal(12, example.Vault!.Disks.Count);
        Assert.Equal(2, example.Vault.Groups);
        Assert.True(example.Alarms!.Mail);

        var development = InstallAnswers.Parse("""
            profile: vault
            environment: development
            fqdn: vault-ci.example.com
            vault:
              disks: /var/tmp/d01.img /var/tmp/d02.img /var/tmp/d03.img /var/tmp/d04.img /var/tmp/d05.img /var/tmp/d06.img
              listen_address: 10.1.0.4
              allow_from: 10.1.0.4
            alarms:
              webhook: http://127.0.0.1:9099/alarms
            """);
        Assert.Empty(development.Validate(4));
        Assert.Equal(6, development.Vault!.GroupWidth);
        Assert.Equal(8475, development.Vault.Port);
        Assert.NotEmpty((development with { Environment = "production" }).Validate(4));
        Assert.Contains(InstallAnswers.Parse("profile: vault\nfqdn: v.example.com\n").Validate(4), p => p.Contains("needs a vault block", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Snapshots_are_made_every_hour_kept_48_hours_daily_ones_30_days_and_the_ledger_follows()
    {
        var host = VaultHost();
        var start = new DateTimeOffset(2027, 2, 1, 10, 0, 0, TimeSpan.Zero);
        await VaultSnapshots.RunAsync(host, start, TextWriter.Null, CancellationToken.None);
        Assert.Equal(["hourly-20270201-1000", "daily-20270201"], VaultSnapshots.ReadLedger(host).Select(e => e.Name));
        Assert.Contains("zfs snapshot -r vaulty@hourly-20270201-1000", host.CommandLines);

        for (var hour = 1; hour <= 49; hour++) await VaultSnapshots.RunAsync(host, start.AddHours(hour), TextWriter.Null, CancellationToken.None);
        var names = VaultSnapshots.ReadLedger(host).Select(e => e.Name).ToList();
        Assert.DoesNotContain("hourly-20270201-1000", names);
        Assert.Contains("hourly-20270201-1100", names);
        Assert.Contains("zfs destroy -r vaulty@hourly-20270201-1000", host.CommandLines);
        Assert.Equal(["daily-20270201", "daily-20270202", "daily-20270203"], names.Where(n => n.StartsWith("daily-", StringComparison.Ordinal)));
        Assert.Equal(49, names.Count(n => n.StartsWith("hourly-", StringComparison.Ordinal)));

        // The ledger loses a snapshot before it is destroyed, so the storage service never reports the schedule's own pruning.
        var lines = host.CommandLines.ToList();
        Assert.True(lines.IndexOf("zfs destroy -r vaulty@hourly-20270201-1000") > lines.IndexOf("zfs snapshot -r vaulty@hourly-20270203-1100"));
        await VaultSnapshots.RunAsync(host, start.AddDays(31), TextWriter.Null, CancellationToken.None);
        Assert.DoesNotContain("daily-20270201", VaultSnapshots.ReadLedger(host).Select(e => e.Name));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead, host.Modes[VaultPaths.Ledger]);
    }

    private const string CleanStatus = """
          pool: vaulty
         state: ONLINE
          scan: scrub repaired 0B in 00:00:03 with 0 errors on Sat Feb  6 06:00:03 2027
        config:

        	NAME            STATE     READ WRITE CKSUM
        	vaulty          ONLINE       0     0     0
        	  raidz2-0      ONLINE       0     0     0
        	    sdb         ONLINE       0     0     0
        	    sdc         ONLINE       0     0     0
        	    sdd         ONLINE       0     0     0
        	    sde         ONLINE       0     0     0
        	    sdf         ONLINE       0     0     0
        	    sdg         ONLINE       0     0     0
        	  raidz2-1      ONLINE       0     0     0
        	    sdh         ONLINE       0     0     0
        	    sdi         ONLINE       0     0     0
        	    sdj         ONLINE       0     0     0
        	    sdk         ONLINE       0     0     0
        	    sdl         ONLINE       0     0     0
        	    sdm         ONLINE       0     0     0

        errors: No known data errors
        """;

    private const string Firewall = """
        Status: active
        Logging: on (low)
        Default: deny (incoming), deny (outgoing), deny (routed)
        New profiles: skip

        To                         Action      From
        --                         ------      ----
        10.20.0.10 8475/tcp        ALLOW IN    10.20.0.5                  # vaulty
        53                         ALLOW OUT   Anywhere                   # dns
        443/tcp                    ALLOW OUT   Anywhere                   # packages and alarm webhook
        53 (v6)                    ALLOW OUT   Anywhere (v6)              # dns
        """;

    private const string Listeners = """
        udp   UNCONN 0      0         127.0.0.54:53         0.0.0.0:*
        udp   UNCONN 0      0      127.0.0.53%lo:53         0.0.0.0:*
        udp   UNCONN 0      0    10.20.0.10%eth0:68         0.0.0.0:*
        tcp   LISTEN 0      512       10.20.0.10:8475       0.0.0.0:*
        tcp   LISTEN 0      512        127.0.0.1:8476       0.0.0.0:*
        tcp   LISTEN 0      4096   127.0.0.53%lo:53         0.0.0.0:*
        """;

    [Fact]
    public void Doctor_reports_a_vault_without_alarm_channel_and_each_channel_that_fails()
    {
        var lines = new List<string>();
        Assert.Equal(["the vault has no alarm channel: add one in Vaulty under Settings > Storage"],
            VaultDoctor.AlarmChannelFindings(1, "No alarm channel: this vault cannot warn anyone.", development: false, lines));
        Assert.Empty(VaultDoctor.AlarmChannelFindings(1, "No alarm channel", development: true, lines));
        Assert.Contains("alarms: no alarm channel (development)", lines);

        const string Output = """
            console  mail                             last delivered 2026-12-15 09:00:00Z
            portal   webhook Teams                    FAILING since 2026-12-16 08:00:00Z: The receiver answered 404 Not Found.
            portal   webhook Slack                    nothing sent yet
            """;
        Assert.Equal(["alarm channel webhook Teams fails: since 2026-12-16 08:00:00Z: The receiver answered 404 Not Found."],
            VaultDoctor.AlarmChannelFindings(0, Output, development: false, []));
    }

    [Fact]
    public void Doctor_reads_firewall_listeners_pool_and_alarm_log()
    {
        Assert.Empty(VaultDoctor.FirewallFindings(Firewall, 8475));
        Assert.Contains(VaultDoctor.FirewallFindings(Firewall + "\n22/tcp                     ALLOW IN    Anywhere\n", 8475),
            f => f.Contains("more than the storage port", StringComparison.Ordinal));
        Assert.Contains(VaultDoctor.FirewallFindings(Firewall.Replace("deny (outgoing)", "allow (outgoing)", StringComparison.Ordinal), 8475),
            f => f.Contains("by default", StringComparison.Ordinal));
        Assert.Equal(["the firewall (ufw) is not active"], VaultDoctor.FirewallFindings("Status: inactive", 8475));

        Assert.Empty(VaultDoctor.ListenerFindings(Listeners, 8475));
        Assert.Equal(["tcp port 22 listens on every address; only 8475/tcp may", "udp port 5355 listens on every address; only 8475/tcp may"],
            VaultDoctor.ListenerFindings(Listeners + "\ntcp   LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nudp   UNCONN 0 0 *:5355 *:*\n", 8475));

        var pool = PoolLayout.Parse(CleanStatus, "vaulty");
        Assert.Empty(pool.Findings());
        Assert.StartsWith("ONLINE, 2 x RAID-Z2 of 6 disks", pool.Describe(), StringComparison.Ordinal);
        var mirror = PoolLayout.Parse(CleanStatus.Replace("raidz2-1", "mirror-1", StringComparison.Ordinal), "vaulty");
        Assert.Contains(mirror.Findings(), f => f.Contains("mirror", StringComparison.Ordinal));
        var damaged = PoolLayout.Parse(CleanStatus.Replace("with 0 errors", "with 2 errors", StringComparison.Ordinal)
            .Replace("sdk         ONLINE       0     0     0", "sdk         ONLINE       0     0    17", StringComparison.Ordinal), "vaulty");
        Assert.Contains(damaged.Findings(), f => f.Contains("2 error(s)", StringComparison.Ordinal));
        Assert.Contains(damaged.Findings(), f => f.Contains("sdk (0/0/17)", StringComparison.Ordinal));

        var now = new DateTimeOffset(2027, 2, 1, 12, 0, 0, TimeSpan.Zero);
        Assert.Equal(1, VaultDoctor.UnsentAlarms("""
            2027-02-01 10:00:00Z  warning  pairing-opened               sent    A pairing code was shown on the console.
            2027-02-01 11:00:00Z  critical zfs-snapshot-deleted         unsent  1 ZFS snapshot(s) ...
            2027-02-01 11:59:00Z  warning  console-login                unsent  Someone signed in ...
            2027-02-01 11:59:30Z  info     clock                        log     ...
            """, now));
    }

    /// <summary>The answers of a healthy, installed vault to everything vaulty doctor asks.</summary>
    private static void Healthy(FakeHost host, Func<string, string[], ProcessResult?>? change = null)
    {
        var ledger = VaultSnapshots.ReadLedger(host);
        var snapshots = string.Concat(ledger.SelectMany(e => VaultPaths.SnapshotDatasets.Select(d => $"{d}@{e.Name}\t{e.CreatedAt.ToUnixTimeSeconds()}\n")));
        var inner = host.Script;
        host.Script = (file, a) => change?.Invoke(file, a) ?? (file, string.Join(' ', a)) switch
        {
            ("stat", var s) when s.EndsWith(VaultPaths.Config, StringComparison.Ordinal) => new ProcessResult(0, "640 root vaulty-vault\n", ""),
            ("stat", var s) when s.EndsWith("vaulty-vault-seal", StringComparison.Ordinal) => new ProcessResult(0, "root 755\n", ""),
            ("stat", var s) when s.EndsWith(VaultPaths.KeysConfig, StringComparison.Ordinal) => new ProcessResult(0, "644 root\n", ""),
            ("getcap", _) => new ProcessResult(0, $"{a[0]} cap_linux_immutable=ep\n", ""),
            ("systemctl", var s) when s.StartsWith("show -p MainPID", StringComparison.Ordinal) => new ProcessResult(0, "4339\n", ""),
            ("cat", "/proc/4339/status") => new ProcessResult(0, "Name:\tvaulty-vault\nNoNewPrivs:\t0\nSeccomp:\t2\n", ""),
            ("zpool", "status -p vaulty") => new ProcessResult(0, CleanStatus, ""),
            ("zfs", var s) when s.StartsWith("get", StringComparison.Ordinal) => new ProcessResult(0, "1048576\noff\noff\n", ""),
            ("zfs", var s) when s.StartsWith("list -H -p -t snapshot", StringComparison.Ordinal) => new ProcessResult(0, snapshots, ""),
            ("findmnt", var s) when s.EndsWith(VaultPaths.Objects, StringComparison.Ordinal) => new ProcessResult(0, "vaulty/objects\n", ""),
            ("systemctl", var s) when s.StartsWith("is-active ssh", StringComparison.Ordinal) => new ProcessResult(3, "inactive\n", ""),
            ("systemctl", var s) when s.StartsWith("is-enabled ssh", StringComparison.Ordinal) => new ProcessResult(1, "masked\n", ""),
            ("ufw", _) => new ProcessResult(0, Firewall, ""),
            ("ss", _) => new ProcessResult(0, Listeners, ""),
            ("chronyc", _) => new ProcessResult(0, "Reference ID    : A29FC87B\nLeap status     : Normal\n", ""),
            ("runuser", var s) when s.Contains("events", StringComparison.Ordinal) => new ProcessResult(0, "2027-02-01 10:00:00Z  warning  pairing-opened  sent    ...\n", ""),
            _ => inner(file, a),
        };
    }

    [Fact]
    public async Task Doctor_finds_nothing_on_a_healthy_vault_and_reports_what_breaks_its_hardening()
    {
        var host = await InstalledAsync();
        var now = VaultSnapshots.ReadLedger(host).Max(e => e.CreatedAt).AddMinutes(20);
        var installed = host.Script;
        Healthy(host);
        var (findings, lines) = await VaultDoctor.CheckAsync(host, Answers, now, CancellationToken.None);
        Assert.True(findings.Count == 0, string.Join("\n", findings));
        Assert.Contains(lines, l => l.StartsWith("pool: ONLINE, 2 x RAID-Z2 of 6 disks", StringComparison.Ordinal));
        Assert.Contains("time: synchronised", lines);

        using var output = new StringWriter();
        Assert.Equal(0, await CliApp.RunAsync(["doctor"], host, output, TextWriter.Null, checkRoot: false));
        Assert.Contains("No findings.", output.ToString(), StringComparison.Ordinal);

        async Task<IReadOnlyList<string>> With(Func<string, string[], ProcessResult?> change)
        {
            host.Script = installed;
            Healthy(host, change);
            return (await VaultDoctor.CheckAsync(host, Answers, now, CancellationToken.None)).Findings;
        }
        Assert.Contains(await With((f, a) => f == "systemctl" && a[0] == "is-active" && a[1] == "ssh.socket" ? new ProcessResult(0, "active\n", "") : null),
            f => f.Contains("ssh.socket is running", StringComparison.Ordinal));
        Assert.Contains(await With((f, _) => f == "getcap" ? new ProcessResult(0, "", "") : null), f => f.Contains("does not hold CAP_LINUX_IMMUTABLE", StringComparison.Ordinal));
        Assert.Contains(await With((f, a) => f == "cat" && a[0] == "/proc/4339/status" ? new ProcessResult(0, "NoNewPrivs:\t1\n", "") : null),
            f => f.Contains("runs with no-new-privileges", StringComparison.Ordinal));
        Assert.Contains(await With((f, _) => f == "ss" ? new ProcessResult(0, Listeners + "\ntcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n", "") : null),
            f => f.Contains("tcp port 22", StringComparison.Ordinal));
        Assert.Contains(await With((f, a) => f == "zfs" && a[0] == "list" ? new ProcessResult(0, "", "") : null),
            f => f.Contains("deleted outside the schedule", StringComparison.Ordinal));
        Assert.Contains(await With((f, a) => f == "curl" ? new ProcessResult(7, "", "connection refused") : null),
            f => f.Contains("does not answer its health check", StringComparison.Ordinal));
        Assert.Contains(await With((f, a) => f == "runuser" && a.Contains("events") ? new ProcessResult(0, "2020-01-01 10:00:00Z  critical scrub-errors  unsent  ...\n", "") : null),
            f => f.Contains("could not be sent", StringComparison.Ordinal));
        Assert.Contains(await With((f, a) => f == "systemd-analyze" ? new ProcessResult(0, "→ Overall exposure level for vaulty-vault.service: 4.2 OK", "") : null),
            f => f.Contains("exposure 4.2", StringComparison.Ordinal));
        host.Script = installed;
        Healthy(host);
        var stale = await VaultDoctor.CheckAsync(host, Answers, now.AddHours(3), CancellationToken.None);
        Assert.Contains(stale.Findings, f => f.Contains("hourly schedule has stopped", StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_update_gives_the_new_seal_helper_its_capability_first_and_a_release_that_does_not_start_is_rolled_back()
    {
        var host = await InstalledAsync();
        using var log = new StringWriter();
        Assert.Equal(0, await new Updater(host, log) { HealthTimeout = TimeSpan.Zero }.UpdateAsync(FakeHost.NextRelease, null, false, false));
        Assert.Equal(FakeHost.NextRelease, host.Links[Paths.Current]);
        Assert.Equal(FakeHost.Release, host.Links[Paths.Previous]);
        var lines = host.CommandLines.ToList();
        int At(string text) => lines.FindIndex(l => l.Contains(text, StringComparison.Ordinal));
        Assert.True(At($"setcap cap_linux_immutable+ep {FakeHost.NextRelease}/bin/vaulty-vault-seal") < At("stop vaulty-vault.service"));
        Assert.True(At("stop vaulty-vault.service") < At("start vaulty-vault.service"));
        Assert.DoesNotContain(lines, l => l.Contains("vaulty-migrate", StringComparison.Ordinal) || l.Contains("vaulty-web", StringComparison.Ordinal));
        Assert.Contains("The vault runs 0.1.1", log.ToString(), StringComparison.Ordinal);

        host.Links[Paths.Current] = FakeHost.Release;
        host.Links.Remove(Paths.Previous);
        var inner = host.Script;
        host.Script = (file, a) => file == "curl" && host.Links[Paths.Current] == FakeHost.NextRelease ? new ProcessResult(7, "", "connection refused") : inner(file, a);
        using var failing = new StringWriter();
        Assert.Equal(2, await new Updater(host, failing) { HealthTimeout = TimeSpan.Zero }.UpdateAsync(FakeHost.NextRelease, null, false, false));
        Assert.Equal(FakeHost.Release, host.Links[Paths.Current]);
        Assert.Contains("Rolled back to 0.1.0; it is healthy.", failing.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_vault_puts_vaulty_on_the_path_and_sends_a_test_alarm_before_the_pairing_code()
    {
        var host = VaultHost();
        using var log = new StringWriter();
        Assert.True(await Installer.For(Answers).RunAsync(Context(host, log), resume: false) == 0, log.ToString());
        Assert.Equal(Paths.CommandTarget, host.Links[Paths.Command]);
        var lines = host.CommandLines.ToList();
        var test = lines.FindIndex(l => l == "runuser -u vaulty-vault -- /opt/vaulty/current/bin/vaulty-vault test-alarm");
        Assert.True(test >= 0 && test < lines.FindIndex(l => l.EndsWith("vaulty-vault pair", StringComparison.Ordinal)));
        Assert.Contains("mail: test alarm sent", log.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_test_alarm_that_fails_is_a_warning_and_does_not_stop_the_installation()
    {
        var host = VaultHost();
        var inner = host.Script;
        host.Script = (f, a) => f == "runuser" && a.Contains("test-alarm")
            ? new ProcessResult(1, "  mail: FAILED, the remote certificate was rejected\n", "")
            : inner!(f, a);
        using var log = new StringWriter();
        Assert.True(await Installer.For(Answers).RunAsync(Context(host, log), resume: false) == 0, log.ToString());
        Assert.Contains("WARNING: the test alarm could not be sent", log.ToString(), StringComparison.Ordinal);
        Assert.Contains("vaulty vault test-alarm", log.ToString(), StringComparison.Ordinal);
        Assert.Contains("Pairing code", log.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Uninstall_purge_removes_the_vault_but_only_exports_its_pool()
    {
        var host = await InstalledAsync();
        using var output = new StringWriter();
        Assert.Equal(0, await CliApp.RunAsync(["uninstall", "--purge", "--confirm", "vaulty-test.example.com"], host, output, TextWriter.Null, checkRoot: false));
        Assert.Contains("zpool export vaulty", host.CommandLines);
        Assert.DoesNotContain(host.CommandLines, l => l.StartsWith("zpool destroy", StringComparison.Ordinal) || l.StartsWith("zfs destroy", StringComparison.Ordinal));
        Assert.Contains("userdel vaulty-vault", host.CommandLines);
        Assert.DoesNotContain(host.Files.Keys, k => k.StartsWith(VaultPaths.Etc, StringComparison.Ordinal) || k.StartsWith("/etc/systemd/system/vaulty-vault", StringComparison.Ordinal));
        Assert.Contains("exported, not destroyed", output.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Paths.Command, host.Links.Keys);
    }

    [Fact]
    public async Task The_vault_commands_run_as_the_service_user_and_snapshot_runs_the_schedule()
    {
        var host = await InstalledAsync();
        using var output = new StringWriter();
        Assert.Equal(0, await CliApp.RunAsync(["vault", "pair"], host, output, TextWriter.Null, checkRoot: false));
        Assert.Contains("K7Q2-M9XD-4TRW", output.ToString(), StringComparison.Ordinal);
        Assert.Equal(0, await CliApp.RunAsync(["vault", "clock", "confirm"], host, output, TextWriter.Null, checkRoot: false));
        Assert.Contains("runuser -u vaulty-vault -- /opt/vaulty/current/bin/vaulty-vault clock confirm", host.CommandLines);
        Assert.Equal(1, await CliApp.RunAsync(["vault", "rm", "-rf"], host, output, TextWriter.Null, checkRoot: false));
        host.Files.Remove(VaultPaths.Ledger);
        Assert.Equal(0, await CliApp.RunAsync(["vault", "snapshot"], host, output, TextWriter.Null, checkRoot: false));
        Assert.Contains(host.CommandLines, l => l.StartsWith("zfs snapshot -r vaulty@", StringComparison.Ordinal));
    }

    private static string AlarmMailLine(DateTimeOffset notAfter, string sender = "vault1-alarms@example.com")
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=Vaulty Vault alarms (vault1.example.com)", rsa,
            System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(notAfter.AddDays(-730), notAfter);
        var pfx = Convert.ToBase64String(certificate.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pkcs12));
        return $"{AlarmMailConnection.Prefix}11111111-2222-3333-4444-555555555555:66666666-7777-8888-9999-000000000000:{sender}:{pfx}";
    }

    [Fact]
    public async Task Alarm_mail_through_Microsoft_365_replaces_SMTP_keeps_the_webhook_and_sends_a_test_alarm()
    {
        var host = await InstalledAsync();
        var config = System.Text.Json.Nodes.JsonNode.Parse(host.Files[VaultPaths.Config])!;
        config["Vault"]!["Alarms"]!["WebhookUrl"] = "https://alarms.example.com/vault";
        host.Files[VaultPaths.Config] = config.ToJsonString();
        var line = AlarmMailLine(DateTimeOffset.UtcNow.AddDays(700));
        using var output = new StringWriter();

        Assert.Equal(0, await VaultAlarmMail.RunAsync(["alarm-mail", "--to", "storage-alarms@example.com"], host, () => line, output, CancellationToken.None));

        using var written = JsonDocument.Parse(host.Files[VaultPaths.Config]);
        var alarms = written.RootElement.GetProperty("Vault").GetProperty("Alarms");
        foreach (var smtp in new[] { "SmtpHost", "SmtpPort", "SmtpSecurity", "SmtpUserName", "SmtpPassword" }) Assert.False(alarms.TryGetProperty(smtp, out _), smtp);
        Assert.Equal("https://alarms.example.com/vault", alarms.GetProperty("WebhookUrl").GetString());
        Assert.Equal("vault1-alarms@example.com", alarms.GetProperty("MailFrom").GetString());
        Assert.Equal("storage-alarms@example.com", alarms.GetProperty("MailTo").GetString());
        Assert.Equal("11111111-2222-3333-4444-555555555555", alarms.GetProperty("GraphTenantId").GetString());
        Assert.Equal("66666666-7777-8888-9999-000000000000", alarms.GetProperty("GraphClientId").GetString());
        Assert.Equal(line.Split(':')[^1], alarms.GetProperty("GraphCertificate").GetString());
        Assert.Contains($"chgrp {VaultPaths.User} {VaultPaths.Config}", host.CommandLines);
        Assert.Contains($"systemctl restart {VaultPaths.Service}", host.CommandLines);
        Assert.Contains(host.CommandLines, l => l.EndsWith("vaulty-vault test-alarm", StringComparison.Ordinal));
        // The private key is never echoed.
        Assert.DoesNotContain(line.Split(':')[^1][..40], output.ToString(), StringComparison.Ordinal);
        Assert.Contains("Check that it arrived", output.ToString(), StringComparison.Ordinal);

        // Nothing changes on a wrong line, an expired certificate or without a recipient.
        var before = host.Files[VaultPaths.Config];
        await Assert.ThrowsAsync<InstallException>(() => VaultAlarmMail.RunAsync(["alarm-mail", "--to", "storage-alarms@example.com"], host, () => "hello", TextWriter.Null, CancellationToken.None));
        await Assert.ThrowsAsync<InstallException>(() => VaultAlarmMail.RunAsync(["alarm-mail", "--to", "storage-alarms@example.com"], host,
            () => AlarmMailLine(DateTimeOffset.UtcNow.AddDays(-1)), TextWriter.Null, CancellationToken.None));
        await Assert.ThrowsAsync<InstallException>(() => VaultAlarmMail.RunAsync(["alarm-mail"], host, () => line, TextWriter.Null, CancellationToken.None));
        await Assert.ThrowsAsync<InstallException>(() => VaultAlarmMail.RunAsync(["alarm-mail", "--to", "storage-alarms@example.com"], host,
            () => line[..^20], TextWriter.Null, CancellationToken.None));
        Assert.Equal(before, host.Files[VaultPaths.Config]);

        // A resumed installation writes the configuration again from the answers: the Microsoft 365 mail stays.
        var again = VaultSteps.VaultConfigJson(Answers with { Alarms = Answers.Alarms! with { SmtpHost = null, MailTo = null, Webhook = "https://alarms.example.com/vault" } }, before);
        using var kept = JsonDocument.Parse(again);
        Assert.Equal("66666666-7777-8888-9999-000000000000", kept.RootElement.GetProperty("Vault").GetProperty("Alarms").GetProperty("GraphClientId").GetString());
    }

    [Fact]
    public async Task Doctor_warns_a_month_before_the_alarm_mail_certificate_expires()
    {
        var host = await InstalledAsync();
        var now = VaultSnapshots.ReadLedger(host).Max(e => e.CreatedAt).AddMinutes(20);
        Healthy(host);
        host.Files[VaultPaths.Config] = VaultAlarmMail.Configure(host.Files[VaultPaths.Config], AlarmMailConnection.Parse(AlarmMailLine(DateTimeOffset.UtcNow.AddDays(400)), DateTimeOffset.UtcNow),
            "storage-alarms@example.com");
        Assert.DoesNotContain((await VaultDoctor.CheckAsync(host, Answers, now, CancellationToken.None)).Findings, f => f.Contains("alarm mail", StringComparison.Ordinal));
        host.Files[VaultPaths.Config] = VaultAlarmMail.Configure(host.Files[VaultPaths.Config], AlarmMailConnection.Parse(AlarmMailLine(DateTimeOffset.UtcNow.AddDays(12)), DateTimeOffset.UtcNow),
            "storage-alarms@example.com");
        Assert.Contains((await VaultDoctor.CheckAsync(host, Answers, now, CancellationToken.None)).Findings,
            f => f.Contains("alarm mail through Microsoft 365 expires on", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_new_vault_can_choose_alarm_mail_through_Microsoft_365_and_connects_it_after_the_installation()
    {
        var answers = InstallAnswers.Parse("""
            profile: vault
            environment: production
            fqdn: vault2.example.com
            vault:
              disks: /dev/sdb /dev/sdc /dev/sdd /dev/sde /dev/sdf /dev/sdg
              listen_address: 10.20.0.11
              allow_from: 10.20.0.5
            alarms:
              microsoft365: yes
              mail_to: storage-alarms@example.com
            """);
        Assert.Empty(answers.Validate(8));
        Assert.True(answers.Alarms!.Microsoft365);
        Assert.False(answers.Alarms.Mail);
        Assert.Contains((answers with { Alarms = answers.Alarms with { SmtpHost = "smtp.example.com" } }).Validate(8),
            p => p.Contains("replaces SMTP", StringComparison.Ordinal));
        Assert.Contains((answers with { Alarms = answers.Alarms with { MailTo = null, Webhook = "https://alarms.example.com/v" } }).Validate(8),
            p => p.Contains("need alarms.mail_to", StringComparison.Ordinal));
        using var config = JsonDocument.Parse(VaultSteps.VaultConfigJson(answers, null));
        Assert.Equal("storage-alarms@example.com", config.RootElement.GetProperty("Vault").GetProperty("Alarms").GetProperty("MailTo").GetString());

        var host = VaultHost();
        using var log = new StringWriter();
        await VaultSteps.TestAlarmAsync(new InstallContext(host, answers, Host, FakeHost.Release, "0.1.0", log), CancellationToken.None);
        Assert.Contains("vaulty vault alarm-mail --to storage-alarms@example.com", log.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(host.CommandLines, l => l.Contains("test-alarm", StringComparison.Ordinal));
    }
}
