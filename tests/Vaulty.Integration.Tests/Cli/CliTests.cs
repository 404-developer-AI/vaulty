using System.Text.Json;
using Vaulty.Cli;

namespace Vaulty.Integration.Tests.Cli;

/// <summary>A host in memory: files, links and scripted process results; every command is recorded with its input.</summary>
internal sealed class FakeHost : IHostShell
{
    public const string Release = "/opt/vaulty/releases/0.1.0";
    public const string NextRelease = "/opt/vaulty/releases/0.1.1";
    public static readonly string SetupToken = new('c', 40);
    internal static readonly string Repository = FindRepository();

    public Dictionary<string, string> Files { get; } = new(StringComparer.Ordinal);
    public Dictionary<string, string> Links { get; } = new(StringComparer.Ordinal);
    public HashSet<string> Directories { get; } = new(StringComparer.Ordinal);
    public List<(string File, string[] Args, string? Input, IReadOnlyDictionary<string, string>? Environment)> Commands { get; } = [];
    public Func<string, string[], ProcessResult?> Script { get; set; } = (_, _) => null;

    public FakeHost()
    {
        foreach (var release in new[] { Release, NextRelease })
        {
            Directories.Add(release);
            Files[$"{release}/compose/images.json"] = """
                {"temporal":{"version":"1.29.1","digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"},
                 "temporal-ui":{"version":"2.40.1","digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222"},
                 "valkey":{"version":"8.1.3","digest":"sha256:3333333333333333333333333333333333333333333333333333333333333333"},
                 "admin-tools":{"version":"1.29.1","digest":"sha256:4444444444444444444444444444444444444444444444444444444444444444"}}
                """;
        }
        Files["/etc/os-release"] = "ID=ubuntu\nVERSION_ID=\"24.04\"\n";
        Files["/proc/meminfo"] = "MemTotal:       16384000 kB\n";
    }

    private static string FindRepository()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
        {
            if (File.Exists(Path.Combine(d.FullName, "Vaulty.slnx"))) return d.FullName;
        }
        throw new InvalidOperationException("repository root not found");
    }

    /// <summary>A release directory reads the real templates of the repository: templates/ and compose/ come from deploy/install.</summary>
    private static string? FromRepository(string path)
    {
        foreach (var release in new[] { Release, NextRelease })
        {
            if (!path.StartsWith(release + "/", StringComparison.Ordinal)) continue;
            var rest = path[(release.Length + 1)..];
            if (rest.StartsWith("templates/", StringComparison.Ordinal)) rest = rest["templates/".Length..];
            var file = Path.Combine(Repository, "deploy", "install", rest.Replace('/', Path.DirectorySeparatorChar));
            return File.Exists(file) ? File.ReadAllText(file) : null;
        }
        return null;
    }

    public Task<ProcessResult> RunAsync(string file, IReadOnlyList<string> args, string? input = null, IReadOnlyDictionary<string, string>? environment = null,
        CancellationToken cancellationToken = default)
    {
        if (file == "timeout") return RunAsync(args[1], args.Skip(2).ToList(), input, environment, cancellationToken); // coreutils timeout <seconds> <command>
        var a = args.ToArray();
        Commands.Add((file, a, input, environment));
        var scripted = Script(file, a);
        if (scripted is not null) return Task.FromResult(scripted);
        // systemd-creds keeps what it encrypts (as plain text in this fake) and gives it back on decrypt.
        if (file == "systemd-creds" && a[0] == "encrypt") { Files[a[^1]] = input ?? ""; return Task.FromResult(new ProcessResult(0, "", "")); }
        if (file == "systemd-creds" && a[0] == "decrypt") return Task.FromResult(Files.TryGetValue(a[^2], out var plain) ? new ProcessResult(0, plain, "") : new ProcessResult(1, "", "no such credential"));
        if (Disks(file, a) is { } disk) return Task.FromResult(disk);
        var output = (file, a.FirstOrDefault()) switch
        {
            ("nproc", _) => "8",
            ("uname", _) => "x86_64",
            ("hostname", _) => "vaulty-test.example.com",
            ("systemctl", "is-active") => "active",
            ("docker", "run") when a.Contains("health") => "SERVING",
            ("sh", "-c") when a[1].Contains("valkey-cli", StringComparison.Ordinal) => "PONG",
            ("runuser", _) when a.Contains("SELECT 1") => "1",
            ("runuser", _) when a.Contains("count(*)", StringComparer.Ordinal) || a.Any(x => x.Contains("count(*)", StringComparison.Ordinal)) => "0",
            ("systemd-run", _) when a.Contains("setup-token") => SetupToken,
            ("stat", _) => "700",
            ("ufw", "status") => "Status: active",
            ("systemd-analyze", _) => $"→ Overall exposure level for {a.Last()}: 1.8 OK",
            ("systemd-creds", "has-tpm2") => "",
            _ => "",
        };
        var exit = (file, a.FirstOrDefault()) switch
        {
            ("getent", _) or ("id", _) or ("findmnt", _) or ("blkid", _) or ("cryptsetup", "isLuks") => 1,
            ("systemd-creds", "has-tpm2") => 1,
            ("docker", "run") when a.Contains("describe-schema") => 1,
            ("docker", "run") when a.Contains("describe") && a.Contains("namespace") => 1,
            _ => 0,
        };
        return Task.FromResult(new ProcessResult(exit, output, ""));
    }

    /// <summary>A system disk of 64 GiB with / on its second partition, and two empty disks: /dev/sdb (256 GiB) and /dev/sdc (128 GiB).</summary>
    public Dictionary<string, (string Type, long Size)> BlockDevices { get; } = new(StringComparer.Ordinal)
    {
        ["/dev/sdb"] = ("disk", 256L << 30),
        ["/dev/sdc"] = ("disk", 128L << 30),
    };

    public long SystemDiskSize { get; set; } = 64L << 30;

    /// <summary>Directories that are a mount point of their own (findmnt -T); by default the host has its three disks.</summary>
    public HashSet<string> MountPoints { get; } = new(StringComparer.Ordinal) { "/", Paths.Data, Paths.Staging };

    private ProcessResult? Disks(string file, string[] a)
    {
        if (file == "findmnt" && a.SequenceEqual(["-n", "-o", "SOURCE", "/"])) return new ProcessResult(0, "/dev/sda2\n", "");
        if (file == "findmnt" && a.Length == 5 && a[3] == "-T")
        {
            var target = MountPoints.Where(m => a[4] == m || a[4].StartsWith(m.TrimEnd('/') + "/", StringComparison.Ordinal)).MaxBy(m => m.Length) ?? "/";
            return new ProcessResult(0, target + "\n", "");
        }
        if (file == "blkid" && a[0] == "-s" && a[1] == "UUID") return new ProcessResult(0, $"0000000{a[^1].Length}-0000-4000-8000-{a[^1][^1]}00000000000\n", "");
        if (file != "lsblk") return null;
        if (a[0] == "-bnrs") return new ProcessResult(0, $"sda2 part {SystemDiskSize - (1L << 30)}\nsda disk {SystemDiskSize}\n", "");
        if (a[0] == "-bndr") return BlockDevices.TryGetValue(a[^1], out var d) ? new ProcessResult(0, $"{a[^1][5..]} {d.Type} {d.Size}\n", "") : new ProcessResult(32, "", "not a block device");
        if (a[0] == "-nr") return new ProcessResult(0, $"{a[^1][5..]} \n", "");
        return null;
    }

    public bool FileExists(string path) => Files.ContainsKey(path) || FromRepository(path) is not null;
    public bool DirectoryExists(string path) => Directories.Contains(path);
    public string ReadFile(string path) => Files.TryGetValue(path, out var c) ? c : FromRepository(path) ?? throw new FileNotFoundException(path);
    public void WriteFile(string path, string content, UnixFileMode mode) { Files[path] = content; Modes[path] = mode; }
    public Dictionary<string, UnixFileMode> Modes { get; } = new(StringComparer.Ordinal);
    public void CreateDirectory(string path, UnixFileMode mode) => Directories.Add(path);
    public void DeleteFile(string path) { Files.Remove(path); Links.Remove(path); }
    public void DeleteDirectory(string path) { Directories.Remove(path); foreach (var f in Files.Keys.Where(k => k.StartsWith(path + "/", StringComparison.Ordinal)).ToList()) Files.Remove(f); }
    public void Symlink(string link, string target) => Links[link] = target;
    public string? ReadLink(string path) => Links.GetValueOrDefault(path);
    public IReadOnlyList<string> ListDirectories(string path) => Directories.Where(d => Path.GetDirectoryName(d)?.Replace('\\', '/') == path).ToList();

    public IEnumerable<string> CommandLines => Commands.Select(c => $"{c.File} {string.Join(' ', c.Args)}");
}

public sealed class CliTests
{
    private static readonly InstallAnswers Answers = new()
    {
        Fqdn = "backup.example.com", AdminEmail = "admin@example.com", Environment = "staging", Workers = 2, DataDisk = "/dev/sdb", StagingDisk = "/dev/sdc",
    };
    private static readonly HostFacts Host = new("vaulty-test.example.com", 8, 16000, false, "ubuntu", "24.04", "x86_64");

    private static InstallContext Context(FakeHost host, TextWriter? log = null, InstallAnswers? answers = null) =>
        new(host, answers ?? Answers, Host, FakeHost.Release, "0.1.0", log ?? TextWriter.Null) { SignatureVerified = true };

    [Fact]
    public void A_page_says_something_does_not_exist_only_after_it_has_loaded()
    {
        // While the interactive circuit loads a page again, its data is still empty; a "does not exist" message shown then
        // is wrong. Every page with such a message shows a loading state first.
        var pages = Directory.GetFiles(Path.Combine(FakeHost.Repository, "src", "Vaulty.Web", "Components", "Pages"), "*.razor", SearchOption.AllDirectories)
            .Where(p => File.ReadAllText(p).Contains("does not exist", StringComparison.Ordinal)).ToList();
        Assert.NotEmpty(pages);
        foreach (var page in pages)
        {
            var text = File.ReadAllText(page);
            var loading = text.IndexOf("@if (!_loaded)", StringComparison.Ordinal);
            Assert.True(loading >= 0 && loading < text.IndexOf("does not exist", StringComparison.Ordinal),
                $"{Path.GetFileName(page)} shows \"does not exist\" without a loading state before it");
        }
    }

    [Fact]
    public void Every_tree_view_in_the_web_app_has_an_item_template()
    {
        // MudBlazor renders nothing for a tree view that gets Items without an ItemTemplate: the snapshot browser showed an
        // empty folder tree for a mailbox of 16 folders, without any error.
        var pages = Directory.GetFiles(Path.Combine(FakeHost.Repository, "src", "Vaulty.Web"), "*.razor", SearchOption.AllDirectories);
        var trees = 0;
        foreach (var page in pages)
        {
            var text = File.ReadAllText(page);
            foreach (System.Text.RegularExpressions.Match tree in System.Text.RegularExpressions.Regex.Matches(text, @"<MudTreeView\b[^>]*?(/?)>"))
            {
                trees++;
                Assert.True(tree.Groups[1].Value != "/" && text.IndexOf("<ItemTemplate>", tree.Index, StringComparison.Ordinal) is > 0 and var at
                            && at < text.IndexOf("</MudTreeView>", tree.Index, StringComparison.Ordinal),
                    $"{Path.GetFileName(page)}: a MudTreeView needs an ItemTemplate, or it renders no items");
            }
        }
        Assert.True(trees > 0);
    }

    [Fact]
    public void The_shared_appsettings_files_name_no_database_user()
    {
        // Every service of a release reads the same bin/appsettings.json. A connection string there would make the workers
        // and the garbage collector sign in as another service's database role, which peer authentication refuses.
        var files = Directory.GetFiles(Path.Combine(FakeHost.Repository, "src"), "appsettings*.json", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
                        && !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .ToList();
        Assert.NotEmpty(files);
        foreach (var file in files)
        {
            var root = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(file))!;
            Assert.True(root["Vaulty"]?["Database"] is null, $"{file} sets Vaulty:Database; each service chooses its own database role");
        }
    }

    [Fact]
    public void The_example_answers_file_parses_and_validates()
    {
        var host = new FakeHost();
        var answers = InstallAnswers.Parse(host.ReadFile($"{FakeHost.Release}/answers.example.yaml"));
        Assert.Equal(("backup.example.com", "admin@example.com", "/dev/sdb", "/dev/sdc", 4, "Europe/Brussels"),
            (answers.Fqdn, answers.AdminEmail, answers.DataDisk, answers.StagingDisk, answers.Workers!.Value, answers.TimeZone));
        // An answers file of 0.1.0 with its single data disk is refused with a pointer to the new block.
        Assert.Contains(InstallAnswers.Parse("fqdn: backup.example.com\nadmin_email: admin@example.com\ndata_disk:\n  device: /dev/sdb\n").Validate(8),
            p => p.Contains("disks.postgresql and disks.staging", StringComparison.Ordinal));
        Assert.Equal("Vaulty <vaulty@example.com>", answers.Smtp!.From);
        Assert.Equal(30, answers.PgBackRest!.RetentionFull);
        Assert.Empty(answers.Validate(8));
        Assert.NotEmpty((answers with { Fqdn = "not a host" }).Validate(8));
        Assert.NotEmpty((answers with { AutoUpdate = "patch" }).Validate(8)); // production
        Assert.NotEmpty((answers with { Workers = 9 }).Validate(8));
        // The time zone must be one timedatectl knows; an IANA name, not a Windows name or a typo.
        Assert.Empty((answers with { TimeZone = "Etc/UTC" }).Validate(8));
        Assert.NotEmpty((answers with { TimeZone = "Romance Standard Time" }).Validate(8));
        Assert.NotEmpty((answers with { TimeZone = "../etc/passwd" }).Validate(8));
        // A typo is only detectable where the zone database is (the host, and the Linux CI runner).
        if (OperatingSystem.IsLinux()) Assert.NotEmpty((answers with { TimeZone = "Europe/Brusels" }).Validate(8));
        Assert.True(InstallAnswers.IsTimeZone(InstallAnswers.HostTimeZone()));
    }

    [Fact]
    public async Task A_full_installation_runs_every_step_renders_every_template_and_never_puts_a_secret_on_a_command_line()
    {
        var host = new FakeHost();
        using var log = new StringWriter();
        var result = await new Installer().RunAsync(Context(host, log), resume: false);
        Assert.True(result == 0, log.ToString());

        // Every template of the release rendered completely.
        foreach (var unit in Paths.UnitTemplates) Assert.Empty(Templates.PlaceholdersOf(host.Files[$"/etc/systemd/system/{unit}"]));
        foreach (var file in new[] { "/etc/caddy/Caddyfile", $"{Paths.PgConf}/conf.d/50-vaulty.conf", $"{Paths.PgConf}/pg_hba.conf", $"{Paths.PgConf}/pg_ident.conf",
                     $"{FakeHost.Release}/compose/temporal.compose.yml" })
        {
            Assert.Empty(Templates.PlaceholdersOf(host.Files[file]));
        }
        Assert.Contains("@sha256:1111", host.Files[$"{FakeHost.Release}/compose/temporal.compose.yml"], StringComparison.Ordinal);
        Assert.Contains("backup.example.com", host.Files["/etc/caddy/Caddyfile"], StringComparison.Ordinal);
        // A staging host is opened in ordinary browsers: it gets the trusted CA, not the Let's Encrypt staging CA.
        Assert.Contains("acme_ca https://acme-v02.api.letsencrypt.org/directory", host.Files["/etc/caddy/Caddyfile"], StringComparison.Ordinal);
        Assert.Contains("  [ ok ] report", log.ToString(), StringComparison.Ordinal);

        // The report: written 0600, with the one-time secrets and the first-administrator link.
        var report = Assert.Single(host.Files, f => f.Key.StartsWith("/root/vaulty-install-report-", StringComparison.Ordinal));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, host.Modes[report.Key]);
        Assert.Empty(Templates.PlaceholdersOf(report.Value));
        Assert.Contains($"https://backup.example.com/setup?token={FakeHost.SetupToken}", report.Value, StringComparison.Ordinal);
        var masterKey = host.Commands.Single(c => c.File == "systemd-creds" && c.Args[0] == "encrypt" && c.Args.Contains("--name=master-key")).Input!;
        Assert.Contains(masterKey, report.Value, StringComparison.Ordinal);
        Assert.Contains("not present; master key bound to the host key only", report.Value, StringComparison.Ordinal);

        // vaulty.json holds no secret; secrets travel on standard input or as a one-off container environment, never as arguments.
        var temporalPassword = host.Commands.Single(c => c.File == "systemd-creds" && c.Args[0] == "encrypt" && c.Args.Contains("--name=temporal-db")).Input!;
        var valkeyPassword = host.Commands.Single(c => c.File == "systemd-creds" && c.Args[0] == "encrypt" && c.Args.Contains("--name=valkey")).Input!;
        foreach (var secret in new[] { masterKey, temporalPassword, valkeyPassword })
        {
            Assert.DoesNotContain(host.CommandLines, line => line.Contains(secret, StringComparison.Ordinal));
            Assert.DoesNotContain(secret, host.Files[Paths.Config], StringComparison.Ordinal);
        }
        Assert.Contains(host.Commands, c => c.File == "runuser" && c.Input is { } i && i.Contains("temporal_password", StringComparison.Ordinal) && i.Contains(temporalPassword, StringComparison.Ordinal));
        using (var config = JsonDocument.Parse(host.Files[Paths.Config]))
        {
            Assert.Equal("backup.example.com", config.RootElement.GetProperty("Vaulty").GetProperty("PublicHost").GetString());
        }

        // Order: migrations before the services; temporal before api, web, workers and gc.
        var lines = host.CommandLines.ToList();
        int At(string text) => lines.FindIndex(l => l.Contains(text, StringComparison.Ordinal));
        Assert.True(At("start vaulty-migrate.service") < At("enable --now vaulty-api.service"));
        Assert.True(At("enable --now vaulty-temporal.service") < At("enable --now vaulty-api.service"));
        Assert.True(At("enable --now vaulty-worker@2.service") < At("enable --now vaulty-gc.service"));
        Assert.Equal(FakeHost.Release, host.Links[Paths.Current]);
        Assert.Equal(Paths.CommandTarget, host.Links[Paths.Command]);
        // systemd refuses to start a unit whose ReadWritePaths do not exist.
        foreach (var unit in Paths.UnitTemplates)
        {
            foreach (var line in host.Files[$"/etc/systemd/system/{unit}"].Split(Environment.NewLine.Last()).Where(l => l.StartsWith("ReadWritePaths=", StringComparison.Ordinal)))
            {
                foreach (var path in line["ReadWritePaths=".Length..].Split(' ', StringSplitOptions.RemoveEmptyEntries)) Assert.True(host.DirectoryExists(path), $"{unit}: {path} is not created");
            }
        }
        Assert.False(host.FileExists(Paths.InstallState));
        Assert.False(host.FileExists(Paths.PendingReport));

        // Without pgBackRest nothing archives WAL: an archive_command that always fails keeps every segment until the disk is full.
        Assert.Contains("archive_mode = off", host.Files[$"{Paths.PgConf}/conf.d/50-vaulty.conf"], StringComparison.Ordinal);
        Assert.DoesNotContain("archive_command", host.Files[$"{Paths.PgConf}/conf.d/50-vaulty.conf"], StringComparison.Ordinal);
        Assert.False(host.FileExists($"{Paths.PgConf}/conf.d/60-vaulty-archive.conf"));
    }

    [Fact]
    public async Task PgBackRest_gets_the_credentials_its_unit_loads_and_archiving_starts_only_after_the_stanza_exists()
    {
        var host = new FakeHost();
        var archive = $"{Paths.PgConf}/conf.d/60-vaulty-archive.conf";
        var archiveExistedAtStanzaCreate = (bool?)null;
        host.Script = (file, args) =>
        {
            if (file == "systemd-run" && args.Contains("stanza-create")) archiveExistedAtStanzaCreate = host.Files.ContainsKey(archive);
            return null;
        };
        var answers = Answers with { PgBackRest = new PgBackRestAnswers("https://s3.example.com", "eu-west-1", "vaulty-pg", "EXAMPLEACCESSKEY", "EXAMPLESECRETKEY", 30) };
        using var log = new StringWriter();
        Assert.True(await new Installer().RunAsync(Context(host, log, answers), resume: false) == 0, log.ToString());

        // Every credential the PostgreSQL drop-in loads is written under that name, and the wrapper reads exactly those names.
        var dropIn = host.ReadFile($"{FakeHost.Release}/templates/systemd/postgresql-credentials.conf");
        var wrapper = File.ReadAllText(Path.Combine(FakeHost.Repository, "deploy", "install", "bin", "vaulty-pgbackrest"));
        var loaded = System.Text.RegularExpressions.Regex.Matches(dropIn, @"^LoadCredentialEncrypted=([^:]+):(\S+)\r?$", System.Text.RegularExpressions.RegexOptions.Multiline)
            .Select(m => (Name: m.Groups[1].Value, Path: m.Groups[2].Value)).ToList();
        Assert.Equal(3, loaded.Count);
        foreach (var (name, path) in loaded)
        {
            Assert.Equal(Paths.Credential(name), path);
            Assert.True(host.Files.ContainsKey(path), $"{name} is loaded by PostgreSQL but never written");
            Assert.Contains(host.Commands, c => c.File == "systemd-creds" && c.Args[0] == "encrypt" && c.Args.Contains($"--name={name}"));
            Assert.Contains($"read_cred {name})", wrapper, StringComparison.Ordinal);
        }
        Assert.Equal("EXAMPLESECRETKEY", host.Files[Paths.Credential("pgbackrest-s3-key-secret")]);

        // stanza-create runs as postgres with the same credentials, before archiving is switched on.
        var stanza = host.Commands.Single(c => c.File == "systemd-run" && c.Args.Contains("stanza-create"));
        Assert.Contains("--uid=postgres", stanza.Args);
        foreach (var (name, path) in loaded) Assert.Contains($"--property=LoadCredentialEncrypted={name}:{path}", stanza.Args);
        Assert.False(archiveExistedAtStanzaCreate);
        Assert.Contains("archive_mode = on", host.Files[archive], StringComparison.Ordinal);
        Assert.Contains(host.CommandLines, l => l == $"chown postgres:postgres {archive}");
        Assert.DoesNotContain(host.CommandLines, l => l.Contains("EXAMPLESECRETKEY", StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_unreachable_package_mirror_is_tried_again_and_any_other_apt_failure_stops_at_once()
    {
        var host = new FakeHost();
        var unreachable = 2;
        host.Script = (file, args) => file == "apt-get" && args.Contains("fail2ban") && unreachable-- > 0
            ? new ProcessResult(100, "", "E: Failed to fetch https://security.ubuntu.com/ubuntu/pool/f/fail2ban.deb  Temporary failure resolving 'archive.ubuntu.com'")
            : null;
        using var log = new StringWriter();
        var context = Context(host, log);
        context.RetryDelay = TimeSpan.Zero;
        Assert.Equal(0, await new Installer().RunAsync(context, resume: false));
        Assert.Contains("the package mirror could not be reached; trying again (2/3)", log.ToString(), StringComparison.Ordinal);
        Assert.Equal(3, host.CommandLines.Count(l => l.StartsWith("apt-get", StringComparison.Ordinal) && l.Contains("fail2ban", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task A_failed_step_stops_everything_and_resume_continues_where_it_stopped()
    {
        var host = new FakeHost();
        var failCaddy = true;
        host.Script = (file, args) => failCaddy && file == "apt-get" && args.Contains("caddy") ? new ProcessResult(100, "", "E: Unable to locate package caddy") : null;
        using var log = new StringWriter();
        Assert.Equal(1, await new Installer().RunAsync(Context(host, log), resume: false));
        Assert.Contains("[fail] caddy", log.ToString(), StringComparison.Ordinal);
        Assert.Contains("vaulty install --resume", log.ToString(), StringComparison.Ordinal);
        Assert.Contains(host.CommandLines, l => l == "systemctl stop vaulty-web.service");
        var completed = JsonSerializer.Deserialize<List<string>>(host.Files[Paths.InstallState])!;
        Assert.Contains("vaulty services", completed);
        Assert.DoesNotContain("caddy", completed);
        Assert.True(host.FileExists(Paths.PendingReport));
        // The report secrets of the first run are kept (encrypted) for the resumed run.
        var pending = host.Commands.Last(c => c.Args.Contains("--name=pending-report") && c.Args[0] == "encrypt").Input!;
        // A new run without --resume is refused while an unfinished installation exists.
        await Assert.ThrowsAsync<InstallException>(() => new Installer().RunAsync(Context(host), resume: false));

        failCaddy = false;
        host.Commands.Clear();
        host.Script = (_, _) => null;
        using var again = new StringWriter();
        Assert.Equal(0, await new Installer().RunAsync(Context(host, again), resume: true));
        Assert.Contains("[done] postgresql", again.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(host.CommandLines, l => l.StartsWith("pg_createcluster", StringComparison.Ordinal));
        Assert.DoesNotContain(host.Commands, c => c.Args.Contains("--name=master-key"));
        var report = Assert.Single(host.Files, f => f.Key.StartsWith("/root/vaulty-install-report-", StringComparison.Ordinal)).Value;
        Assert.Contains(JsonSerializer.Deserialize<ReportSecrets>(pending)!.MasterKey, report, StringComparison.Ordinal);
    }

    private static async Task<FakeHost> InstalledAsync()
    {
        var host = new FakeHost();
        Assert.Equal(0, await new Installer().RunAsync(Context(host), resume: false));
        host.Commands.Clear();
        return host;
    }

    [Fact]
    public async Task An_update_switches_after_migrating_and_a_failing_health_check_rolls_back()
    {
        var host = await InstalledAsync();
        using var log = new StringWriter();
        var updater = new Updater(host, log) { HealthTimeout = TimeSpan.Zero };
        Assert.Equal(0, await updater.UpdateAsync(FakeHost.NextRelease, null, false, false));
        Assert.Equal(FakeHost.NextRelease, host.Links[Paths.Current]);
        Assert.Equal(FakeHost.Release, host.Links[Paths.Previous]);
        var lines = host.CommandLines.ToList();
        int At(string text) => lines.FindIndex(l => l.Contains(text, StringComparison.Ordinal));
        Assert.True(At("stop vaulty-worker@1.service") < At("stop vaulty-web.service"), "workers stop first");
        Assert.True(At($"{FakeHost.NextRelease}/bin/vaulty-migrate") < At("start vaulty-api.service"), "migrations run with the new binaries before the start");
        Assert.Contains($"{FakeHost.NextRelease}/compose", host.Files.Keys.First(k => k.EndsWith("temporal.compose.yml", StringComparison.Ordinal) && k.StartsWith(FakeHost.NextRelease, StringComparison.Ordinal)), StringComparison.Ordinal);
        // The update renders the units and the Caddyfile of the new release, so fixed templates reach existing hosts;
        // the services run in the directory that holds their binaries and wwwroot.
        Assert.Contains("WorkingDirectory=/opt/vaulty/current/bin", host.Files["/etc/systemd/system/vaulty-web.service"], StringComparison.Ordinal);
        Assert.True(At("reload-or-restart caddy") >= 0, "the update reloads Caddy with the new Caddyfile");
        Assert.Contains("request>uri regexp", host.Files["/etc/caddy/Caddyfile"], StringComparison.Ordinal);

        // A release whose web service does not come up: rolled back to the previous one automatically.
        host.Links[Paths.Current] = FakeHost.Release;
        host.Links.Remove(Paths.Previous);
        host.Script = (file, args) => file == "curl" && args.Contains("http://127.0.0.1:5000/healthz") && host.Links[Paths.Current] == FakeHost.NextRelease
            ? new ProcessResult(7, "", "connection refused") : null;
        using var failing = new StringWriter();
        Assert.Equal(2, await new Updater(host, failing) { HealthTimeout = TimeSpan.Zero }.UpdateAsync(FakeHost.NextRelease, null, false, false));
        Assert.Equal(FakeHost.Release, host.Links[Paths.Current]);
        Assert.Contains("Rolled back to 0.1.0; it is healthy.", failing.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_update_refuses_a_format_change_without_consent_and_while_a_restore_runs()
    {
        var host = await InstalledAsync();
        host.Files[$"{FakeHost.NextRelease}/release.json"] = """{"version":"0.1.1","format_change":true}""";
        using var log = new StringWriter();
        Assert.Equal(1, await new Updater(host, log).UpdateAsync(FakeHost.NextRelease, null, false, false));
        Assert.Contains("--accept-format-change", log.ToString(), StringComparison.Ordinal);
        host.Files.Remove($"{FakeHost.NextRelease}/release.json");
        host.Script = (file, args) => file == "runuser" && args.Any(a => a.Contains("restore", StringComparison.Ordinal)) ? new ProcessResult(0, "2", "") : null;
        Assert.Equal(1, await new Updater(host, log).UpdateAsync(FakeHost.NextRelease, null, false, false));
        Assert.Contains("restore(s) or export(s) are running", log.ToString(), StringComparison.Ordinal);
        Assert.Equal(FakeHost.Release, host.Links[Paths.Current]);
    }

    [Fact]
    public async Task Doctor_finds_secrets_in_files_weak_units_and_open_database_access()
    {
        var host = await InstalledAsync();
        Assert.Empty(await Doctor.CheckAsync(host, 2, CancellationToken.None));
        host.Files[Paths.Config] = host.Files[Paths.Config].Replace("\"Install\": {", "\"Install\": {\n    \"SmtpPassword\": \"hunter2-example\",", StringComparison.Ordinal);
        host.Files[$"{Paths.PgConf}/pg_hba.conf"] += "\nhost all all 10.0.0.0/8 scram-sha-256\n";
        host.Script = (file, args) => file == "systemd-analyze" && args.Last() == "vaulty-web.service" ? new ProcessResult(0, "→ Overall exposure level for vaulty-web.service: 4.7 OK", "") : null;
        var findings = await Doctor.CheckAsync(host, 2, CancellationToken.None);
        Assert.Contains(findings, f => f.Contains("looks like a secret", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Contains("beyond loopback", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Contains("vaulty-web.service: systemd-analyze security exposure 4.7", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Doctor_reports_orphaned_database_rows_and_a_database_it_cannot_check()
    {
        var host = await InstalledAsync();
        host.Script = (file, args) => file == "systemd-run" && args.Contains("orphans")
            ? new ProcessResult(0, "graph_usage_hourly.tenant_id: 1 row(s) of organization 00000000-0000-0000-0000-000000000001 point at a tenant or protected object that no longer exists\n", "")
            : null;
        var findings = await Doctor.CheckAsync(host, 2, CancellationToken.None);
        Assert.Contains(findings, f => f.StartsWith("database: graph_usage_hourly.tenant_id: 1 row(s)", StringComparison.Ordinal));
        Assert.Contains(host.Commands, c => c.File == "systemd-run" && c.Args.Contains("--uid=vaulty-web") && c.Args[^1] == "orphans");

        host.Script = (file, args) => file == "systemd-run" && args.Contains("orphans") ? new ProcessResult(1, "", "connection refused") : null;
        Assert.Contains(await Doctor.CheckAsync(host, 2, CancellationToken.None),
            f => f.StartsWith("the database could not be checked for orphaned rows", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Uninstall_purge_needs_the_hostname_and_removes_users_units_and_data()
    {
        var host = await InstalledAsync();
        using var output = new StringWriter();
        using var error = new StringWriter();
        Assert.Equal(1, await CliApp.RunAsync(["uninstall", "--purge"], host, output, error, checkRoot: false));
        Assert.Contains("--confirm vaulty-test.example.com", error.ToString(), StringComparison.Ordinal);
        Assert.Equal(0, await CliApp.RunAsync(["uninstall", "--purge", "--confirm", "vaulty-test.example.com"], host, output, error, checkRoot: false));
        Assert.DoesNotContain(host.Files.Keys, k => k.StartsWith("/etc/systemd/system/vaulty", StringComparison.Ordinal) || k.StartsWith(Paths.Etc, StringComparison.Ordinal));
        foreach (var user in Paths.ServiceUsers) Assert.Contains($"userdel {user}", host.CommandLines);
        Assert.Contains("pg_dropcluster --stop 17 main", host.CommandLines);
    }

    [Fact]
    public async Task A_new_installation_without_three_disks_is_refused_with_an_explanation_and_changes_nothing()
    {
        var host = new FakeHost();
        using var log = new StringWriter();
        Assert.Equal(1, await new Installer().RunAsync(Context(host, log, Answers with { DataDisk = null, StagingDisk = null }), resume: false));
        var text = log.ToString();
        Assert.Contains("[fail] preflight: A new Vaulty installation needs three disks: a system disk of 64 GB (/), an empty disk of 256 GB for PostgreSQL", text, StringComparison.Ordinal);
        Assert.Contains("(only the system disk was named.)", text, StringComparison.Ordinal);
        Assert.Contains("nothing on this host was changed", text, StringComparison.Ordinal);
        // Nothing to resume, nothing installed: the next run starts afresh.
        Assert.False(host.FileExists(Paths.InstallState));
        Assert.DoesNotContain(host.Commands, c => c.File is "apt-get" or "cryptsetup" or "mkfs.ext4" or "useradd" or "ufw");
        Assert.Equal(0, await new Installer().RunAsync(Context(host), resume: false));
    }

    [Theory]
    [InlineData("small-system", "The system disk is 53.7 GB; at least 64 GB is needed.")]
    [InlineData("small-data", "The PostgreSQL disk /dev/sdb is 107.4 GB; at least 256 GB is needed.")]
    [InlineData("small-staging", "The work space disk /dev/sdc is 64.4 GB; at least 128 GB is needed.")]
    [InlineData("same", "The PostgreSQL disk and the work space disk are both /dev/sdb; they must be two different disks.")]
    [InlineData("system", "The PostgreSQL disk /dev/sda is the system disk; give an empty, separate disk.")]
    [InlineData("missing", "The work space disk /dev/sdz does not exist on this host.")]
    [InlineData("partition", "The PostgreSQL disk /dev/sdb1 is a partition, not a whole disk; give a disk such as /dev/sdb.")]
    [InlineData("loop", "The PostgreSQL disk /dev/loop7 is a loop device, not a whole disk; give a disk such as /dev/sdb.")]
    [InlineData("data", "The work space disk /dev/sdc holds data (ext4, label backups). Vaulty formats only an empty disk; if everything on it may be erased, clear it first with: wipefs -a /dev/sdc")]
    [InlineData("partitions", "The PostgreSQL disk /dev/sdb has partitions; Vaulty uses a whole, empty disk.")]
    [InlineData("mounted", "The PostgreSQL disk /dev/sdb is in use (mounted at /mnt/old).")]
    public async Task A_disk_that_is_too_small_shared_in_use_or_not_empty_is_refused(string problem, string expected)
    {
        var host = new FakeHost();
        var answers = Answers;
        switch (problem)
        {
            case "small-system": host.SystemDiskSize = 50L << 30; break;
            case "small-data": host.BlockDevices["/dev/sdb"] = ("disk", 100L << 30); break;
            case "small-staging": host.BlockDevices["/dev/sdc"] = ("disk", 60L << 30); break;
            case "same": answers = answers with { StagingDisk = "/dev/sdb" }; break;
            case "system": host.BlockDevices["/dev/sda"] = ("disk", 64L << 30); answers = answers with { DataDisk = "/dev/sda" }; break;
            case "missing": answers = answers with { StagingDisk = "/dev/sdz" }; break;
            case "partition": host.BlockDevices["/dev/sdb1"] = ("part", 300L << 30); answers = answers with { DataDisk = "/dev/sdb1" }; break;
            case "loop": host.BlockDevices["/dev/loop7"] = ("loop", 300L << 30); answers = answers with { DataDisk = "/dev/loop7" }; break;
            case "data":
                host.Script = (file, args) => file == "blkid" && args[0] == "-p" && args[^1] == "/dev/sdc"
                    ? new ProcessResult(0, args.Contains("TYPE") ? "ext4\n" : "backups\n", "") : null;
                break;
            case "partitions":
                host.Script = (file, args) => file == "lsblk" && args[0] == "-nr" && args[^1] == "/dev/sdb" ? new ProcessResult(0, "sdb \nsdb1 \n", "") : null;
                break;
            case "mounted":
                host.Script = (file, args) => file == "lsblk" && args[0] == "-nr" && args[^1] == "/dev/sdb" ? new ProcessResult(0, "sdb /mnt/old\n", "") : null;
                break;
        }
        using var log = new StringWriter();
        Assert.Equal(1, await new Installer().RunAsync(Context(host, log, answers), resume: false));
        Assert.Contains(expected, log.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(host.Commands, c => c.File is "cryptsetup" or "mkfs.ext4" or "apt-get");
    }

    [Fact]
    public async Task A_loop_device_stands_in_for_a_disk_only_on_a_development_host_and_a_disk_vaulty_formatted_itself_is_taken_again()
    {
        var host = new FakeHost();
        host.BlockDevices["/dev/loop7"] = ("loop", 300L << 30);
        host.BlockDevices["/dev/loop8"] = ("loop", 130L << 30);
        // The work space disk was formatted by an earlier run that stopped: its label says it is Vaulty's.
        host.Script = (file, args) => file == "blkid" && args[0] == "-p" && args[^1] == "/dev/loop8"
            ? new ProcessResult(0, args.Contains("TYPE") ? "crypto_LUKS\n" : "vaulty-staging\n", "") : null;
        Assert.Empty(await DiskLayout.CheckNewAsync(host, Answers with { Environment = "development", DataDisk = "/dev/loop7", StagingDisk = "/dev/loop8" },
            CancellationToken.None));
    }

    [Fact]
    public async Task Three_disks_are_encrypted_formatted_mounted_and_recorded()
    {
        var host = await InstalledAsync();
        var install = new FakeHost();
        Assert.Equal(0, await new Installer().RunAsync(Context(install), resume: false));
        var lines = install.CommandLines.ToList();
        foreach (var (device, name, mount) in new[] { ("/dev/sdb", "vaulty-data", Paths.Data), ("/dev/sdc", "vaulty-staging", Paths.Staging) })
        {
            Assert.Contains(lines, l => l.StartsWith("cryptsetup luksFormat", StringComparison.Ordinal) && l.Contains($"--label {name}", StringComparison.Ordinal) && l.EndsWith(device, StringComparison.Ordinal));
            Assert.Contains($"cryptsetup open --key-file - {device} {name}", lines);
            Assert.Contains($"mkfs.ext4 -q -L {name} /dev/mapper/{name}", lines);
            Assert.Contains($"mount {mount}", lines);
            Assert.Contains($"/dev/mapper/{name} {mount} ext4 defaults,noatime,nofail 0 2", install.Files["/etc/fstab"], StringComparison.Ordinal);
            Assert.Matches($@"(?m)^{name} UUID=\S+ none luks,discard,nofail$", install.Files[DiskUnlock.Crypttab]);
        }
        // The TPM unlock waits for the probing and the cipher modules; PostgreSQL and the services wait for their disks.
        var dropIn = File.ReadAllText(Path.Combine(FakeHost.Repository, "deploy", "install", "systemd", DiskUnlock.DropInTemplate));
        Assert.Contains("ExecStartPre=-/usr/sbin/modprobe dm_crypt", dropIn, StringComparison.Ordinal);
        Assert.Equal(dropIn, install.Files["/etc/systemd/system/systemd-cryptsetup@vaulty\\x2ddata.service.d/vaulty-tpm.conf"]);
        Assert.Equal(dropIn, install.Files["/etc/systemd/system/systemd-cryptsetup@vaulty\\x2dstaging.service.d/vaulty-tpm.conf"]);
        Assert.Contains($"RequiresMountsFor={Paths.Data}", install.Files[DiskUnlock.PostgresDropIn], StringComparison.Ordinal);
        foreach (var unit in new[] { "vaulty-api.service", "vaulty-web.service", "vaulty-gc.service", "vaulty-worker@.service" })
        {
            Assert.Contains($"RequiresMountsFor={Paths.Staging}", install.Files[$"{Paths.Units}/{unit}"], StringComparison.Ordinal);
        }
        // One passphrase for both, so the report holds one recovery line.
        var passphrases = install.Commands.Where(c => c.File == "cryptsetup" && c.Args[0] == "luksFormat").Select(c => c.Input).Distinct().ToList();
        Assert.Single(passphrases);
        Assert.True(lines.FindIndex(l => l == $"mount {Paths.Staging}") < lines.FindIndex(l => l == $"chgrp vaulty {Paths.Staging}"), "the work space gets its group after mounting");
        Assert.Contains("chmod 0770 " + Paths.Staging, lines);
        using var config = JsonDocument.Parse(install.Files[Paths.Config]);
        Assert.Equal("/dev/sdc", config.RootElement.GetProperty("Install").GetProperty("StagingDisk").GetString());
        var report = Assert.Single(install.Files, f => f.Key.StartsWith("/root/vaulty-install-report-", StringComparison.Ordinal)).Value;
        Assert.Contains("/dev/sdb, LUKS2, passphrase only; work space on /dev/sdc, LUKS2, passphrase only at /var/lib/vaulty/staging", report, StringComparison.Ordinal);

        // Uninstall --purge closes both disks and removes their lines.
        Assert.Equal(0, await CliApp.RunAsync(["uninstall", "--purge", "--confirm", "vaulty-test.example.com"], host, TextWriter.Null, TextWriter.Null, checkRoot: false));
        Assert.Contains("cryptsetup close vaulty-staging", host.CommandLines);
        Assert.DoesNotContain(Paths.Command, host.Links.Keys);
        Assert.Contains("cryptsetup close vaulty-data", host.CommandLines);
        Assert.DoesNotContain(host.Files.Keys, f => f.Contains("systemd-cryptsetup@", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Doctor_shows_the_disks_and_reports_a_full_disk_a_fast_growing_one_and_a_host_on_one_disk()
    {
        var host = await InstalledAsync();
        var disks = "ok|system disk (/): 31 % of 68.7 GB used\nok|PostgreSQL disk (/srv/vaulty-data): 12 % of 274.9 GB used\nok|work space disk (/var/lib/vaulty/staging): 2 % of 137.4 GB used\n";
        host.Script = (file, args) => file == "systemd-run" && args[^1] == "disks" ? new ProcessResult(0, disks, "") : null;
        Assert.Empty(await Doctor.CheckAsync(host, 2, CancellationToken.None));
        Assert.Equal(3, (await Doctor.DisksAsync(host, CancellationToken.None)).Count(d => !d.Finding));
        Assert.Contains(host.Commands, c => c.File == "systemd-run" && c.Args.Contains("--uid=vaulty-web") && c.Args[^1] == "disks");

        disks = "critical|PostgreSQL disk (/srv/vaulty-data): 87 % of 274.9 GB used, critical\ntrend|work space disk (/var/lib/vaulty/staging): 40 % of 137.4 GB used; grows 1.6 GB a day, full in about 51 days\n";
        var findings = await Doctor.CheckAsync(host, 2, CancellationToken.None);
        Assert.Contains("disk: PostgreSQL disk (/srv/vaulty-data): 87 % of 274.9 GB used, critical (enlarge it)", findings);
        Assert.Contains(findings, f => f.StartsWith("disk: work space disk", StringComparison.Ordinal) && f.EndsWith("(full within 60 days at this growth; plan to enlarge it)", StringComparison.Ordinal));

        // A host installed before 0.2.0 on one disk: a finding with the way to three disks.
        disks = "";
        host.Files.Remove(DiskUnlock.Crypttab);
        host.MountPoints.Remove(Paths.Data);
        host.MountPoints.Remove(Paths.Staging);
        findings = await Doctor.CheckAsync(host, 2, CancellationToken.None);
        Assert.Contains($"disk layout: {Paths.Data} is on the system disk, not on a PostgreSQL disk of its own. {DiskLayout.MigrationHint}", findings);
        Assert.Contains(findings, f => f.StartsWith($"disk layout: {Paths.Staging} is on the system disk", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_disk_the_tpm_does_not_unlock_never_holds_up_the_boot_and_status_and_doctor_say_how_to_unlock_it()
    {
        // A host installed before this rule: crypttab without nofail, no unlock drop-ins.
        var host = await InstalledAsync();
        host.Files[DiskUnlock.Crypttab] = "# keep\nvaulty-data UUID=aaaa none luks,discard,tpm2-device=auto\nvaulty-staging UUID=bbbb none luks,discard,tpm2-device=auto\n";
        foreach (var disk in DiskUnlock.Encrypted) host.Files.Remove(DiskUnlock.DropIn(disk));
        host.Files.Remove(DiskUnlock.PostgresDropIn);
        using var log = new StringWriter();
        Assert.Equal(0, await new Updater(host, log) { HealthTimeout = TimeSpan.Zero }.UpdateAsync(FakeHost.NextRelease, null, false, false));
        Assert.Equal("# keep\nvaulty-data UUID=aaaa none luks,discard,tpm2-device=auto,nofail\nvaulty-staging UUID=bbbb none luks,discard,tpm2-device=auto,nofail\n",
            host.Files[DiskUnlock.Crypttab]);
        foreach (var disk in DiskUnlock.Encrypted) Assert.Contains("udevadm settle", host.Files[DiskUnlock.DropIn(disk)], StringComparison.Ordinal);
        Assert.Contains($"RequiresMountsFor={Paths.Data}", host.Files[DiskUnlock.PostgresDropIn], StringComparison.Ordinal);

        using var unlocked = new StringWriter();
        Assert.Equal(0, await CliApp.RunAsync(["status"], host, unlocked, TextWriter.Null, checkRoot: false));
        Assert.DoesNotContain("LOCKED", unlocked.ToString(), StringComparison.Ordinal);

        // The TPM did not unlock the PostgreSQL disk at boot: not "on the system disk", but locked, with the way to unlock it.
        host.MountPoints.Remove(Paths.Data);
        using var output = new StringWriter();
        Assert.Equal(3, await CliApp.RunAsync(["status"], host, output, TextWriter.Null, checkRoot: false));
        Assert.Contains("LOCKED: the PostgreSQL disk (vaulty-data, /srv/vaulty-data) is locked", output.ToString(), StringComparison.Ordinal);
        Assert.Contains("systemctl start 'systemd-cryptsetup@vaulty\\x2ddata.service'", output.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("vaulty-staging,", output.ToString(), StringComparison.Ordinal);
        using var json = new StringWriter();
        await CliApp.RunAsync(["status", "--json"], host, json, TextWriter.Null, checkRoot: false);
        using var parsed = JsonDocument.Parse(json.ToString());
        Assert.Equal(Paths.Data, Assert.Single(parsed.RootElement.GetProperty("locked_disks").EnumerateArray()).GetString());
        var findings = await Doctor.CheckAsync(host, 2, CancellationToken.None);
        Assert.Contains(findings, f => f.StartsWith("disk: the PostgreSQL disk (vaulty-data, /srv/vaulty-data) is locked", StringComparison.Ordinal));
        Assert.DoesNotContain(findings, f => f.Contains("is on the system disk", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("vaulty-data UUID=1 none luks,discard", "vaulty-data UUID=1 none luks,discard,nofail")]
    [InlineData("vaulty-data UUID=1 none luks,discard,nofail,tpm2-device=auto", "vaulty-data UUID=1 none luks,discard,nofail,tpm2-device=auto")]
    [InlineData("vaulty-data   UUID=1\tnone", "vaulty-data UUID=1 none nofail")]
    [InlineData("vaulty-data", "vaulty-data")]
    public void A_crypttab_line_gets_nofail_once(string line, string expected) => Assert.Equal(expected, DiskUnlock.WithNofail(line));

    [Fact]
    public async Task An_update_of_a_host_on_one_disk_works_and_warns_with_the_way_to_three_disks()
    {
        var host = await InstalledAsync();
        host.Files.Remove(DiskUnlock.Crypttab);
        host.MountPoints.Remove(Paths.Data);
        host.MountPoints.Remove(Paths.Staging);
        using var log = new StringWriter();
        Assert.Equal(0, await new Updater(host, log) { HealthTimeout = TimeSpan.Zero }.UpdateAsync(FakeHost.NextRelease, null, false, false));
        Assert.Contains($"WARNING: {Paths.Data} is on the system disk, not on a PostgreSQL disk of its own. New installations use three disks. {DiskLayout.MigrationHint}",
            log.ToString(), StringComparison.Ordinal);

        host.MountPoints.Add(Paths.Data);
        host.MountPoints.Add(Paths.Staging);
        using var quiet = new StringWriter();
        host.Links[Paths.Current] = FakeHost.Release;
        Assert.Equal(0, await new Updater(host, quiet) { HealthTimeout = TimeSpan.Zero }.UpdateAsync(FakeHost.NextRelease, null, false, false));
        Assert.DoesNotContain("WARNING", quiet.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void The_recovery_words_encode_every_byte_and_decode_back()
    {
        Assert.Equal(256, KeyWords.Count);
        Assert.Equal(256, KeyWords.Distinct);
        var key = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        var words = KeyWords.Encode(key);
        Assert.Equal(8, words.Split("  ").Length);
        Assert.Equal(key, KeyWords.Decode(words));
        Assert.Equal(key, KeyWords.Decode(Convert.ToBase64String(key)));
        Assert.Throws<InstallException>(() => KeyWords.Decode("not a key"));
        Assert.Equal("password=[redacted] token: [redacted]", Redaction.Apply("password=abc123 token: xyz"));
    }

    [Fact]
    public void Tuning_gives_postgres_a_quarter_and_never_starves_a_small_host()
    {
        var small = Tuning.Values(Host with { RamMb = 8192, Vcpu = 4 }, 2);
        Assert.Equal("2GB", small["SHARED_BUFFERS"]);
        Assert.Equal("6GB", small["EFFECTIVE_CACHE_SIZE"]);
        var large = Tuning.Values(Host with { RamMb = 32768, Vcpu = 8 }, 4);
        Assert.Equal("8GB", large["SHARED_BUFFERS"]);
        // systemd ignores a memory limit it cannot parse: its units take M or G, never MB or GB.
        foreach (var values in new[] { small, large, Tuning.Values(Host with { RamMb = 7900, Vcpu = 2 }, 1) })
        {
            foreach (var key in new[] { "WEB_MEMORY_MAX", "API_MEMORY_MAX", "GC_MEMORY_MAX", "WORKER_MEMORY_MAX" })
            {
                Assert.Matches("^[0-9]+[MG]$", values[key]);
            }
        }
        Assert.Equal(4, Tuning.DefaultWorkers(8));
        Assert.Equal(1, Tuning.DefaultWorkers(1));
    }
}
