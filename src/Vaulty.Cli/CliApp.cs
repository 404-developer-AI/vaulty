using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Spectre.Console;

namespace Vaulty.Cli;

public static class CliApp
{
    public const string Usage = """
        vaulty: install, update and manage a Vaulty host (Ubuntu 24.04 LTS, run as root).

          vaulty install [--answers <file>] [--resume]        wizard and installation
          vaulty update [--check] [--to <version>] [--rollback] [--accept-format-change] [--force]
          vaulty status [--json]                              units, versions, TPM, disk, restart needed
          vaulty doctor                                       configuration, permissions, hardening, no secrets in files, orphaned rows, disks
          vaulty report                                       the installation report without secrets
          vaulty secrets list | set <name> | rotate <name> | prune <name> [--keep <n>] | rekey
          vaulty master-key restore                           a new master key credential from the recovery copy
          vaulty db backup-now | verify | restore --target-time <time>
          vaulty logs [<unit>] [--since <time>]
          vaulty uninstall [--purge --confirm <hostname>]

        On a vault (profile vault, installed with --answers, see vault-answers.example.yaml):
          vaulty vault pair                                   a pairing code for Vaulty (valid 15 minutes, one use)
          vaulty vault events [<count>] | releases | clock [confirm] | release-wait [<days>] | clients ...
          vaulty vault snapshot                               the vault's own ZFS snapshots (run every hour by its timer)
          vaulty vault alarm-mail --to <address>              alarms by mail through Microsoft 365 (after vault-alarm-mail.ps1)
        status, doctor, report, update and uninstall work on a vault as on a Vaulty host.
        """;

    public static async Task<int> RunAsync(string[] args, IHostShell shell, TextWriter output, TextWriter error, CancellationToken ct = default, bool checkRoot = true)
    {
        ArgumentNullException.ThrowIfNull(args);
        var command = args.FirstOrDefault();
        var rest = args.Skip(1).ToArray();
        try
        {
            if (command is "internal") return await Internal.RunAsync(rest, output, ct).ConfigureAwait(false);
            if (command is null or "--help" or "-h" or "help")
            {
                await output.WriteLineAsync(Usage).ConfigureAwait(false);
                return command is null ? 2 : 0;
            }
            if (checkRoot && Environment.UserName != "root")
            {
                await error.WriteLineAsync("vaulty must run as root (sudo vaulty ...).").ConfigureAwait(false);
                return 1;
            }
            return command switch
            {
                "bootstrap" => await BootstrapAsync(rest, shell, output, ct).ConfigureAwait(false),
                "install" => await InstallAsync(rest, shell, output, Option(rest, "--release-dir") ?? CurrentRelease(), ct).ConfigureAwait(false),
                "update" => await UpdateAsync(rest, shell, output, ct).ConfigureAwait(false),
                "status" => await StatusAsync(rest, shell, output, ct).ConfigureAwait(false),
                "doctor" => await DoctorAsync(shell, output, ct).ConfigureAwait(false),
                "report" => await ReportAsync(shell, output, ct).ConfigureAwait(false),
                "secrets" => await SecretsAsync(rest, shell, output, ct).ConfigureAwait(false),
                "master-key" when rest.FirstOrDefault() == "restore" => await MasterKeyRestoreAsync(shell, output, ct).ConfigureAwait(false),
                "db" => await DatabaseAsync(rest, shell, output, ct).ConfigureAwait(false),
                "logs" => await LogsAsync(rest, shell, output, ct).ConfigureAwait(false),
                "uninstall" => await UninstallAsync(rest, shell, output, ct).ConfigureAwait(false),
                "vault" => await VaultAsync(rest, shell, output, ct).ConfigureAwait(false),
                _ => await UnknownAsync(command, error).ConfigureAwait(false),
            };
        }
        catch (InstallException ex)
        {
            await error.WriteLineAsync($"vaulty: {ex.Message}").ConfigureAwait(false);
            return 1;
        }
    }

    private static async Task<int> UnknownAsync(string command, TextWriter error)
    {
        await error.WriteLineAsync($"Unknown command '{command}'.\n\n{Usage}").ConfigureAwait(false);
        return 2;
    }

    internal static string? Option(string[] args, string name)
    {
        var i = Array.IndexOf(args, name);
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
    }

    private static bool Flag(string[] args, string name) => args.Contains(name, StringComparer.Ordinal);

    private static string CurrentRelease() => Path.GetDirectoryName(Path.GetDirectoryName(Environment.ProcessPath ?? "")) ?? Paths.Current;

    private static async Task<int> BootstrapAsync(string[] args, IHostShell shell, TextWriter output, CancellationToken ct)
    {
        var release = Option(args, "--release-dir") ?? CurrentRelease();
        if (shell.FileExists(Paths.Config)) return await new Updater(shell, output).UpdateAsync(release, null, Flag(args, "--accept-format-change"), Flag(args, "--force"), ct).ConfigureAwait(false);
        return await InstallAsync(args, shell, output, release, ct).ConfigureAwait(false);
    }

    private static async Task<int> InstallAsync(string[] args, IHostShell shell, TextWriter output, string release, CancellationToken ct)
    {
        var host = await HostProbe.ReadAsync(shell, ct).ConfigureAwait(false);
        var resume = Flag(args, "--resume");
        InstallAnswers answers;
        var file = Option(args, "--answers");
        if (file is not null)
        {
            var mode = (await shell.RunCheckedAsync("stat", ["-c", "%a %U", file], cancellationToken: ct).ConfigureAwait(false)).Trim();
            if (mode != "600 root") throw new InstallException($"The answers file must be owned by root with mode 0600 (it is {mode}).");
            answers = InstallAnswers.Parse(shell.ReadFile(file));
        }
        else if (resume && shell.FileExists($"{Paths.State}/answers.json"))
        {
            answers = JsonSerializer.Deserialize<InstallAnswers>(shell.ReadFile($"{Paths.State}/answers.json")) ?? throw new InstallException("The saved answers are unreadable.");
        }
        else
        {
            answers = Wizard(host);
        }
        // Without secrets, so a resumed run asks nothing again; the secrets of SMTP and pgBackRest are stored right away.
        shell.CreateDirectory(Paths.State, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        shell.WriteFile($"{Paths.State}/answers.json", JsonSerializer.Serialize(answers with { Smtp = null, Alarms = answers.Alarms is { } a ? a with { SmtpPassword = null } : null }),
            UnixFileMode.UserRead | UnixFileMode.UserWrite);
        var verified = Environment.GetEnvironmentVariable(Updater.SkipSignatureVariable) != "1";
        var context = new InstallContext(shell, answers, host, release, Path.GetFileName(release.TrimEnd('/')), output) { SignatureVerified = verified };
        await output.WriteLineAsync($"Installing Vaulty {context.Version} ({answers.Profile}, {answers.Environment}) on {host.Hostname}").ConfigureAwait(false);
        var result = await Installer.For(answers).RunAsync(context, resume, ct).ConfigureAwait(false);
        if (result == 0)
        {
            if (answers.Smtp is { } smtp) await Internal.ViaServiceAsync(shell, ["smtp", smtp.Host, smtp.Port.ToString(CultureInfo.InvariantCulture), smtp.UserName ?? "", smtp.From],
                smtp.Password, ct).ConfigureAwait(false);
            if (file is not null) shell.DeleteFile(file);
            shell.DeleteFile($"{Paths.State}/answers.json");
        }
        return result;
    }

    private static InstallAnswers Wizard(HostFacts host)
    {
        if (!AnsiConsole.Profile.Capabilities.Interactive) throw new InstallException("No terminal for the wizard; give an answers file with --answers.");
        AnsiConsole.MarkupLine("[bold]Vaulty installation[/]  Everything else is set up later in the web interface.");
        var kind = AnsiConsole.Prompt(new SelectionPrompt<string>().Title("What is this host?").AddChoices("Vaulty (the application)", "a vault (storage server for backup data)"));
        if (kind.StartsWith("a vault", StringComparison.Ordinal))
        {
            throw new InstallException("A vault is installed with an answers file: copy vault-answers.example.yaml from the release's templates, fill it in, " +
                                       "chmod 600 it, then run: vaulty install --answers <file>");
        }
        var fqdn = AnsiConsole.Prompt(new TextPrompt<string>("Host name (FQDN) of this Vaulty:").DefaultValue(host.Hostname)
            .Validate(v => Uri.CheckHostName(v) is UriHostNameType.Dns ? ValidationResult.Success() : ValidationResult.Error("Enter a host name such as backup.example.com.")));
        var email = AnsiConsole.Prompt(new TextPrompt<string>("E-mail address for certificates and the first administrator:")
            .Validate(v => System.Net.Mail.MailAddress.TryCreate(v, out _) ? ValidationResult.Success() : ValidationResult.Error("Enter an e-mail address.")));
        var environment = AnsiConsole.Prompt(new SelectionPrompt<string>().Title("Environment:").AddChoices("production", "staging", "development"));
        // A selection disappears once chosen; repeat it so the answer stays on screen.
        AnsiConsole.MarkupLine($"Environment: {environment}");
        var timeZone = AnsiConsole.Prompt(new TextPrompt<string>("Time zone of this host (IANA name, for example Europe/Brussels):")
            .DefaultValue(InstallAnswers.HostTimeZone())
            .Validate(v => InstallAnswers.IsTimeZone(v) ? ValidationResult.Success() : ValidationResult.Error("Enter a time zone such as Europe/Brussels or Etc/UTC.")));
        AnsiConsole.MarkupLine(Markup.Escape(DiskLayout.Explanation));
        var empty = Candidates();
        if (empty.Count > 0) AnsiConsole.MarkupLine(Markup.Escape("Disks on this host without a file system: " + string.Join(", ", empty)));
        var disk = AnsiConsole.Prompt(new TextPrompt<string>($"Empty disk for PostgreSQL ({DiskLayout.Postgres.Nominal} or more, for example /dev/sdb):")
            .Validate(v => v.StartsWith("/dev/", StringComparison.Ordinal) ? ValidationResult.Success() : ValidationResult.Error("Enter a disk such as /dev/sdb.")));
        var stagingDisk = AnsiConsole.Prompt(new TextPrompt<string>($"Empty disk for the work space ({DiskLayout.Staging.Nominal} or more, for example /dev/sdc):")
            .Validate(v => v.StartsWith("/dev/", StringComparison.Ordinal) && v != disk ? ValidationResult.Success() : ValidationResult.Error("Enter a second disk such as /dev/sdc.")));
        var workers = AnsiConsole.Prompt(new TextPrompt<int>("Worker instances:").DefaultValue(Tuning.DefaultWorkers(host.Vcpu))
            .Validate(n => n >= 1 && n <= host.Vcpu ? ValidationResult.Success() : ValidationResult.Error($"Between 1 and {host.Vcpu}.")));
        SmtpAnswers? smtp = null;
        if (AnsiConsole.Confirm("Set up e-mail (SMTP) now?", false))
        {
            smtp = new SmtpAnswers(AnsiConsole.Ask<string>("SMTP host:"), AnsiConsole.Ask("SMTP port:", 587), AnsiConsole.Prompt(new TextPrompt<string>("User name:").AllowEmpty()),
                AnsiConsole.Prompt(new TextPrompt<string>("Password:").Secret().AllowEmpty()), AnsiConsole.Ask<string>("Sender (Vaulty <vaulty@example.com>):"));
        }
        var answers = new InstallAnswers
        {
            Fqdn = fqdn, AdminEmail = email, Environment = environment, TimeZone = timeZone, DataDisk = disk, Workers = workers, Smtp = smtp, StagingDisk = stagingDisk,
        };
        AnsiConsole.MarkupLine(Markup.Escape($"Summary: {fqdn}, {environment}, {timeZone}, PostgreSQL on {disk} and work space on {stagingDisk} (LUKS), {workers} workers, SMTP {(smtp is null ? "later" : smtp.Host)}"));
        if (!AnsiConsole.Confirm("Install now?")) throw new InstallException("Cancelled; nothing was changed.");
        return answers;
    }

    /// <summary>Whole disks without partitions or a file system, as hints for the wizard.</summary>
    private static List<string> Candidates()
    {
        try
        {
            using var process = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("lsblk", "-bndr -o NAME,TYPE,SIZE,FSTYPE,PTTYPE") { RedirectStandardOutput = true })!;
            var text = process.StandardOutput.ReadToEnd();
            process.WaitForExit();
            return EmptyDisks(text);
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return [];
        }
    }

    /// <summary>
    /// From <c>lsblk -bndr -o NAME,TYPE,SIZE,FSTYPE,PTTYPE</c>: the disks with neither a file system nor a partition table.
    /// The system disk has no file system of its own (its partitions do), so the partition table is what marks it as in use.
    /// </summary>
    internal static List<string> EmptyDisks(string lsblk) =>
        lsblk.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.TrimEnd('\r').Split(' '))
            .Where(p => p.Length >= 3 && p[1] == "disk" && p.Skip(3).All(f => f.Length == 0) && long.TryParse(p[2], CultureInfo.InvariantCulture, out _))
            .Select(p => $"/dev/{p[0]} ({DiskLayout.Gb(long.Parse(p[2], CultureInfo.InvariantCulture))})").ToList();

    private static async Task<int> UpdateAsync(string[] args, IHostShell shell, TextWriter output, CancellationToken ct)
    {
        var updater = new Updater(shell, output);
        if (Flag(args, "--rollback")) return await updater.RollbackAsync(ct).ConfigureAwait(false);
        if (Flag(args, "--check"))
        {
            var latest = await updater.LatestAsync(ct).ConfigureAwait(false);
            var current = shell.FileExists($"{Paths.State}/version") ? shell.ReadFile($"{Paths.State}/version").Trim() : "unknown";
            var message = latest is null ? "The latest release could not be determined." : latest == current ? $"Vaulty {current} is the latest release." : $"Vaulty {latest} is available (installed: {current}). Run: vaulty update";
            await output.WriteLineAsync(message).ConfigureAwait(false);
            if (Flag(args, "--notify")) shell.WriteFile($"{Paths.State}/update-check.json", JsonSerializer.Serialize(new { checked_at = DateTimeOffset.UtcNow, current, latest }),
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            return 0;
        }
        return await updater.UpdateAsync(Option(args, "--release-dir"), Option(args, "--to"), Flag(args, "--accept-format-change"), Flag(args, "--force"), ct).ConfigureAwait(false);
    }

    private static async Task<int> StatusAsync(string[] args, IHostShell shell, TextWriter output, CancellationToken ct)
    {
        var context = await Reports.InstalledAsync(shell, output, ct).ConfigureAwait(false);
        Paths.EnsureCommand(shell);
        if (context.Answers.IsVault) return await VaultStatusAsync(context, args, shell, output, ct).ConfigureAwait(false);
        var units = new JsonObject();
        foreach (var unit in Paths.Services(context.Workers).Append("postgresql@17-main.service").Append("caddy.service"))
        {
            units[unit] = (await shell.RunAsync("systemctl", ["is-active", unit], cancellationToken: ct).ConfigureAwait(false)).Output.Trim();
        }
        var locked = await DiskUnlock.LockedAsync(shell, ct).ConfigureAwait(false);
        var status = new JsonObject
        {
            ["version"] = context.Version,
            ["previous"] = shell.ReadLink(Paths.Previous) is { } p ? Path.GetFileName(p) : null,
            ["fqdn"] = context.Answers.Fqdn,
            ["tpm2"] = context.Host.Tpm2,
            ["key_wrapper"] = "software key wrapper (master key on this host)",
            ["units"] = units,
            ["restart_needed"] = shell.FileExists("/var/run/reboot-required"),
            ["disk"] = (await shell.RunAsync("df", ["-h", "--output=target,used,avail,pcent", "/", Paths.Data, Paths.Staging], cancellationToken: ct).ConfigureAwait(false)).Output.Trim(),
            ["signature_verified"] = context.SignatureVerified,
            ["locked_disks"] = new JsonArray([.. locked.Select(d => JsonValue.Create(d.MountPoint))]),
        };
        if (Flag(args, "--json"))
        {
            await output.WriteLineAsync(status.ToJsonString(new JsonSerializerOptions { WriteIndented = true })).ConfigureAwait(false);
            return 0;
        }
        await output.WriteLineAsync($"Vaulty {context.Version} on {context.Answers.Fqdn}{(context.Host.Tpm2 ? "" : "   WARNING: no TPM 2.0, master key bound to the host key only")}").ConfigureAwait(false);
        await output.WriteLineAsync("Key wrapper: software key wrapper (the master key on this host protects the tenant keys)").ConfigureAwait(false);
        foreach (var (unit, state) in units) await output.WriteLineAsync($"  {unit,-32} {state}").ConfigureAwait(false);
        foreach (var disk in locked) await output.WriteLineAsync($"LOCKED: {DiskUnlock.Advice(disk)}").ConfigureAwait(false);
        if (shell.FileExists("/var/run/reboot-required")) await output.WriteLineAsync("A restart of the host is needed for security updates.").ConfigureAwait(false);
        await output.WriteLineAsync(status["disk"]!.GetValue<string>()).ConfigureAwait(false);
        return units.All(u => u.Value!.GetValue<string>() == "active") && locked.Count == 0 ? 0 : 3;
    }

    private static async Task<int> DoctorAsync(IHostShell shell, TextWriter output, CancellationToken ct)
    {
        var context = await Reports.InstalledAsync(shell, output, ct).ConfigureAwait(false);
        Paths.EnsureCommand(shell);
        if (context.Answers.IsVault)
        {
            var (vaultFindings, lines) = await VaultDoctor.CheckAsync(shell, context.Answers, DateTimeOffset.UtcNow, ct).ConfigureAwait(false);
            foreach (var line in lines) await output.WriteLineAsync($"  {line}").ConfigureAwait(false);
            foreach (var finding in vaultFindings) await output.WriteLineAsync($"  FINDING: {finding}").ConfigureAwait(false);
            await output.WriteLineAsync(vaultFindings.Count == 0 ? "No findings." : $"{vaultFindings.Count} finding(s).").ConfigureAwait(false);
            return vaultFindings.Count == 0 ? 0 : 1;
        }
        var findings = await Doctor.CheckAsync(shell, context.Workers, ct).ConfigureAwait(false);
        foreach (var (unit, score) in await Doctor.ScoresAsync(shell, context.Workers, ct).ConfigureAwait(false))
        {
            await output.WriteLineAsync($"  {unit,-32} exposure {score.ToString("0.0", CultureInfo.InvariantCulture)}").ConfigureAwait(false);
        }
        foreach (var (finding, line) in await Doctor.DisksAsync(shell, ct).ConfigureAwait(false))
        {
            if (!finding) await output.WriteLineAsync($"  {line}").ConfigureAwait(false);
        }
        foreach (var finding in findings) await output.WriteLineAsync($"  FINDING: {finding}").ConfigureAwait(false);
        await output.WriteLineAsync(findings.Count == 0 ? "No findings." : $"{findings.Count} finding(s).").ConfigureAwait(false);
        return findings.Count == 0 ? 0 : 1;
    }

    private static async Task<int> ReportAsync(IHostShell shell, TextWriter output, CancellationToken ct)
    {
        var context = await Reports.InstalledAsync(shell, output, ct).ConfigureAwait(false);
        if (context.Answers.IsVault)
        {
            await output.WriteLineAsync(await VaultSteps.RenderReportAsync(context, "(not saved)", ct).ConfigureAwait(false)).ConfigureAwait(false);
            return 0;
        }
        await output.WriteLineAsync(await Reports.RenderAsync(context, "(not saved)", includeSecrets: false, ct).ConfigureAwait(false)).ConfigureAwait(false);
        return 0;
    }

    private static async Task<int> SecretsAsync(string[] args, IHostShell shell, TextWriter output, CancellationToken ct)
    {
        var action = args.FirstOrDefault() ?? "list";
        switch (action)
        {
            case "list":
                await output.WriteLineAsync(await Internal.ViaServiceAsync(shell, ["secrets", "list"], null, ct).ConfigureAwait(false)).ConfigureAwait(false);
                return 0;
            case "set" or "rotate" when args.Length >= 2:
                var value = action == "rotate" && args.Length < 3 ? Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
                    : AnsiConsole.Prompt(new TextPrompt<string>($"Value of {args[1]}:").Secret());
                await output.WriteLineAsync(await Internal.ViaServiceAsync(shell, ["secrets", "set", args[1]], value, ct).ConfigureAwait(false)).ConfigureAwait(false);
                return 0;
            case "prune" when args.Length >= 2:
                await output.WriteLineAsync(await Internal.ViaServiceAsync(shell, ["secrets", "prune", args[1], Option(args, "--keep") ?? "2"], null, ct).ConfigureAwait(false))
                    .ConfigureAwait(false);
                return 0;
            case "rekey":
                return await RekeyAsync(shell, output, ct).ConfigureAwait(false);
            default:
                throw new InstallException("Use: vaulty secrets list | set <name> | rotate <name> | prune <name> [--keep <n>] | rekey");
        }
    }

    private static async Task<int> RekeyAsync(IHostShell shell, TextWriter output, CancellationToken ct)
    {
        var context = await Reports.InstalledAsync(shell, output, ct).ConfigureAwait(false);
        var config = JsonNode.Parse(shell.ReadFile(Paths.Config))!;
        var version = config["Vaulty"]!["MasterKeyVersion"]?.GetValue<int>() ?? 1;
        var fresh = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        await Installer.StopVaultyAsync(shell, context.Workers, ct).ConfigureAwait(false);
        // Re-encrypts secrets, the data protection ring and wrapped tenant keys in one transaction, as the schema owner.
        await Internal.ViaServiceAsync(shell, ["rekey", version.ToString(CultureInfo.InvariantCulture), (version + 1).ToString(CultureInfo.InvariantCulture)], fresh, ct,
            user: "vaulty-migrator").ConfigureAwait(false);
        await shell.RunCheckedAsync("systemd-creds", ["encrypt", "--name=master-key", $"--with-key={context.CredentialKey}", "-", Paths.Credential("master-key")], fresh,
            cancellationToken: ct).ConfigureAwait(false);
        config["Vaulty"]!["MasterKeyVersion"] = version + 1;
        shell.WriteFile(Paths.Config, config.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n", UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);
        foreach (var unit in Paths.Services(context.Workers)) await shell.RunAsync("systemctl", ["start", unit], cancellationToken: ct).ConfigureAwait(false);
        await output.WriteLineAsync($"New master key (version {version + 1}). Store this recovery copy now; it is not shown again:\n  base64: {fresh}\n  words:  {KeyWords.Encode(Convert.FromBase64String(fresh))}")
            .ConfigureAwait(false);
        return 0;
    }

    private static async Task<int> MasterKeyRestoreAsync(IHostShell shell, TextWriter output, CancellationToken ct)
    {
        var copy = AnsiConsole.Prompt(new TextPrompt<string>("Recovery copy of the master key (base64 or the 32 words):").Secret());
        var key = KeyWords.Decode(copy);
        try
        {
            var tpm = (await shell.RunAsync("systemd-creds", ["has-tpm2", "--quiet"], cancellationToken: ct).ConfigureAwait(false)).Succeeded;
            shell.CreateDirectory(Paths.Credentials, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            await shell.RunCheckedAsync("systemd-creds", ["encrypt", "--name=master-key", $"--with-key={(tpm ? "host+tpm2" : "host")}", "-", Paths.Credential("master-key")],
                Convert.ToBase64String(key), cancellationToken: ct).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
        await output.WriteLineAsync($"The master key credential is written to {Paths.Credential("master-key")}. Start the services: systemctl start vaulty.target").ConfigureAwait(false);
        return 0;
    }

    private static async Task<int> DatabaseAsync(string[] args, IHostShell shell, TextWriter output, CancellationToken ct)
    {
        var context = await Reports.InstalledAsync(shell, output, ct).ConfigureAwait(false);
        var pgbackrest = $"{Paths.Current}/bin/vaulty-pgbackrest";
        switch (args.FirstOrDefault())
        {
            case "backup-now":
                await output.WriteLineAsync(await shell.RunCheckedAsync(pgbackrest, ["backup", "--type=full"], cancellationToken: ct).ConfigureAwait(false)).ConfigureAwait(false);
                return 0;
            case "verify":
                await output.WriteLineAsync(await shell.RunCheckedAsync(pgbackrest, ["check"], cancellationToken: ct).ConfigureAwait(false)).ConfigureAwait(false);
                return 0;
            case "restore" when Option(args, "--target-time") is { } time:
                await Installer.StopVaultyAsync(shell, context.Workers, ct).ConfigureAwait(false);
                await shell.SystemctlAsync("stop", "postgresql@17-main").ConfigureAwait(false);
                await shell.RunCheckedAsync(pgbackrest, ["restore", "--delta", "--type=time", $"--target={time}", "--target-action=promote"], cancellationToken: ct).ConfigureAwait(false);
                await shell.SystemctlAsync("start", "postgresql@17-main").ConfigureAwait(false);
                foreach (var unit in Paths.Services(context.Workers)) await shell.RunAsync("systemctl", ["start", unit], cancellationToken: ct).ConfigureAwait(false);
                var failures = await Health.CheckAsync(shell, context.Workers, TimeSpan.FromMinutes(2), ct).ConfigureAwait(false);
                await output.WriteLineAsync(failures.Count == 0 ? $"Restored to {time}; healthy." : "Restored, but: " + string.Join("; ", failures)).ConfigureAwait(false);
                return failures.Count == 0 ? 0 : 1;
            default:
                throw new InstallException("Use: vaulty db backup-now | verify | restore --target-time \"2026-11-09 14:00:00+00\"");
        }
    }

    private static async Task<int> LogsAsync(string[] args, IHostShell shell, TextWriter output, CancellationToken ct)
    {
        var unit = args.FirstOrDefault(a => !a.StartsWith("--", StringComparison.Ordinal) && a != Option(args, "--since")) ?? "vaulty-*";
        var result = await shell.RunAsync("journalctl", ["-u", unit, "--since", Option(args, "--since") ?? "-1h", "--no-pager", "-o", "short-iso"], cancellationToken: ct)
            .ConfigureAwait(false);
        await output.WriteLineAsync(Redaction.Apply(result.Output)).ConfigureAwait(false);
        return result.ExitCode;
    }

    private static async Task<int> UninstallAsync(string[] args, IHostShell shell, TextWriter output, CancellationToken ct)
    {
        var purge = Flag(args, "--purge");
        var host = await HostProbe.ReadAsync(shell, ct).ConfigureAwait(false);
        if (purge && Option(args, "--confirm") != host.Hostname)
        {
            throw new InstallException($"--purge deletes the database, all configuration and the data disk contents. Confirm with --confirm {host.Hostname}.");
        }
        if (shell.FileExists(Paths.Config) && (await Reports.InstalledAsync(shell, output, ct).ConfigureAwait(false)).Answers.IsVault)
        {
            return await UninstallVaultAsync(purge, shell, output, ct).ConfigureAwait(false);
        }
        var workers = 64;
        foreach (var unit in Paths.Services(workers).Reverse().Append("vaulty-update-check.timer").Append("vaulty-migrate.service").Append("vaulty.target"))
        {
            await shell.RunAsync("systemctl", ["disable", "--now", unit], cancellationToken: ct).ConfigureAwait(false);
        }
        await shell.RunAsync("docker", ["compose", "-p", "vaulty", "down", "--volumes", "--remove-orphans"], cancellationToken: ct).ConfigureAwait(false);
        foreach (var unit in Paths.UnitTemplates) if (shell.FileExists(Paths.Join(Paths.Units, unit))) shell.DeleteFile(Paths.Join(Paths.Units, unit));
        await shell.SystemctlAsync("daemon-reload").ConfigureAwait(false);
        Paths.UnlinkCommand(shell);
        shell.DeleteDirectory(Paths.Root);
        if (!purge)
        {
            await output.WriteLineAsync("Vaulty services and binaries are removed. Configuration, credentials, the database and data stay; remove them with --purge.").ConfigureAwait(false);
            return 0;
        }
        await shell.RunAsync("pg_dropcluster", ["--stop", "17", "main"], cancellationToken: ct).ConfigureAwait(false);
        shell.DeleteDirectory("/etc/systemd/system/postgresql@17-main.service.d");
        await shell.RunAsync("rm", ["-f", "/etc/caddy/Caddyfile", "/etc/pgbackrest/pgbackrest.conf", "/etc/sysctl.d/60-vaulty.conf",
            "/etc/apt/apt.conf.d/52vaulty-unattended-upgrades", "/etc/needrestart/conf.d/50-vaulty.conf", "/etc/postgresql-common/createcluster.d/50-vaulty.conf"],
            cancellationToken: ct).ConfigureAwait(false);
        await shell.RunAsync("systemctl", ["stop", "caddy"], cancellationToken: ct).ConfigureAwait(false);
        foreach (var disk in new[] { DiskLayout.Staging, DiskLayout.Postgres })
        {
            if ((await shell.RunAsync("findmnt", ["-n", disk.MountPoint], cancellationToken: ct).ConfigureAwait(false)).Succeeded)
            {
                await shell.RunAsync("umount", [disk.MountPoint], cancellationToken: ct).ConfigureAwait(false);
            }
            await shell.RunAsync("cryptsetup", ["close", disk.MapperName!], cancellationToken: ct).ConfigureAwait(false);
            await shell.RunAsync("sed", ["-i", $"/{disk.MapperName}/d", "/etc/fstab", "/etc/crypttab"], cancellationToken: ct).ConfigureAwait(false);
            shell.DeleteDirectory(DiskUnlock.DropInDirectory(disk));
        }
        foreach (var directory in new[] { Paths.Etc, Paths.Lib, Paths.Data }) shell.DeleteDirectory(directory);
        foreach (var user in Paths.ServiceUsers) await shell.RunAsync("userdel", [user], cancellationToken: ct).ConfigureAwait(false);
        await shell.RunAsync("groupdel", ["vaulty"], cancellationToken: ct).ConfigureAwait(false);
        await output.WriteLineAsync("Vaulty is removed from this host, with its users, units, configuration, credentials and data. Installation reports in /root are yours to delete.")
            .ConfigureAwait(false);
        return 0;
    }

    private static async Task<int> VaultStatusAsync(InstallContext context, string[] args, IHostShell shell, TextWriter output, CancellationToken ct)
    {
        var units = new JsonObject();
        foreach (var unit in VaultPaths.Timers.Prepend(VaultPaths.Service).Append("chrony.service"))
        {
            units[unit] = (await shell.RunAsync("systemctl", ["is-active", unit], cancellationToken: ct).ConfigureAwait(false)).Output.Trim();
        }
        var pool = (await shell.RunAsync("zpool", ["list", "-H", "-o", "name,size,alloc,free,cap,health", VaultPaths.Pool], cancellationToken: ct).ConfigureAwait(false)).Output.Trim();
        var ledger = VaultSnapshots.ReadLedger(shell);
        var status = new JsonObject
        {
            ["profile"] = "vault",
            ["version"] = context.Version,
            ["previous"] = shell.ReadLink(Paths.Previous) is { } p ? Path.GetFileName(p) : null,
            ["fqdn"] = context.Answers.Fqdn,
            ["units"] = units,
            ["pool"] = pool,
            ["newest_snapshot"] = ledger.Count == 0 ? null : ledger.MaxBy(e => e.CreatedAt)!.Name,
            ["restart_needed"] = shell.FileExists("/var/run/reboot-required"),
            ["signature_verified"] = context.SignatureVerified,
        };
        if (Flag(args, "--json"))
        {
            await output.WriteLineAsync(status.ToJsonString(new JsonSerializerOptions { WriteIndented = true })).ConfigureAwait(false);
        }
        else
        {
            await output.WriteLineAsync($"Vaulty Vault {context.Version} on {context.Answers.Fqdn}").ConfigureAwait(false);
            foreach (var (unit, state) in units) await output.WriteLineAsync($"  {unit,-32} {state}").ConfigureAwait(false);
            await output.WriteLineAsync($"Pool: {(pool.Length == 0 ? "not available" : pool.Replace('\t', ' '))}").ConfigureAwait(false);
            await output.WriteLineAsync($"Newest snapshot: {status["newest_snapshot"]?.GetValue<string>() ?? "none"}").ConfigureAwait(false);
            if (shell.FileExists("/var/run/reboot-required")) await output.WriteLineAsync("A restart of the vault is needed for security updates.").ConfigureAwait(false);
        }
        return units.All(u => u.Value!.GetValue<string>() == "active") ? 0 : 3;
    }

    /// <summary>
    /// vaulty vault ...: the vault's console commands, run as the storage service's user so its database stays its own.
    /// "snapshot" is the hourly snapshot schedule and runs as root.
    /// </summary>
    private static async Task<int> VaultAsync(string[] args, IHostShell shell, TextWriter output, CancellationToken ct)
    {
        var command = args.FirstOrDefault();
        if (command == "snapshot")
        {
            await VaultSnapshots.RunAsync(shell, DateTimeOffset.UtcNow, output, ct).ConfigureAwait(false);
            return 0;
        }
        if (command == "alarm-mail")
        {
            // The line holds a private key: read without echo, never from the command line (shell history).
            return await VaultAlarmMail.RunAsync(args, shell, () => AnsiConsole.Prompt(new TextPrompt<string>("Line:").Secret(null)), output, ct).ConfigureAwait(false);
        }
        if (command is not ("pair" or "events" or "releases" or "clock" or "release-wait" or "clients" or "identity" or "peers" or "moves" or "alarm-channels" or "test-alarm" or "version"))
        {
            throw new InstallException(
                "Use: vaulty vault pair | events [<count>] | releases | clock [confirm] | release-wait [<days>] | clients ... | identity | peers [confirm|remove <fingerprint>] | moves | alarm-channels | test-alarm | alarm-mail --to <address> | snapshot");
        }
        if (!shell.FileExists(VaultPaths.Config)) throw new InstallException("This host is not a vault.");
        await output.WriteLineAsync(await VaultSteps.AsServiceAsync(shell, args, ct).ConfigureAwait(false)).ConfigureAwait(false);
        return 0;
    }

    /// <summary>
    /// Removes the vault's services and binaries. With --purge also its configuration, metadata database and user, and
    /// the pool is exported: never destroyed, its disks keep the backup data until someone destroys the pool knowingly.
    /// </summary>
    private static async Task<int> UninstallVaultAsync(bool purge, IHostShell shell, TextWriter output, CancellationToken ct)
    {
        foreach (var unit in VaultPaths.Timers.Append(VaultPaths.Service))
        {
            await shell.RunAsync("systemctl", ["disable", "--now", unit], cancellationToken: ct).ConfigureAwait(false);
        }
        foreach (var unit in VaultPaths.UnitTemplates) if (shell.FileExists(Paths.Join(Paths.Units, unit))) shell.DeleteFile(Paths.Join(Paths.Units, unit));
        await shell.SystemctlAsync("daemon-reload").ConfigureAwait(false);
        Paths.UnlinkCommand(shell);
        shell.DeleteDirectory(Paths.Root);
        if (!purge)
        {
            await output.WriteLineAsync("The vault's services and binaries are removed. Configuration, the metadata database and the pool stay; remove them with --purge.")
                .ConfigureAwait(false);
            return 0;
        }
        var exported = await shell.RunAsync("zpool", ["export", VaultPaths.Pool], cancellationToken: ct).ConfigureAwait(false);
        await shell.RunAsync("rm", ["-f", VaultPaths.Polkit, "/etc/systemd/resolved.conf.d/60-vaulty.conf", "/etc/sysctl.d/60-vaulty.conf", "/etc/apt/apt.conf.d/52vaulty-unattended-upgrades", "/etc/needrestart/conf.d/50-vaulty.conf"],
            cancellationToken: ct).ConfigureAwait(false);
        foreach (var directory in new[] { VaultPaths.Etc, VaultPaths.State, VaultPaths.LedgerDirectory, Paths.Etc, Paths.Lib }) shell.DeleteDirectory(directory);
        await shell.RunAsync("userdel", [VaultPaths.User], cancellationToken: ct).ConfigureAwait(false);
        await shell.RunAsync("groupdel", [VaultPaths.User], cancellationToken: ct).ConfigureAwait(false);
        await output.WriteLineAsync((exported.Succeeded
                ? $"The pool {VaultPaths.Pool} is exported, not destroyed: its disks still hold the backup data. Destroy it yourself only if that is what you mean: " +
                  $"zpool import {VaultPaths.Pool} && zpool destroy {VaultPaths.Pool}."
                : $"The pool {VaultPaths.Pool} could not be exported ({exported.Error.Trim()}); it was not touched.") +
            " The firewall stays as it is and SSH stays off (systemctl unmask ssh.socket to bring it back). The vault's services, configuration and user are removed.")
            .ConfigureAwait(false);
        return 0;
    }
}
