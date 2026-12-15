using System.Globalization;

namespace Vaulty.Cli;

/// <summary>
/// The answers of the wizard, from the prompts or from an answers file (deploy/install/answers.example.yaml). The file
/// format is the small YAML subset that example uses: <c>key: value</c>, one level of nested blocks, comments.
/// </summary>
public sealed partial record InstallAnswers
{
    public string Profile { get; init; } = "all-in-one";
    public string Environment { get; init; } = "production";
    public string Fqdn { get; init; } = "";
    public string AdminEmail { get; init; } = "";
    public string? TimeZone { get; init; }
    /// <summary>The disk for PostgreSQL, mounted at /srv/vaulty-data (named DataDisk since 0.1.0).</summary>
    public string? DataDisk { get; init; }

    /// <summary>The disk for the temporary work space (packs being built, restore and export buffers).</summary>
    public string? StagingDisk { get; init; }

    public bool Luks { get; init; } = true;

    /// <summary>Set when an answers file still uses the single data disk of 0.1.0.</summary>
    public bool LegacyDataDisk { get; init; }
    public int? Workers { get; init; }
    public string? SshAllowFrom { get; init; }
    public PgBackRestAnswers? PgBackRest { get; init; }
    public SmtpAnswers? Smtp { get; init; }
    public string AutoUpdate { get; init; } = "none";

    /// <summary>The storage server of the profile <c>vault</c>: its pool, address and who may connect.</summary>
    public VaultAnswers? Vault { get; init; }

    /// <summary>The vault's own alarm channel (mail and/or webhook), independent of Vaulty.</summary>
    public AlarmAnswers? Alarms { get; init; }

    public bool IsVault => Profile == "vault";

    /// <summary>An IANA time zone name the host knows (what timedatectl set-timezone accepts).</summary>
    public static bool IsTimeZone(string? zone)
    {
        if (string.IsNullOrWhiteSpace(zone) || zone.Contains("..", StringComparison.Ordinal) || !ZonePattern().IsMatch(zone)) return false;
        // On the host (Linux) the zone must exist where timedatectl looks for it; elsewhere only its form can be checked.
        return !OperatingSystem.IsLinux() || File.Exists(Path.Combine("/usr/share/zoneinfo", zone));
    }

    [System.Text.RegularExpressions.GeneratedRegex(@"^(UTC|[A-Za-z]+(/[A-Za-z0-9_+\-]+)+)$")]
    private static partial System.Text.RegularExpressions.Regex ZonePattern();

    /// <summary>The host's current time zone as an IANA name, Etc/UTC when it has none.</summary>
    public static string HostTimeZone()
    {
        var local = TimeZoneInfo.Local.Id;
        if (local.Contains('/', StringComparison.Ordinal)) return local;
        return TimeZoneInfo.TryConvertWindowsIdToIanaId(local, out var iana) && iana is not null ? iana : "Etc/UTC";
    }

    public IReadOnlyList<string> Validate(int vcpu)
    {
        if (IsVault) return ValidateVault();
        var problems = new List<string>();
        if (Profile != "all-in-one") problems.Add($"profile '{Profile}' is not known; use all-in-one (Vaulty) or vault (a storage server).");
        if (Environment is not ("production" or "staging" or "development")) problems.Add("environment must be production, staging or development.");
        if (Uri.CheckHostName(Fqdn) is UriHostNameType.Unknown || Fqdn.Length == 0) problems.Add("fqdn must be a host name, for example backup.example.com.");
        if (!System.Net.Mail.MailAddress.TryCreate(AdminEmail, out _)) problems.Add("admin_email must be an e-mail address.");
        if (Workers is { } w && (w < 1 || w > Math.Max(1, vcpu))) problems.Add($"workers.instances must be between 1 and {Math.Max(1, vcpu)}.");
        if (LegacyDataDisk) problems.Add("data_disk is replaced by the disks block: disks.postgresql and disks.staging (see answers.example.yaml).");
        if (DataDisk is { } disk && !disk.StartsWith("/dev/", StringComparison.Ordinal)) problems.Add("disks.postgresql must be a block device such as /dev/sdb.");
        if (StagingDisk is { } staging && !staging.StartsWith("/dev/", StringComparison.Ordinal)) problems.Add("disks.staging must be a block device such as /dev/sdc.");
        if (TimeZone is { } zone && !IsTimeZone(zone)) problems.Add($"timezone '{zone}' is not a known time zone; use an IANA name such as Europe/Brussels.");
        if (AutoUpdate is not ("none" or "patch")) problems.Add("update.auto must be none or patch.");
        if (AutoUpdate == "patch" && Environment == "production") problems.Add("automatic patch updates are for staging only.");
        if (PgBackRest is { } p && (p.Bucket.Length == 0 || p.AccessKey.Length == 0 || p.SecretKey.Length == 0)) problems.Add("pgbackrest needs bucket, access_key and secret_key.");
        if (Smtp is { } s && (s.Host.Length == 0 || s.From.Length == 0)) problems.Add("smtp needs host and from.");
        return problems;
    }

    private List<string> ValidateVault()
    {
        var problems = new List<string>();
        var development = Environment == "development";
        if (Environment is not ("production" or "staging" or "development")) problems.Add("environment must be production, staging or development.");
        if (Uri.CheckHostName(Fqdn) is UriHostNameType.Unknown || Fqdn.Length == 0) problems.Add("fqdn must be the vault's host name, for example vault1.example.com.");
        if (TimeZone is { } zone && !IsTimeZone(zone)) problems.Add($"timezone '{zone}' is not a known time zone; use an IANA name such as Europe/Brussels.");
        if (AutoUpdate != "none") problems.Add("a vault is updated at its console only; update.auto must be none.");
        if (Vault is not { } v)
        {
            problems.Add("the vault profile needs a vault block: disks, listen_address and allow_from (see vault-answers.example.yaml).");
            return problems;
        }
        problems.AddRange(v.Validate(development));
        if (Alarms is not { } a || !a.Any)
        {
            if (!development) problems.Add("a vault needs its own alarm channel: alarms.mail_to with alarms.smtp_host or alarms.microsoft365, or alarms.webhook.");
        }
        else
        {
            problems.AddRange(a.Validate(development));
        }
        return problems;
    }

    public static InstallAnswers Parse(string text)
    {
        var values = SimpleYaml.Parse(text);
        string? Get(string key) => values.TryGetValue(key, out var v) && v.Length > 0 ? v : null;
        int? Int(string key) => Get(key) is { } v ? int.Parse(v, CultureInfo.InvariantCulture) : null;
        bool Bool(string key, bool fallback) => Get(key) is { } v ? v is "true" or "yes" : fallback;
        return new InstallAnswers
        {
            Profile = Get("profile") ?? "all-in-one",
            Environment = Get("environment") ?? "production",
            Fqdn = Get("fqdn") ?? "",
            AdminEmail = Get("admin_email") ?? "",
            TimeZone = Get("timezone"),
            DataDisk = Get("disks.postgresql"),
            StagingDisk = Get("disks.staging"),
            Luks = Bool("disks.luks", true),
            LegacyDataDisk = Get("data_disk.device") is not null || Get("data_disk.luks") is not null,
            Workers = Int("workers.instances"),
            SshAllowFrom = Get("firewall.ssh_allow_from"),
            PgBackRest = Get("pgbackrest.bucket") is null ? null : new PgBackRestAnswers(Get("pgbackrest.s3_endpoint") ?? "", Get("pgbackrest.s3_region") ?? "",
                Get("pgbackrest.bucket")!, Get("pgbackrest.access_key") ?? "", Get("pgbackrest.secret_key") ?? "", Int("pgbackrest.retention_full") ?? 30),
            Smtp = Get("smtp.host") is null ? null : new SmtpAnswers(Get("smtp.host")!, Int("smtp.port") ?? 587, Get("smtp.username"), Get("smtp.password"),
                Get("smtp.from") ?? ""),
            AutoUpdate = Get("update.auto") ?? "none",
            Vault = Get("vault.disks") is null && Get("vault.listen_address") is null ? null : new VaultAnswers(
                List(Get("vault.disks")), Int("vault.group_width") ?? VaultAnswers.DefaultGroupWidth, Get("vault.listen_address") ?? "",
                Int("vault.port") ?? VaultAnswers.DefaultPort, List(Get("vault.allow_from")), Get("vault.scrub") ?? "monthly",
                Get("vault.time_servers") is { } servers ? List(servers) : VaultAnswers.DefaultTimeServers) { Peers = List(Get("vault.peers")) },
            Alarms = new AlarmAnswers(Get("alarms.mail_to"), Get("alarms.mail_from"), Get("alarms.smtp_host"), Int("alarms.smtp_port") ?? 587,
                Get("alarms.smtp_security") ?? "starttls", Get("alarms.smtp_username"), Get("alarms.smtp_password"), Get("alarms.webhook"),
                Get("alarms.microsoft365") is "yes" or "true") is { Any: true } alarms ? alarms : null,
        };
    }

    /// <summary>A list in the answers file: values separated by commas and/or spaces.</summary>
    internal static IReadOnlyList<string> List(string? value) =>
        (value ?? "").Split([',', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}

/// <summary>The storage server: the disks of its pool, the address on the storage network and the Vaulty hosts that may connect.</summary>
/// <param name="Disks">Whole disks for the pool, in groups of <paramref name="GroupWidth"/> (one RAID-Z2 group each).</param>
/// <param name="Scrub">monthly (the first Saturday) or weekly (every Saturday), at 06:00, outside the usual backup window.</param>
public sealed record VaultAnswers(IReadOnlyList<string> Disks, int GroupWidth, string ListenAddress, int Port, IReadOnlyList<string> AllowFrom, string Scrub,
    IReadOnlyList<string> TimeServers)
{
    /// <summary>
    /// The other vaults this vault may move tenants to and from (address, or address:port when their port differs): the
    /// firewall lets them in to the storage port and lets this vault out to theirs. Trusting one for moves takes more: an
    /// operator confirms its fingerprint on this console.
    /// </summary>
    public IReadOnlyList<string> Peers { get; init; } = [];

    /// <summary>The address and port of each peer.</summary>
    public IEnumerable<(string Address, int Port)> PeerEndpoints => Peers.Select(p =>
    {
        var colon = p.LastIndexOf(':');
        return colon > 0 && !p.Contains("::", StringComparison.Ordinal) && int.TryParse(p[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var port)
            ? (p[..colon], port)
            : (p, Port);
    });

    public const int DefaultGroupWidth = 6;
    public const int DefaultPort = 8475;
    public const int HealthPort = 8476;

    /// <summary>Independent time servers that do not smear leap seconds (the vault compares them with each other).</summary>
    public static readonly IReadOnlyList<string> DefaultTimeServers = ["time.cloudflare.com", "ntp.ubuntu.com", "0.pool.ntp.org", "1.pool.ntp.org"];

    public int Groups => GroupWidth > 0 ? Disks.Count / GroupWidth : 0;

    public string ScrubCalendar => Scrub == "weekly" ? "Sat *-*-* 06:00:00" : "Sat *-*-01..07 06:00:00";

    public IEnumerable<string> Validate(bool development)
    {
        if (GroupWidth is < 4 or > 12) yield return "vault.group_width must be between 4 and 12 disks per RAID-Z2 group.";
        if (Disks.Count == 0) yield return "vault.disks must name the disks of the pool, for example /dev/sdb /dev/sdc ... (whole disks, in groups of six).";
        else if (GroupWidth is >= 4 and <= 12 && (Disks.Count < GroupWidth || Disks.Count % GroupWidth != 0))
        {
            yield return $"vault.disks names {Disks.Count} disk(s); the pool is built from RAID-Z2 groups of {GroupWidth}, so give a multiple of {GroupWidth}.";
        }
        if (Disks.Distinct(StringComparer.Ordinal).Count() != Disks.Count) yield return "vault.disks names a disk more than once.";
        foreach (var disk in Disks)
        {
            // Files stand in for disks only on a test runner.
            if (!disk.StartsWith("/dev/", StringComparison.Ordinal) && !(development && disk.StartsWith('/')))
            {
                yield return $"vault.disks: {disk} is not a disk; give whole disks such as /dev/sdb.";
            }
        }
        if (!System.Net.IPAddress.TryParse(ListenAddress, out var listen) || listen.Equals(System.Net.IPAddress.Any) || listen.Equals(System.Net.IPAddress.IPv6Any))
        {
            yield return "vault.listen_address must be the vault's own address on the storage network, for example 10.20.0.10.";
        }
        if (Port is < 1024 or > 65535 || Port == HealthPort) yield return $"vault.port must be between 1024 and 65535 (not {HealthPort}).";
        if (AllowFrom.Count == 0) yield return "vault.allow_from must name the Vaulty host(s) that may connect, for example 10.20.0.5.";
        foreach (var source in AllowFrom)
        {
            if (!IsAddressOrNetwork(source)) yield return $"vault.allow_from: {source} is not an address or network such as 10.20.0.5 or 10.20.0.0/28.";
            else if (source.EndsWith("/0", StringComparison.Ordinal)) yield return "vault.allow_from must name the Vaulty hosts, not every address.";
        }
        foreach (var (address, port) in PeerEndpoints)
        {
            if (!System.Net.IPAddress.TryParse(address, out var peer)) yield return $"vault.peers: {address} is not the address of another vault, such as 10.20.0.11.";
            else if (peer.ToString() == ListenAddress) yield return "vault.peers names this vault itself.";
            if (port is < 1 or > 65535) yield return $"vault.peers: {port} is not a port.";
        }
        if (Scrub is not ("monthly" or "weekly")) yield return "vault.scrub must be monthly or weekly.";
        if (TimeServers.Count < 3) yield return "vault.time_servers needs at least three independent time servers.";
        foreach (var server in TimeServers)
        {
            if (Uri.CheckHostName(server) is UriHostNameType.Unknown) yield return $"vault.time_servers: {server} is not a host name.";
        }
    }

    public static bool IsAddressOrNetwork(string value)
    {
        var slash = value.IndexOf('/', StringComparison.Ordinal);
        if (slash < 0) return System.Net.IPAddress.TryParse(value, out _);
        return System.Net.IPNetwork.TryParse(value, out _);
    }
}

/// <summary>The vault's own alarm channel: mail through an SMTP server, a webhook, or both.</summary>
/// <param name="Microsoft365">
/// Mail through Microsoft 365 instead of SMTP. It is connected after the installation on the console (vaulty vault
/// alarm-mail), because its certificate comes from the set-up script; until then only a webhook sends alarms.
/// </param>
public sealed record AlarmAnswers(string? MailTo, string? MailFrom, string? SmtpHost, int SmtpPort, string SmtpSecurity, string? SmtpUserName, string? SmtpPassword,
    string? Webhook, bool Microsoft365 = false)
{
    public bool Any => MailTo is not null || SmtpHost is not null || Webhook is not null;

    public bool Mail => MailTo is not null && SmtpHost is not null;

    public IEnumerable<string> Validate(bool development)
    {
        if (Microsoft365)
        {
            if (MailTo is null) yield return "alarms by mail through Microsoft 365 need alarms.mail_to.";
            if (SmtpHost is not null) yield return "alarms.microsoft365 replaces SMTP: remove alarms.smtp_host.";
        }
        else if ((MailTo is null) != (SmtpHost is null)) yield return "alarms by mail need both alarms.mail_to and alarms.smtp_host (or alarms.microsoft365: yes).";
        if (MailTo is not null && !System.Net.Mail.MailAddress.TryCreate(MailTo, out _)) yield return "alarms.mail_to must be an e-mail address.";
        if (MailFrom is not null && !System.Net.Mail.MailAddress.TryCreate(MailFrom, out _)) yield return "alarms.mail_from must be an e-mail address.";
        if (SmtpPort is < 1 or > 65535) yield return "alarms.smtp_port must be a port number.";
        if (SmtpSecurity is not ("starttls" or "ssl" or "none")) yield return "alarms.smtp_security must be starttls, ssl or none.";
        if (SmtpSecurity == "none" && !development) yield return "alarms.smtp_security none sends the alarms unencrypted; use starttls or ssl.";
        if (Webhook is not null)
        {
            if (!Uri.TryCreate(Webhook, UriKind.Absolute, out var url) || (url.Scheme != Uri.UriSchemeHttps && !(development && url.Scheme == Uri.UriSchemeHttp)))
            {
                yield return "alarms.webhook must be an https:// address.";
            }
        }
    }

    /// <summary>The outgoing port the firewall must allow for mail, if any.</summary>
    public int? MailPort => Mail ? SmtpPort : null;
}

public sealed record PgBackRestAnswers(string Endpoint, string Region, string Bucket, string AccessKey, string SecretKey, int RetentionFull);

public sealed record SmtpAnswers(string Host, int Port, string? UserName, string? Password, string From);

public static class SimpleYaml
{
    /// <summary>Flattens "block:\n  key: value" to "block.key". Values may be quoted; "#" starts a comment outside quotes.</summary>
    public static Dictionary<string, string> Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        string? block = null;
        var number = 0;
        foreach (var raw in text.Replace("\r", "", StringComparison.Ordinal).Split('\n'))
        {
            number++;
            var line = StripComment(raw).TrimEnd();
            if (line.Trim().Length == 0) continue;
            var indented = char.IsWhiteSpace(line[0]);
            var colon = line.IndexOf(':', StringComparison.Ordinal);
            if (colon <= 0) throw new InstallException($"answers file line {number}: expected 'key: value'.");
            var key = line[..colon].Trim();
            var value = Unquote(line[(colon + 1)..].Trim());
            if (!indented)
            {
                if (value.Length == 0) { block = key; continue; }
                block = null;
                result[key] = value;
            }
            else
            {
                if (block is null) throw new InstallException($"answers file line {number}: indented key outside a block.");
                result[$"{block}.{key}"] = value;
            }
        }
        return result;
    }

    private static string StripComment(string line)
    {
        var quote = '\0';
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (quote != '\0') { if (c == quote) quote = '\0'; continue; }
            if (c is '"' or '\'') quote = c;
            else if (c == '#' && (i == 0 || char.IsWhiteSpace(line[i - 1]))) return line[..i];
        }
        return line;
    }

    private static string Unquote(string value) =>
        value.Length >= 2 && ((value[0] == '"' && value[^1] == '"') || (value[0] == '\'' && value[^1] == '\'')) ? value[1..^1] : value;
}
