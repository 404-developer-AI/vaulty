using Microsoft.Extensions.Logging.Abstractions;

namespace Vaulty.Vault.Tests;

/// <summary>
/// What the vault watches on its own host (WP of the vault installer): deleted ZFS snapshots, scrubs that find damage,
/// sign-ins, the hourly copy of the metadata database, and the key helper as a systemd unit.
/// </summary>
public sealed class VaultWatchTests : IDisposable
{
    private static readonly DateTimeOffset Start = new(2027, 2, 1, 10, 0, 0, TimeSpan.Zero);

    private readonly TempVaultDirs _dirs = new();
    private readonly ManualClock _wall = new(Start);
    private readonly FakeMonotonicClock _monotonic = new();
    private readonly RecordingAlarmChannel _channel = new();
    private readonly WatchedPool _pool = new();
    private readonly FakeLogins _logins = new();
    private readonly MetadataStore _metadata;
    private readonly VaultOptions _options;
    private readonly VaultMonitor _monitor;

    public VaultWatchTests()
    {
        _options = _dirs.Options();
        _options.TimeServers = [];
        _options.Pool = "vaulty";
        _options.SnapshotLedger = Path.Combine(_options.StateDirectory, "snapshot-ledger");
        _options.SnapshotDatasets = ["vaulty", "vaulty/objects", "vaulty/state"];
        _options.MetadataCopyDirectory = Path.Combine(_options.StateDirectory, "copies");
        Directory.CreateDirectory(_options.MetadataCopyDirectory);
        _metadata = new MetadataStore(_options.MetadataPath);
        var clock = new TrustedClock(_wall, _monotonic, _metadata);
        var alarms = new AlarmService(_metadata, clock, [_channel], _options, NullLogger<AlarmService>.Instance);
        var releases = new ReleaseService(_metadata, clock, alarms);
        _monitor = new VaultMonitor(clock, releases, alarms, _metadata, new FakeTimeServers(), _options, _pool, NullLogger<VaultMonitor>.Instance, _logins);
    }

    public void Dispose() => _dirs.Dispose();

    private void Pass(TimeSpan span)
    {
        _wall.Advance(span);
        _monotonic.Elapsed += span;
    }

    private Task TickAsync() => _monitor.TickAsync(CancellationToken.None);

    /// <summary>The schedule made these snapshots, recursively over the pool's datasets.</summary>
    private void Snapshot(params (string Name, DateTimeOffset At)[] snapshots)
    {
        File.WriteAllLines(_options.SnapshotLedger, snapshots.Select(s => $"{s.Name} {s.At.ToUnixTimeSeconds()}"));
        foreach (var (name, _) in snapshots)
        {
            foreach (var dataset in _options.SnapshotDatasets) _pool.Snapshots.Add($"{dataset}@{name}");
        }
    }

    private int Alarms(string kind) => _channel.Kinds.Count(k => k == kind);

    [Fact]
    public async Task A_snapshot_deleted_outside_the_schedule_raises_one_critical_alarm_over_the_own_channel()
    {
        Snapshot(("hourly-20270201-0900", Start.AddHours(-1)), ("hourly-20270201-1000", Start));
        await TickAsync();
        Assert.Equal(0, Alarms("zfs-snapshot-deleted"));

        _pool.Snapshots.Remove("vaulty/objects@hourly-20270201-0900");
        Pass(TimeSpan.FromMinutes(1));
        await TickAsync();
        var alarm = Assert.Single(_channel.Sent, a => a.Kind == "zfs-snapshot-deleted");
        Assert.Equal(AlarmService.Critical, alarm.Severity);
        Assert.Contains("vaulty/objects@hourly-20270201-0900", alarm.Message, StringComparison.Ordinal);

        // Once per snapshot, not every minute; a second deletion is a new alarm.
        Pass(TimeSpan.FromMinutes(1));
        await TickAsync();
        Assert.Equal(1, Alarms("zfs-snapshot-deleted"));
        _pool.Snapshots.Remove("vaulty@hourly-20270201-1000");
        Pass(TimeSpan.FromMinutes(1));
        await TickAsync();
        Assert.Equal(2, Alarms("zfs-snapshot-deleted"));
        Assert.Contains("vaulty@hourly-20270201-1000", _channel.Sent.Last(a => a.Kind == "zfs-snapshot-deleted").Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_snapshot_the_schedule_pruned_is_no_alarm_and_a_stopped_schedule_is_one()
    {
        Snapshot(("hourly-20270201-0900", Start.AddHours(-1)), ("hourly-20270201-1000", Start));
        await TickAsync();
        // Pruned: out of the ledger first, then destroyed.
        Snapshot(("hourly-20270201-1000", Start));
        _pool.Snapshots.RemoveWhere(s => s.EndsWith("@hourly-20270201-0900", StringComparison.Ordinal));
        Pass(TimeSpan.FromMinutes(1));
        await TickAsync();
        Assert.Equal(0, Alarms("zfs-snapshot-deleted"));

        // No new snapshot for more than three hours: the timer stopped.
        Pass(VaultMonitor.SnapshotStaleAfter + TimeSpan.FromMinutes(1));
        await TickAsync();
        Assert.Equal(1, Alarms("zfs-snapshots-stale"));
    }

    [Fact]
    public async Task A_scrub_that_repaired_damage_or_found_errors_is_an_alarm_once_per_scrub()
    {
        _pool.Status = Status("scrub repaired 0B in 00:00:03 with 0 errors on Mon Feb  1 06:00:03 2027", 0);
        await TickAsync();
        Assert.Equal(0, Alarms("scrub-errors"));

        _pool.Status = Status("scrub repaired 12.5M in 00:00:09 with 0 errors on Sat Feb  6 06:00:09 2027", 41);
        Pass(TimeSpan.FromMinutes(1));
        await TickAsync();
        var repaired = Assert.Single(_channel.Sent, a => a.Kind == "scrub-errors");
        Assert.Equal(AlarmService.Warning, repaired.Severity);
        Assert.Contains("repaired damaged data", repaired.Message, StringComparison.Ordinal);
        var devices = Assert.Single(_channel.Sent, a => a.Kind == "zfs-device-errors");
        Assert.Contains("/var/tmp/disk03.img (0/0/41)", devices.Message, StringComparison.Ordinal);

        Pass(TimeSpan.FromMinutes(1));
        await TickAsync();
        Assert.Equal(1, Alarms("scrub-errors"));

        _pool.Status = Status("scrub repaired 0B in 00:00:09 with 3 errors on Sat Feb 13 06:00:09 2027", 0, dataErrors: true);
        Pass(TimeSpan.FromMinutes(1));
        await TickAsync();
        Assert.Equal(AlarmService.Critical, _channel.Sent.Last(a => a.Kind == "scrub-errors").Severity);
        Assert.Equal(1, Alarms("zfs-data-errors"));
    }

    [Fact]
    public void The_scrub_status_is_read_from_zpool_status()
    {
        var clean = PoolScrubStatus.Parse(Status("scrub repaired 0B in 00:00:03 with 0 errors on Mon Feb  1 06:00:03 2027", 0));
        Assert.False(clean.HasErrors);
        Assert.Equal(new DateTimeOffset(2027, 2, 1, 6, 0, 3, TimeZoneInfo.Local.GetUtcOffset(new DateTime(2027, 2, 1, 6, 0, 3))), clean.ScrubFinishedAt);

        var repaired = PoolScrubStatus.Parse(Status("scrub repaired 4096 in 00:00:09 with 0 errors on Sat Feb  6 06:00:09 2027", 2));
        Assert.Equal(4096, repaired.ScrubRepairedBytes);
        Assert.Equal(["/var/tmp/disk03.img (0/0/2)"], repaired.DeviceErrors);

        Assert.Null(PoolScrubStatus.Parse(Status("none requested", 0)).Scan);
        Assert.True(PoolScrubStatus.Parse(Status("scrub in progress since Sat Feb  6 06:00:00 2027", 0)).ScrubRunning);
        Assert.Equal(12L * 1024 * 1024 + 512 * 1024, PoolScrubStatus.Size("12.5M"));
        Assert.Equal(0, PoolScrubStatus.Size("0B"));
    }

    [Fact]
    public async Task Someone_signing_in_on_the_vault_is_reported_once()
    {
        _logins.Sessions = [];
        await TickAsync();
        _logins.Sessions = ["root on tty1 since 2027-02-01 10:01"];
        Pass(TimeSpan.FromMinutes(1));
        await TickAsync();
        Pass(TimeSpan.FromMinutes(1));
        await TickAsync();
        var alarm = Assert.Single(_channel.Sent, a => a.Kind == "console-login");
        Assert.Contains("root on tty1", alarm.Message, StringComparison.Ordinal);

        Assert.Equal(["root on tty1 since 2027-02-01 10:01", "admin on pts/0 since 2027-02-01 10:05 from 10.20.0.99"],
            WhoLoginWatcher.Parse("root     tty1         2027-02-01 10:01\nadmin    pts/0        2027-02-01 10:05 (10.20.0.99)\n"));
    }

    [Fact]
    public async Task The_metadata_database_is_copied_to_the_pool_every_hour()
    {
        _metadata.SetSetting("probe", "first");
        await TickAsync();
        var copy = Path.Combine(_options.MetadataCopyDirectory, "vault.db");
        Assert.Equal("first", Probe(copy));

        _metadata.SetSetting("probe", "second");
        Pass(TimeSpan.FromMinutes(30));
        await TickAsync();
        Assert.Equal("first", Probe(copy));
        Pass(TimeSpan.FromMinutes(31));
        await TickAsync();
        Assert.Equal("second", Probe(copy));
        Assert.False(File.Exists(copy + ".partial"));
    }

    /// <summary>Reads the copy without a pooled connection, which would keep the file open (Windows cannot replace an open file).</summary>
    private static string? Probe(string path)
    {
        using var connection = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={path};Mode=ReadOnly;Pooling=False");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT value FROM settings WHERE name = 'probe'";
        return command.ExecuteScalar() as string;
    }

    [Fact]
    public void The_snapshot_ledger_ignores_lines_it_does_not_understand()
    {
        var entries = SnapshotLedger.Parse("hourly-20270201-1000 1801476000\n# comment\nbroken\nbad;name 1\ndaily-20270201 1801440000\n");
        Assert.Equal(["hourly-20270201-1000", "daily-20270201"], entries.Select(e => e.Name));
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1801476000), entries[0].CreatedAt);
    }

    private static string Status(string scan, int checksumErrors, bool dataErrors = false) => $"""
          pool: vaulty
         state: ONLINE
          scan: {scan}
        config:

        	NAME                     STATE     READ WRITE CKSUM
        	vaulty                   ONLINE       0     0     0
        	  raidz2-0               ONLINE       0     0     0
        	    /var/tmp/disk01.img  ONLINE       0     0     0
        	    /var/tmp/disk02.img  ONLINE       0     0     0
        	    /var/tmp/disk03.img  ONLINE       0     0 {checksumErrors,5}
        	    /var/tmp/disk04.img  ONLINE       0     0     0

        errors: {(dataErrors ? "3 data errors, use '-v' for a list" : "No known data errors")}
        """;

    // ---- the key helper as a systemd unit

    private sealed class FakeSystemctl : ICommandRunner
    {
        public List<string> Commands { get; } = [];
        public int StartExit { get; set; }
        public string MainStatus { get; set; } = "0";

        public Task<(int ExitCode, string Output, string Error)> RunAsync(string program, IReadOnlyList<string> arguments, CancellationToken cancellationToken)
        {
            Commands.Add($"{program} {string.Join(' ', arguments)}");
            return Task.FromResult(arguments[0] == "start" ? (StartExit, "", StartExit == 0 ? "" : "Job failed.") : (0, MainStatus + "\n", ""));
        }
    }

    [Fact]
    public async Task The_key_helper_runs_as_its_own_unit_and_a_refusal_is_told_from_a_failure()
    {
        var tenant = Guid.Parse("0f8fad5b-d9cb-469f-a165-70867728950e");
        var systemctl = new FakeSystemctl();
        var volumes = new SystemdKeyVolumes("vaulty-vault-keys", systemctl);
        await volumes.EnsureAsync(tenant, CancellationToken.None);
        await volumes.EnsureAsync(tenant, CancellationToken.None);
        Assert.Equal(["systemctl start vaulty-vault-keys@create-0f8fad5b-d9cb-469f-a165-70867728950e.service"], systemctl.Commands);

        systemctl.StartExit = 1;
        systemctl.MainStatus = KeyHelper.ExitRefused.ToString(System.Globalization.CultureInfo.InvariantCulture);
        await Assert.ThrowsAsync<KeyVolumeRefusedException>(() => volumes.DestroyAsync(tenant, CancellationToken.None));
        Assert.Contains("systemctl show -p ExecMainStatus --value vaulty-vault-keys@destroy-0f8fad5b-d9cb-469f-a165-70867728950e.service", systemctl.Commands);
        systemctl.MainStatus = "1";
        await Assert.ThrowsAsync<IOException>(() => volumes.ReleaseAsync(tenant, CancellationToken.None));
    }

    [Fact]
    public async Task An_existing_key_volume_that_is_not_mounted_is_mounted_again()
    {
        var tenant = Guid.Parse("0f8fad5b-d9cb-469f-a165-70867728950e");
        var zfs = new MountingZfs();
        var helper = new KeyHelper(KeyHelperConfig.Parse("parent=vaulty/keys\ndata_root=/srv/vaulty-vault/objects\nowner=vaulty-vault\n"), zfs, TimeProvider.System);
        Assert.Equal(0, await helper.RunAsync("create", tenant.ToString("D"), TextWriter.Null));
        Assert.Contains(zfs.Commands, c => c.StartsWith("zfs mount vaulty/keys/", StringComparison.Ordinal));
        zfs.Commands.Clear();
        zfs.Mounted = true;
        Assert.Equal(0, await helper.RunAsync("create", tenant.ToString("D"), TextWriter.Null));
        Assert.DoesNotContain(zfs.Commands, c => c.StartsWith("zfs mount", StringComparison.Ordinal));
    }

    private sealed class MountingZfs : ICommandRunner
    {
        public List<string> Commands { get; } = [];
        public bool Mounted { get; set; }

        public Task<(int ExitCode, string Output, string Error)> RunAsync(string program, IReadOnlyList<string> arguments, CancellationToken cancellationToken)
        {
            Commands.Add($"{program} {string.Join(' ', arguments)}");
            return Task.FromResult(arguments[0] switch
            {
                "list" => (0, arguments[^1] + "\n", ""),
                "get" => (0, (Mounted ? "yes" : "no") + "\n", ""),
                _ => (0, "", ""),
            });
        }
    }

    [Fact]
    public async Task The_service_makes_the_tenant_directory_itself_before_the_key_volume_is_created()
    {
        var tenant = Guid.Parse("0f8fad5b-d9cb-469f-a165-70867728950e");
        var volumes = new CheckingVolumes(_options.DataRoot);
        var store = new FileObjectStore(_options, _metadata, new NoSealer(), TimeProvider.System, NullLogger<FileObjectStore>.Instance, volumes);
        using var content = new MemoryStream([1, 2, 3]);
        var result = await store.PutAsync($"{ObjectKeys.TenantPrefix(tenant)}keys/data-key-1", content, null, CancellationToken.None);
        Assert.True(result.Succeeded, result.Refusal.ToString());
        Assert.True(volumes.DirectoryExistedAtEnsure);
    }

    private sealed class CheckingVolumes(string dataRoot) : IKeyVolumes
    {
        public bool DirectoryExistedAtEnsure { get; private set; }
        public bool Enabled => true;

        public Task EnsureAsync(Guid tenant, CancellationToken cancellationToken)
        {
            DirectoryExistedAtEnsure = Directory.Exists(Path.Combine(dataRoot, "tenants", tenant.ToString("D")));
            return Task.CompletedTask;
        }

        public Task ReleaseAsync(Guid tenant, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task CancelAsync(Guid tenant, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task DestroyAsync(Guid tenant, CancellationToken cancellationToken) => Task.CompletedTask;
    }
}

/// <summary>A pool whose status text and snapshots the test sets.</summary>
public sealed class WatchedPool : IPoolInspector
{
    public string? Status { get; set; }
    public HashSet<string> Snapshots { get; } = new(StringComparer.Ordinal);

    public Task<PoolInfo?> InspectAsync(CancellationToken cancellationToken) => Task.FromResult<PoolInfo?>(new PoolInfo("vaulty", "ONLINE", 1L << 40, 1L << 30, (1L << 40) - (1L << 30)));

    public Task<string?> StatusAsync(CancellationToken cancellationToken) => Task.FromResult(Status);

    public Task<IReadOnlyCollection<string>?> SnapshotsAsync(IReadOnlyList<string> datasets, CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyCollection<string>?>(Snapshots.ToHashSet(StringComparer.Ordinal));
}

public sealed class FakeLogins : ILoginWatcher
{
    public IReadOnlyList<string>? Sessions { get; set; }

    public Task<IReadOnlyList<string>?> SessionsAsync(CancellationToken cancellationToken) => Task.FromResult(Sessions);
}
