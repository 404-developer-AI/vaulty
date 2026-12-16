using Vaulty.Core.Text;
using System.Globalization;

namespace Vaulty.Vault;

/// <summary>
/// The vault's own watch, every minute: checks the clock, asks time servers every hour (and at start after a gap),
/// applies releases whose waiting period has ended, watches disk use, the pool, its scrubs and its snapshots, notices
/// sign-ins on the vault, copies the metadata database to the pool every hour, sends a daily status ("all is well" or
/// what needs attention) with a reminder per pending release, and sends queued alarms.
/// </summary>
public sealed class VaultMonitor(
    TrustedClock clock, ReleaseService releases, AlarmService alarms, MetadataStore metadata, ITimeServerClient timeServers,
    VaultOptions options, IPoolInspector pools, ILogger<VaultMonitor> logger, ILoginWatcher? logins = null, IDiskSpace? disk = null,
    AlarmChannelService? alarmChannels = null) : BackgroundService
{
    public const int MinimumAgreeingTimeServers = 3;
    private static readonly TimeSpan TimeServerInterval = TimeSpan.FromHours(1);
    private static readonly int[] DiskLevels = [90, 85, 80];
    private const string DailySetting = "monitor.last_daily_ms";
    private const string DiskLevelSetting = "monitor.disk_level";
    private const string LoginSetting = "monitor.sessions";
    private const string MissingSnapshotSetting = "monitor.snapshots_missing";
    private const string ScrubSetting = "monitor.scrub_reported";
    private const string DeviceErrorSetting = "monitor.device_errors";

    /// <summary>The snapshot schedule runs every hour; this long without a new snapshot means it stopped.</summary>
    public static readonly TimeSpan SnapshotStaleAfter = TimeSpan.FromHours(3);
    private static readonly TimeSpan MetadataCopyInterval = TimeSpan.FromHours(1);

    private DateTimeOffset? _lastMetadataCopy;
    private PoolScrubStatus? _scrub;
    private int _missingSnapshots;

    private DateTimeOffset? _lastTimeServerCheck;
    private string? _poolHealth;
    private bool _startReported;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await TickAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "The vault monitor failed; it runs again at the next interval");
            }
            await Task.Delay(options.MonitorInterval, stoppingToken).ConfigureAwait(false);
        }
    }

    public async Task TickAsync(CancellationToken cancellationToken)
    {
        if (!_startReported)
        {
            _startReported = true;
            if (clock.StartupFinding is { } startup) alarms.Raise(AlarmService.Critical, startup.Kind, startup.Message);
            if (!alarms.HasChannel)
            {
                alarms.Raise(AlarmService.Warning, "no-alarm-channel",
                    "No alarm channel is configured: the vault cannot warn anyone. Add one in Vaulty under Settings > Storage.", alarm: false);
            }
        }

        if (clock.Check() is { } finding)
        {
            alarms.Raise(finding.Kind.EndsWith("confirmed", StringComparison.Ordinal) ? AlarmService.Warning : AlarmService.Critical, finding.Kind, finding.Message);
        }

        var now = clock.GetUtcNow();
        if (_lastTimeServerCheck is null || now - _lastTimeServerCheck >= TimeServerInterval)
        {
            _lastTimeServerCheck = now;
            await CheckTimeServersAsync(cancellationToken).ConfigureAwait(false);
        }

        releases.ApplyDue(clock);
        alarmChannels?.ApplyDue(clock);
        CheckDisk();
        await CheckPoolAsync(cancellationToken).ConfigureAwait(false);
        await CheckScrubAsync(cancellationToken).ConfigureAwait(false);
        await CheckSnapshotsAsync(now, cancellationToken).ConfigureAwait(false);
        await CheckLoginsAsync(cancellationToken).ConfigureAwait(false);
        CopyMetadata(now);

        var lastDaily = metadata.GetSetting(DailySetting) is { } d
            ? DateTimeOffset.FromUnixTimeMilliseconds(long.Parse(d, CultureInfo.InvariantCulture))
            : (DateTimeOffset?)null;
        if (lastDaily is null || now - lastDaily >= TimeSpan.FromDays(1))
        {
            metadata.SetSetting(DailySetting, now.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture));
            DailyStatus();
        }

        await alarms.SendPendingAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task CheckTimeServersAsync(CancellationToken cancellationToken)
    {
        if (options.TimeServers.Length == 0) return;
        var check = await TimeServers.CheckAsync(timeServers, options.TimeServers, clock.SystemNow, cancellationToken).ConfigureAwait(false);
        if (check.Confirms(MinimumAgreeingTimeServers))
        {
            if (clock.AcceptGapConfirmedByTimeServers(check.Agreeing) is { } confirmed)
            {
                alarms.Raise(AlarmService.Warning, confirmed.Kind, confirmed.Message);
            }
            return;
        }
        if (check.Agreeing < MinimumAgreeingTimeServers)
        {
            alarms.RaiseThrottled(AlarmService.Warning, "time-servers-unavailable",
                $"Only {check.Agreeing} of {options.TimeServers.Length} time servers answered and agreed; the vault keeps its own count.");
        }
        else
        {
            alarms.RaiseThrottled(AlarmService.Critical, "time-servers-disagree",
                $"{check.Agreeing} time servers agree on a time {TrustedClock.Describe(check.Offset!.Value.Duration())} away from the system clock.");
        }
    }

    private int DiskUsedPercent()
    {
        var (free, total) = (disk ?? new DriveDiskSpace(options)).Measure();
        return total == 0 ? 0 : (int)(100 - free * 100 / total);
    }

    private void CheckDisk()
    {
        var used = DiskUsedPercent();
        var level = DiskLevels.FirstOrDefault(l => used >= l);
        var previous = int.TryParse(metadata.GetSetting(DiskLevelSetting), CultureInfo.InvariantCulture, out var p) ? p : 0;
        if (level == previous) return;
        metadata.SetSetting(DiskLevelSetting, level.ToString(CultureInfo.InvariantCulture));
        if (level > previous)
        {
            alarms.Raise(level >= 90 ? AlarmService.Critical : AlarmService.Warning, "disk-usage", $"The object storage is {Units.Percent(used)} full.");
        }
    }

    /// <summary>A pool that is not ONLINE (degraded, faulted, unavailable) is an alarm; once per hour while it lasts.</summary>
    private async Task CheckPoolAsync(CancellationToken cancellationToken)
    {
        var pool = await pools.InspectAsync(cancellationToken).ConfigureAwait(false);
        _poolHealth = pool?.Health;
        if (pool is not null && pool.Health != "ONLINE")
        {
            alarms.RaiseThrottled(AlarmService.Critical, "pool-health", $"The storage pool {pool.Name} is {pool.Health}.");
        }
    }

    /// <summary>
    /// The last scrub and the devices' error counters. Damage a scrub repaired from parity is a warning (a disk is going);
    /// errors it could not repair, permanent data errors and new device errors are alarms too. Each scrub is reported once.
    /// </summary>
    private async Task CheckScrubAsync(CancellationToken cancellationToken)
    {
        var text = await pools.StatusAsync(cancellationToken).ConfigureAwait(false);
        if (text is null) return;
        var status = PoolScrubStatus.Parse(text);
        _scrub = status;
        if (status.Scan is { } scan && !status.ScrubRunning && (status.ScrubErrors > 0 || status.ScrubRepairedBytes > 0)
            && metadata.GetSetting(ScrubSetting) != scan)
        {
            metadata.SetSetting(ScrubSetting, scan);
            alarms.Raise(status.ScrubErrors > 0 ? AlarmService.Critical : AlarmService.Warning, "scrub-errors",
                status.ScrubErrors > 0
                    ? $"The scrub of the storage pool found {Units.Count(status.ScrubErrors, "error")} it could not repair ({scan}). Run zpool status -v on the console."
                    : $"The scrub of the storage pool repaired damaged data from parity ({scan}). A disk may be failing: check zpool status on the console.");
        }
        var devices = string.Join(", ", status.DeviceErrors);
        if (devices != (metadata.GetSetting(DeviceErrorSetting) ?? ""))
        {
            metadata.SetSetting(DeviceErrorSetting, devices);
            if (devices.Length > 0)
            {
                alarms.Raise(AlarmService.Warning, "zfs-device-errors", $"Disks of the storage pool report errors (read/write/checksum): {devices}.");
            }
        }
        if (status.DataErrors)
        {
            alarms.RaiseThrottled(AlarmService.Critical, "zfs-data-errors", "The storage pool reports permanent data errors. Run zpool status -v on the console.");
        }
    }

    /// <summary>
    /// Every snapshot the schedule made and has not pruned must still exist on each of the pool's datasets: one that is
    /// gone was deleted by someone else. ZFS has no lock on snapshots, so this alarm is the protection. A schedule that
    /// stopped making snapshots is an alarm as well.
    /// </summary>
    private async Task CheckSnapshotsAsync(DateTimeOffset now, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(options.SnapshotLedger) || options.SnapshotDatasets.Length == 0) return;
        if (!File.Exists(options.SnapshotLedger))
        {
            alarms.RaiseThrottled(AlarmService.Warning, "zfs-snapshots-stale", "The vault has no list of its ZFS snapshots: the snapshot schedule never ran.");
            return;
        }
        var ledger = SnapshotLedger.Parse(await File.ReadAllTextAsync(options.SnapshotLedger, cancellationToken).ConfigureAwait(false));
        if (ledger.Count == 0) return;
        var existing = await pools.SnapshotsAsync(options.SnapshotDatasets, cancellationToken).ConfigureAwait(false);
        if (existing is null) return;
        var missing = ledger.SelectMany(entry => options.SnapshotDatasets.Select(dataset => $"{dataset}@{entry.Name}"))
            .Where(name => !existing.Contains(name)).ToList();
        var reported = (metadata.GetSetting(MissingSnapshotSetting) ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.Ordinal);
        var fresh = missing.Where(name => !reported.Contains(name)).ToList();
        if (fresh.Count > 0)
        {
            alarms.Raise(AlarmService.Critical, "zfs-snapshot-deleted",
                $"{Units.Count(fresh.Count, "ZFS snapshot")} of the vault {(fresh.Count == 1 ? "was" : "were")} deleted outside its own schedule: {string.Join(", ", fresh.Take(10))}{(fresh.Count > 10 ? ", ..." : "")}. " +
                "Only someone with root on the vault can do this; check who signed in on the console.");
        }
        if (fresh.Count > 0 || missing.Count != reported.Count)
        {
            metadata.SetSetting(MissingSnapshotSetting, string.Join('\n', missing));
        }
        _missingSnapshots = missing.Count;
        var newest = ledger.Max(entry => entry.CreatedAt);
        if (now - newest > SnapshotStaleAfter)
        {
            alarms.RaiseThrottled(AlarmService.Warning, "zfs-snapshots-stale",
                $"The newest ZFS snapshot of the vault is from {newest:u}: the snapshot schedule has stopped (check vaulty-vault-snapshot.timer).");
        }
    }

    /// <summary>A new session on the vault (the console, or any other sign-in) is reported: the vault is managed at its console only.</summary>
    private async Task CheckLoginsAsync(CancellationToken cancellationToken)
    {
        if (logins is null) return;
        var sessions = await logins.SessionsAsync(cancellationToken).ConfigureAwait(false);
        if (sessions is null) return;
        var known = (metadata.GetSetting(LoginSetting) ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.Ordinal);
        var current = sessions.ToHashSet(StringComparer.Ordinal);
        foreach (var session in current.Where(s => !known.Contains(s)).Order(StringComparer.Ordinal))
        {
            alarms.Raise(AlarmService.Warning, "console-login", $"Someone signed in on the vault: {session}.");
        }
        if (!current.SetEquals(known)) metadata.SetSetting(LoginSetting, string.Join('\n', current.Order(StringComparer.Ordinal)));
    }

    /// <summary>Every hour a consistent copy of the metadata database goes to the pool, so the pool's snapshots hold it too.</summary>
    private void CopyMetadata(DateTimeOffset now)
    {
        if (string.IsNullOrEmpty(options.MetadataCopyDirectory)) return;
        if (_lastMetadataCopy is { } last && now - last < MetadataCopyInterval) return;
        _lastMetadataCopy = now;
        try
        {
            metadata.CopyTo(Path.Combine(options.MetadataCopyDirectory, "vault.db"));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
        {
            alarms.RaiseThrottled(AlarmService.Warning, "metadata-copy", $"The metadata database could not be copied to the pool: {ex.Message}");
        }
    }

    private void DailyStatus()
    {
        releases.Remind();
        var removals = alarmChannels?.Remind().Count ?? 0;
        var pending = metadata.ListReleases(pendingOnly: true).Count;
        var (objects, bytes, unsealed) = metadata.Totals();
        var problems = new List<string>();
        if (clock.Suspicion is { } suspicion) problems.Add($"the clock is not trusted ({suspicion})");
        if (pending > 0) problems.Add($"{Units.Count(pending, "release")} pending");
        if (removals > 0) problems.Add($"{Units.Count(removals, "alarm channel")} about to be removed");
        if (!alarms.HasChannel) problems.Add("no alarm channel: add one in Vaulty under Settings > Storage");
        if (unsealed > 0) problems.Add($"{Units.Count(unsealed, "object")} without the immutable flag");
        if (_poolHealth is { } health && health != "ONLINE") problems.Add($"the storage pool is {health}");
        if (_scrub is { HasErrors: true }) problems.Add("the storage pool reports errors (see zpool status)");
        if (_missingSnapshots > 0) problems.Add($"{Units.Count(_missingSnapshots, "ZFS snapshot")} deleted outside the schedule");
        var used = DiskUsedPercent();
        if (used >= DiskLevels[^1]) problems.Add($"storage {Units.Percent(used)} full");
        var summary = $"{Units.Count(objects, "object")}, {Units.Size(bytes)}, storage {Units.Percent(used)} full.";
        if (problems.Count == 0) alarms.Raise(AlarmService.Info, "daily-all-is-well", $"All is well. {summary}");
        else alarms.Raise(AlarmService.Warning, "daily-attention", $"Needs attention: {string.Join("; ", problems)}. {summary}");
    }
}
