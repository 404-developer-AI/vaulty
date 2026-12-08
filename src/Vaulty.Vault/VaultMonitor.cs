using System.Globalization;

namespace Vaulty.Vault;

/// <summary>
/// The vault's own watch, every minute: checks the clock, asks time servers every hour (and at start after a gap),
/// applies releases whose waiting period has ended, watches disk use, sends a daily status ("all is well" or what needs
/// attention) with a reminder per pending release, and sends queued alarms.
/// </summary>
public sealed class VaultMonitor(
    TrustedClock clock, ReleaseService releases, AlarmService alarms, MetadataStore metadata, ITimeServerClient timeServers,
    VaultOptions options, IPoolInspector pools, ILogger<VaultMonitor> logger) : BackgroundService
{
    public const int MinimumAgreeingTimeServers = 3;
    private static readonly TimeSpan TimeServerInterval = TimeSpan.FromHours(1);
    private static readonly int[] DiskLevels = [90, 85, 80];
    private const string DailySetting = "monitor.last_daily_ms";
    private const string DiskLevelSetting = "monitor.disk_level";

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
                alarms.Raise(AlarmService.Warning, "no-alarm-channel", "No alarm channel is configured: the vault cannot warn anyone.", alarm: false);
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
        CheckDisk();
        await CheckPoolAsync(cancellationToken).ConfigureAwait(false);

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
        var drive = new DriveInfo(Path.GetFullPath(options.DataRoot));
        return drive.TotalSize == 0 ? 0 : (int)(100 - drive.AvailableFreeSpace * 100 / drive.TotalSize);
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
            alarms.Raise(level >= 90 ? AlarmService.Critical : AlarmService.Warning, "disk-usage", $"The object storage is {used}% full.");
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

    private void DailyStatus()
    {
        releases.Remind();
        var pending = metadata.ListReleases(pendingOnly: true).Count;
        var (objects, bytes, unsealed) = metadata.Totals();
        var problems = new List<string>();
        if (clock.Suspicion is { } suspicion) problems.Add($"the clock is not trusted ({suspicion})");
        if (pending > 0) problems.Add($"{pending} release(s) pending");
        if (unsealed > 0) problems.Add($"{unsealed} object(s) without the immutable flag");
        if (_poolHealth is { } health && health != "ONLINE") problems.Add($"the storage pool is {health}");
        var used = DiskUsedPercent();
        if (used >= DiskLevels[^1]) problems.Add($"storage {used}% full");
        var summary = $"{objects} objects, {bytes / (1024.0 * 1024 * 1024):0.0} GiB, storage {used}% full.";
        if (problems.Count == 0) alarms.Raise(AlarmService.Info, "daily-all-is-well", $"All is well. {summary}");
        else alarms.Raise(AlarmService.Warning, "daily-attention", $"Needs attention: {string.Join("; ", problems)}. {summary}");
    }
}
