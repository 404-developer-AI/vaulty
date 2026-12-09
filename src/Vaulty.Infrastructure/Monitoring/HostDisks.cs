using System.Globalization;
using Dapper;
using Npgsql;
using Vaulty.Core.Notifications;
using Vaulty.Infrastructure.Database;
using Vaulty.Infrastructure.Notifications;
using Vaulty.Infrastructure.Retention;

namespace Vaulty.Infrastructure.Monitoring;

/// <summary>A directory on the Vaulty host that one of its disks holds.</summary>
public sealed record HostDiskPath(string Disk, string Path, string Title, string WhenFull);

/// <summary>
/// One file system of the host, measured. When the host has fewer disks than directories (a host installed before 0.2.0),
/// one file system holds several of them: <see cref="Holds"/> names them all and <see cref="Disk"/> is the first.
/// </summary>
public sealed record DiskReading(string Disk, IReadOnlyList<HostDiskPath> Holds, string MountPoint, long TotalBytes, long UsedBytes)
{
    /// <summary>The part in use for the services: what is not available to them (the root reserve of ext4 counts as used).</summary>
    public double UsedFraction => TotalBytes <= 0 ? 0 : (double)UsedBytes / TotalBytes;

    public string Title => Holds.Count == 1 ? Holds[0].Title : $"{Holds[0].Title} (also holding {string.Join(" and ", Holds.Skip(1).Select(h => h.Path))})";
}

public interface IDiskProbe
{
    IReadOnlyList<DiskReading> Read(IReadOnlyList<HostDiskPath> paths);
}

/// <summary>Measures with statvfs (DriveInfo) and finds the file system of each directory in /proc/self/mountinfo.</summary>
public sealed class SystemDiskProbe : IDiskProbe
{
    public IReadOnlyList<DiskReading> Read(IReadOnlyList<HostDiskPath> paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        var mounts = MountPoints();
        var readings = new List<DiskReading>();
        foreach (var group in paths.Where(p => Directory.Exists(p.Path)).GroupBy(p => MountOf(p.Path, mounts), StringComparer.Ordinal))
        {
            // statvfs on Linux works on any directory; Windows (development only) measures by drive.
            var path = group.First().Path;
            var drive = new DriveInfo(OperatingSystem.IsWindows() ? Path.GetPathRoot(Path.GetFullPath(path))! : path);
            var total = drive.TotalSize;
            readings.Add(new DiskReading(group.First().Disk, group.ToList(), group.Key, total, total - drive.AvailableFreeSpace));
        }
        return readings;
    }

    private static List<string> MountPoints()
    {
        const string MountInfo = "/proc/self/mountinfo";
        if (!File.Exists(MountInfo)) return ["/"];
        // Field 5 is the mount point, with spaces and other characters escaped as octal (\040).
        return File.ReadLines(MountInfo).Select(l => l.Split(' ')).Where(f => f.Length > 4)
            .Select(f => System.Text.RegularExpressions.Regex.Replace(f[4], @"\\([0-7]{3})", m => ((char)Convert.ToInt32(m.Groups[1].Value, 8)).ToString())).ToList();
    }

    /// <summary>The mount point that holds a path: the longest one that is the path or a parent of it.</summary>
    public static string MountOf(string path, IReadOnlyList<string> mounts)
    {
        ArgumentNullException.ThrowIfNull(mounts);
        var full = path.Replace('\\', '/').TrimEnd('/');
        return mounts.Where(m => m == "/" || full == m.TrimEnd('/') || full.StartsWith(m.TrimEnd('/') + "/", StringComparison.Ordinal))
            .OrderByDescending(m => m.Length).FirstOrDefault() ?? "/";
    }
}

public sealed record HostDiskOptions
{
    public IReadOnlyList<HostDiskPath> Paths { get; init; } =
    [
        new("system", "/", "system disk", "the operating system and the Vaulty services stop working"),
        new("postgresql", "/srv/vaulty-data", "PostgreSQL disk", "PostgreSQL stops, and every backup and restore stops with it"),
        new("staging", "/var/lib/vaulty/staging", "work space disk", "backups, restores and exports stop"),
    ];

    public double WarningFraction { get; init; } = 0.70;
    public double CriticalFraction { get; init; } = 0.85;

    /// <summary>The trend looks at the growth of this last period ...</summary>
    public TimeSpan TrendWindow { get; init; } = TimeSpan.FromDays(30);

    /// <summary>... and warns when, at that growth, the disk is full within this period.</summary>
    public TimeSpan TrendHorizon { get; init; } = TimeSpan.FromDays(60);

    /// <summary>A trend needs measurements over at least this long; a few hours say nothing about a month.</summary>
    public TimeSpan MinimumTrendSpan { get; init; } = TimeSpan.FromDays(7);

    public TimeSpan SampleInterval { get; init; } = TimeSpan.FromHours(1);
    public TimeSpan KeepSamples { get; init; } = TimeSpan.FromDays(90);

    /// <summary>The name of this host in the measurements; the configured host id when there is one.</summary>
    public string Host { get; init; } = Environment.MachineName;
}

public enum DiskLevel
{
    Ok,
    Warning,
    Critical,
}

public sealed record DiskAssessment(DiskReading Reading, DiskLevel Level, double? GrowthBytesPerDay, double? DaysUntilFull, bool FillsSoon)
{
    public override string ToString()
    {
        var r = Reading;
        var text = $"{r.Title} ({r.MountPoint}): {Percent(r.UsedFraction)} of {Size(r.TotalBytes)} used";
        if (Level != DiskLevel.Ok) text += $", {Level.ToString().ToLowerInvariant()}";
        if (GrowthBytesPerDay is { } growth && growth > 0)
        {
            text += $"; grows {Size((long)growth)} a day";
            if (DaysUntilFull is { } days) text += $", full in about {Math.Max(0, Math.Floor(days)).ToString("0", CultureInfo.InvariantCulture)} days";
        }
        return text;
    }

    public static string Percent(double fraction) => $"{(fraction * 100).ToString("0", CultureInfo.InvariantCulture)} %";

    public static string Size(long bytes) => bytes switch
    {
        >= 1_000_000_000_000 => $"{(bytes / 1e12).ToString("0.0#", CultureInfo.InvariantCulture)} TB",
        >= 1_000_000_000 => $"{(bytes / 1e9).ToString("0.#", CultureInfo.InvariantCulture)} GB",
        _ => $"{(bytes / 1e6).ToString("0", CultureInfo.InvariantCulture)} MB",
    };
}

/// <summary>
/// Watches the disks of the Vaulty host: a warning from 70 % and a critical alert from 85 % used, and a warning when, at the
/// growth of the last 30 days, a disk is full within 60 days. Measurements are kept per hour for the trend. Alerts go to
/// every organization on the host, for the users who manage settings, through the usual channels (portal, mail, webhook).
/// </summary>
public sealed class HostDiskMonitor(NpgsqlDataSource dataSource, IDiskProbe probe, TimeProvider clock, HostDiskOptions? options = null)
{
    public const string SpaceAlert = "host.disk";
    public const string TrendAlert = "host.disk_trend";

    public HostDiskOptions Options { get; } = options ?? new HostDiskOptions();

    public static string SpaceKind(string disk) => $"{SpaceAlert}.{disk}";
    public static string TrendKind(string disk) => $"{TrendAlert}.{disk}";

    /// <summary>Measures and assesses the disks; with <paramref name="record"/> the measurement is kept for the trend.</summary>
    public async Task<IReadOnlyList<DiskAssessment>> AssessAsync(bool record, CancellationToken cancellationToken = default)
    {
        var now = clock.GetUtcNow();
        var readings = probe.Read(Options.Paths);
        var assessments = new List<DiskAssessment>();
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        foreach (var reading in readings)
        {
            var samples = (await connection.QueryAsync<(DateTime MeasuredAt, long UsedBytes)>(new CommandDefinition(
                "SELECT measured_at, used_bytes FROM vaulty.host_disk_samples WHERE host = @host AND disk = @disk AND measured_at >= @from ORDER BY measured_at",
                new { host = Options.Host, disk = reading.Disk, from = now - Options.TrendWindow }, cancellationToken: cancellationToken)).ConfigureAwait(false))
                .Select(s => (At: new DateTimeOffset(DateTime.SpecifyKind(s.MeasuredAt, DateTimeKind.Utc)), s.UsedBytes)).ToList();
            if (record && (samples.Count == 0 || now - samples[^1].At >= Options.SampleInterval - TimeSpan.FromMinutes(5)))
            {
                await connection.ExecuteAsync(new CommandDefinition(
                    """
                    INSERT INTO vaulty.host_disk_samples (host, disk, measured_at, total_bytes, used_bytes) VALUES (@host, @disk, @now, @total, @used)
                    ON CONFLICT DO NOTHING
                    """, new { host = Options.Host, disk = reading.Disk, now, total = reading.TotalBytes, used = reading.UsedBytes },
                    cancellationToken: cancellationToken)).ConfigureAwait(false);
            }
            samples.Add((now, reading.UsedBytes));
            assessments.Add(Assess(reading, samples));
        }
        if (record)
        {
            await connection.ExecuteAsync(new CommandDefinition("DELETE FROM vaulty.host_disk_samples WHERE host = @host AND measured_at < @before",
                new { host = Options.Host, before = now - Options.KeepSamples }, cancellationToken: cancellationToken)).ConfigureAwait(false);
        }
        return assessments;
    }

    internal DiskAssessment Assess(DiskReading reading, IReadOnlyList<(DateTimeOffset At, long UsedBytes)> samples)
    {
        var level = reading.UsedFraction >= Options.CriticalFraction ? DiskLevel.Critical
            : reading.UsedFraction >= Options.WarningFraction ? DiskLevel.Warning : DiskLevel.Ok;
        if (samples.Count < 2 || samples[^1].At - samples[0].At < Options.MinimumTrendSpan) return new DiskAssessment(reading, level, null, null, false);
        // Least squares over the window: one large day does not make a trend, steady growth does.
        var origin = samples[0].At;
        var xs = samples.Select(s => (s.At - origin).TotalDays).ToList();
        var ys = samples.Select(s => (double)s.UsedBytes).ToList();
        double meanX = xs.Average(), meanY = ys.Average();
        double sxx = 0, sxy = 0;
        for (var i = 0; i < xs.Count; i++)
        {
            sxx += (xs[i] - meanX) * (xs[i] - meanX);
            sxy += (xs[i] - meanX) * (ys[i] - meanY);
        }
        var perDay = sxx <= 0 ? 0 : sxy / sxx;
        if (perDay <= 0) return new DiskAssessment(reading, level, perDay, null, false);
        var days = Math.Max(0, reading.TotalBytes - reading.UsedBytes) / perDay;
        return new DiskAssessment(reading, level, perDay, days, days <= Options.TrendHorizon.TotalDays);
    }

    /// <summary>Measures, keeps the measurement and raises or closes the alerts in every organization. Returns the assessments.</summary>
    public async Task<IReadOnlyList<DiskAssessment>> CheckAsync(CancellationToken cancellationToken = default)
    {
        var assessments = await AssessAsync(record: true, cancellationToken).ConfigureAwait(false);
        List<Guid> organizations;
        await using (var connection = await dataSource.OpenConnectionAsync(cancellationToken).ConfigureAwait(false))
        {
            organizations = (await connection.QueryAsync<Guid>(new CommandDefinition("SELECT vaulty.active_organization_ids()", cancellationToken: cancellationToken))
                .ConfigureAwait(false)).ToList();
        }
        var now = clock.GetUtcNow();
        foreach (var organization in organizations)
        {
            await using var session = await OrganizationSession.BeginAsync(dataSource, organization, cancellationToken).ConfigureAwait(false);
            foreach (var path in Options.Paths)
            {
                var assessment = assessments.FirstOrDefault(a => a.Reading.Disk == path.Disk);
                // A directory that shares another disk's file system is covered by that disk's alert.
                var space = assessment?.Level switch
                {
                    DiskLevel.Critical => ("critical", SpaceMessage(assessment, Options.CriticalFraction)),
                    DiskLevel.Warning => ("warning", SpaceMessage(assessment, Options.WarningFraction)),
                    _ => ((string, string)?)null,
                };
                await SetAsync(session, SpaceKind(path.Disk), space, assessment, now, cancellationToken).ConfigureAwait(false);
                var trend = assessment is { FillsSoon: true } ? ("warning", TrendMessage(assessment)) : ((string, string)?)null;
                await SetAsync(session, TrendKind(path.Disk), trend, assessment, now, cancellationToken).ConfigureAwait(false);
            }
            await session.CommitAsync(cancellationToken).ConfigureAwait(false);
        }
        return assessments;
    }

    /// <summary>
    /// One open alert per kind, at the current severity: a change of severity closes the old one and raises a new one (and
    /// mails it); the same severity keeps the alert and brings its numbers up to date.
    /// </summary>
    private static async Task SetAsync(OrganizationSession session, string kind, (string Severity, string Message)? alert, DiskAssessment? assessment, DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        await session.Connection.ExecuteAsync(new CommandDefinition(
            "UPDATE vaulty.alerts SET resolved_at = @now WHERE kind = @kind AND tenant_id IS NULL AND resolved_at IS NULL AND severity IS DISTINCT FROM @severity",
            new { now, kind, severity = alert?.Severity }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
        if (alert is not { } a || assessment is null) return;
        var r = assessment.Reading;
        var details = new
        {
            disk = r.Disk, mount_point = r.MountPoint, total_bytes = r.TotalBytes, used_bytes = r.UsedBytes, used_percent = Math.Round(r.UsedFraction * 100, 1),
            growth_bytes_per_day = assessment.GrowthBytesPerDay is { } g ? Math.Round(g) : (double?)null,
            days_until_full = assessment.DaysUntilFull is { } d ? Math.Round(d, 1) : (double?)null,
        };
        if (await Alerts.RaiseAsync(session, null, null, kind, a.Severity, a.Message, details, cancellationToken, publishEvent: false).ConfigureAwait(false))
        {
            // Webhooks subscribe to one event for every disk; the alert kind names the disk, the event carries it in its details.
            await NotificationEvents.PublishAsync(session, NotificationKinds.HostDisk, null, null, new { severity = a.Severity, message = a.Message, kind, details },
                cancellationToken).ConfigureAwait(false);
        }
        else
        {
            // Already open at this severity: the portal shows the current numbers, without a new mail.
            await session.Connection.ExecuteAsync(new CommandDefinition(
                "UPDATE vaulty.alerts SET message = @message, details = @details::jsonb WHERE kind = @kind AND tenant_id IS NULL AND resolved_at IS NULL",
                new { kind, message = a.Message, details = System.Text.Json.JsonSerializer.Serialize(details) }, session.Transaction, cancellationToken: cancellationToken))
                .ConfigureAwait(false);
        }
    }

    private static string SpaceMessage(DiskAssessment a, double threshold)
    {
        var r = a.Reading;
        return $"The {r.Title} of the Vaulty host ({r.MountPoint}) is {DiskAssessment.Percent(r.UsedFraction)} full: {DiskAssessment.Size(r.UsedBytes)} of " +
               $"{DiskAssessment.Size(r.TotalBytes)}, above the threshold of {DiskAssessment.Percent(threshold)}. Enlarge the disk: when it is full, {r.Holds[0].WhenFull}.";
    }

    private static string TrendMessage(DiskAssessment a)
    {
        var r = a.Reading;
        return $"At the growth of the last 30 days ({DiskAssessment.Size((long)(a.GrowthBytesPerDay ?? 0))} a day), the {r.Title} of the Vaulty host ({r.MountPoint}) " +
               $"is full in about {Math.Max(0, Math.Floor(a.DaysUntilFull ?? 0)).ToString("0", CultureInfo.InvariantCulture)} days. Plan to enlarge it; when it is full, {r.Holds[0].WhenFull}.";
    }
}
