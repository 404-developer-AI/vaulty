using Dapper;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Npgsql;
using Vaulty.Core.Notifications;
using Vaulty.Core.Security;
using Vaulty.Infrastructure.Access;
using Vaulty.Infrastructure.Database;
using Vaulty.Infrastructure.Monitoring;
using Vaulty.Infrastructure.Notifications;
using Vaulty.Infrastructure.Platform;
using Vaulty.Infrastructure.Reporting;
using Vaulty.Infrastructure.Storage;
using Vaulty.Infrastructure.Web;
using Vaulty.Integration.Tests.Database;
using Vaulty.Integration.Tests.Notifications;

namespace Vaulty.Integration.Tests.Monitoring;

/// <summary>Disks whose use the test sets; each disk is its own file system unless <see cref="OneDisk"/>.</summary>
internal sealed class FakeDiskProbe : IDiskProbe
{
    public Dictionary<string, (long Total, long Used)> Disks { get; } = new(StringComparer.Ordinal)
    {
        ["system"] = (64_000_000_000, 20_000_000_000),
        ["postgresql"] = (256_000_000_000, 50_000_000_000),
        ["staging"] = (128_000_000_000, 5_000_000_000),
    };

    public bool OneDisk { get; set; }

    public IReadOnlyList<DiskReading> Read(IReadOnlyList<HostDiskPath> paths)
    {
        if (OneDisk) return [new DiskReading(paths[0].Disk, paths, "/", Disks["system"].Total, Disks["system"].Used)];
        return paths.Select(p => new DiskReading(p.Disk, [p], p.Path, Disks[p.Disk].Total, Disks[p.Disk].Used)).ToList();
    }

    public void Use(string disk, double fraction) => Disks[disk] = (Disks[disk].Total, (long)(Disks[disk].Total * fraction));
}

public sealed class HostDiskTests(PostgresDatabase db) : IClassFixture<PostgresDatabase>
{
    private static NotificationDispatcher Dispatcher(NpgsqlDataSource worker, TimeProvider clock, IMailSender mail) =>
        new(worker, new WebhookSender(clock, new WebhookOptions { AllowPrivateTargets = true }), mail, new MemorySecretStore(), new PlatformSettings(worker),
            new VaultyHostOptions { PublicHost = "vaulty.example.com" }, new DashboardService(worker, clock), clock, NullLogger<NotificationDispatcher>.Instance);

    private async Task<(NotificationSeed Seed, NpgsqlDataSource Worker, NpgsqlDataSource Api)> SeedAsync()
    {
        // Host alerts go to every organization; each test here has its own, alone on the host.
        await using (var owner = new NpgsqlConnection(db.Migrator)) await owner.ExecuteAsync("UPDATE vaulty.organizations SET deleted_at = now() WHERE deleted_at IS NULL");
        var seed = new NotificationSeed();
        await seed.SeedAsync(db, DateTimeOffset.UtcNow.AddDays(30));
        var api = VaultyDataSource.Create(db.Api);
        await new PlatformSettings(api).SetAsync(SmtpSettings.SettingKey, new SmtpSettings("smtp.example.com", 587, "starttls", null, "vaulty@example.com", "Vaulty"), "test");
        return (seed, VaultyDataSource.Create(db.Worker), api);
    }

    private static async Task<List<(string Kind, string Severity, string Message, bool Open)>> AlertsAsync(NpgsqlDataSource worker, Guid org)
    {
        await using var session = await OrganizationSession.BeginAsync(worker, org);
        return (await session.Connection.QueryAsync<(string, string, string, bool)>(
            "SELECT kind, severity, message, resolved_at IS NULL FROM vaulty.alerts WHERE kind LIKE 'host.disk%' ORDER BY created_at", transaction: session.Transaction)).ToList();
    }

    [PostgresFact]
    public async Task A_disk_over_its_threshold_is_in_the_portal_and_in_the_mail_within_15_minutes_and_its_alert_follows_the_disk()
    {
        var (seed, worker, api) = await SeedAsync();
        await using var _ = worker;
        await using var __ = api;
        var start = new DateTimeOffset(2026, 12, 9, 10, 0, 0, TimeSpan.Zero);
        var clock = new FakeTimeProvider(start);
        var probe = new FakeDiskProbe();
        var monitor = new HostDiskMonitor(worker, probe, clock, new HostDiskOptions { Host = $"host-{Guid.NewGuid():N}" });
        var mail = new RecordingMailSender();
        var dispatcher = Dispatcher(worker, clock, mail);

        // Every minute the notification sweep, every five minutes the disk watch (their cron schedules). The PostgreSQL disk
        // crosses 85 % in minute 1, just after a disk check: the worst moment.
        Assert.Equal("*/5 * * * *", Vaulty.Workflows.Notifications.HostDiskWatchWorkflow.Cron);
        Assert.Equal("* * * * *", Vaulty.Workflows.Notifications.NotificationSweepWorkflow.Cron);
        TimeSpan? mailed = null;
        for (var minute = 0; minute <= 16 && mailed is null; minute++)
        {
            clock.SetUtcNow(start.AddMinutes(minute));
            if (minute == 1) probe.Use("postgresql", 0.87);
            if (minute % 5 == 0) await monitor.CheckAsync();
            await dispatcher.FanOutEventsAsync();
            await dispatcher.MailAlertsAsync();
            if (mail.Sent.Any(m => m.Text.Contains("PostgreSQL disk of the Vaulty host", StringComparison.Ordinal))) mailed = TimeSpan.FromMinutes(minute - 1);
        }
        Assert.NotNull(mailed);
        Assert.True(mailed <= TimeSpan.FromMinutes(15), $"mailed {mailed} after the disk crossed its threshold");

        var message = Assert.Single(mail.Sent);
        Assert.Equal($"ops-{seed.User:N}@example.com", message.To);
        Assert.Contains("The PostgreSQL disk of the Vaulty host (/srv/vaulty-data) is 87 % full: 222.7 GB of 256 GB, above the threshold of 85 %. Enlarge the disk", message.Text,
            StringComparison.Ordinal);
        // In the portal: the dashboard shows it to whoever manages settings.
        var critical = Assert.Single(await AlertsAsync(worker, seed.Org), a => a.Open);
        Assert.Equal((HostDiskMonitor.SpaceKind("postgresql"), "critical"), (critical.Kind, critical.Severity));
        AccessScope scope;
        await using (var session = await OrganizationSession.BeginAsync(api, seed.Org)) scope = await AccessService.ScopeAsync(session, seed.User);
        var admin = new UserAccess(seed.User, seed.Org, true, new HashSet<string>(StringComparer.Ordinal) { Permissions.CustomersView, Permissions.SettingsManage }, scope);
        var dashboard = await new DashboardService(api, clock).LoadAsync(admin);
        Assert.Contains(dashboard.OpenAlerts, a => a.Kind == HostDiskMonitor.SpaceKind("postgresql") && a.Severity == "critical");
        // One event for webhooks, of the kind they subscribe to.
        await using (var owner = new NpgsqlConnection(db.Migrator))
        {
            Assert.Equal(1, await owner.ExecuteScalarAsync<long>("SELECT count(*) FROM vaulty.notification_events WHERE organization_id = @org AND kind = @kind",
                new { org = seed.Org, kind = NotificationKinds.HostDisk }));
        }

        // Still full at the next checks: no second alert, no second mail.
        for (var i = 0; i < 3; i++)
        {
            clock.Advance(TimeSpan.FromMinutes(5));
            await monitor.CheckAsync();
            await dispatcher.MailAlertsAsync();
        }
        Assert.Single(mail.Sent);

        // Cleaned up to 75 %: the critical alert closes and a warning takes its place (and is mailed); at 50 % all is closed.
        probe.Use("postgresql", 0.75);
        clock.Advance(TimeSpan.FromMinutes(5));
        await monitor.CheckAsync();
        await dispatcher.MailAlertsAsync();
        var open = Assert.Single(await AlertsAsync(worker, seed.Org), a => a.Open);
        Assert.Equal("warning", open.Severity);
        Assert.Contains("above the threshold of 70 %", open.Message, StringComparison.Ordinal);
        Assert.Equal(2, mail.Sent.Count);
        probe.Use("postgresql", 0.50);
        clock.Advance(TimeSpan.FromMinutes(5));
        await monitor.CheckAsync();
        Assert.DoesNotContain(await AlertsAsync(worker, seed.Org), a => a.Open);
    }

    [PostgresFact]
    public async Task Steady_growth_that_fills_a_disk_within_60_days_raises_the_trend_alert_and_slow_growth_does_not()
    {
        var (seed, worker, api) = await SeedAsync();
        await using var _ = worker;
        await using var __ = api;
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 10, 1, 3, 0, 0, TimeSpan.Zero));
        var probe = new FakeDiskProbe();
        var monitor = new HostDiskMonitor(worker, probe, clock, new HostDiskOptions { Host = $"host-{Guid.NewGuid():N}" });

        // The work space grows 1.5 GB a day from 30 GB: after 30 days 75 GB of 128 GB (59 %, below every threshold),
        // full in about 35 days. The PostgreSQL disk grows 0.4 GB a day: full in more than a year.
        var staging = 30_000_000_000L;
        var postgres = 100_000_000_000L;
        DiskAssessment? afterAWeek = null;
        for (var day = 0; day <= 30; day++)
        {
            // Four checks a day, as a stand-in for the 288 the schedule makes; samples are kept at most one an hour.
            for (var check = 0; check < 4; check++)
            {
                var at = day + check / 4.0;
                probe.Disks["staging"] = (128_000_000_000, staging + (long)(1_500_000_000 * at));
                probe.Disks["postgresql"] = (256_000_000_000, postgres + (long)(400_000_000 * at));
                var assessments = await monitor.CheckAsync();
                if (day == 3 && check == 0)
                {
                    // Three days of growth are not yet a trend.
                    Assert.DoesNotContain(assessments, a => a.FillsSoon);
                    Assert.DoesNotContain(await AlertsAsync(worker, seed.Org), a => a.Open);
                }
                if (day == 7 && check == 0) afterAWeek = assessments.Single(a => a.Reading.Disk == "staging");
                clock.Advance(TimeSpan.FromHours(6));
            }
        }
        Assert.True(afterAWeek!.FillsSoon, afterAWeek.ToString());

        var result = await monitor.AssessAsync(record: false);
        var work = result.Single(a => a.Reading.Disk == "staging");
        Assert.Equal(DiskLevel.Ok, work.Level);
        Assert.True(work.FillsSoon);
        Assert.InRange(work.GrowthBytesPerDay!.Value, 1_450_000_000, 1_550_000_000);
        Assert.InRange(work.DaysUntilFull!.Value, 30, 40);
        Assert.False(result.Single(a => a.Reading.Disk == "postgresql").FillsSoon);

        var trend = Assert.Single(await AlertsAsync(worker, seed.Org), a => a.Open);
        Assert.Equal((HostDiskMonitor.TrendKind("staging"), "warning"), (trend.Kind, trend.Severity));
        Assert.True(System.Text.RegularExpressions.Regex.IsMatch(trend.Message, @"^At the growth of the last 30 days \(1\.5 GB a day\), the work space disk of the Vaulty host \(/var/lib/vaulty/staging\) is full in about 3\d days\. Plan to enlarge it"),
            trend.Message);
        await using (var owner = new NpgsqlConnection(db.Migrator))
        {
            // At most one measurement an hour per disk: four a day here, and nothing older than 90 days is kept.
            Assert.Equal(31 * 4, await owner.ExecuteScalarAsync<long>("SELECT count(*) FROM vaulty.host_disk_samples WHERE host = @host AND disk = 'staging'",
                new { host = monitor.Options.Host }));
        }

        // The growth stops: once the last 30 days are flat, the trend alert closes.
        for (var day = 0; day <= 31; day++)
        {
            clock.Advance(TimeSpan.FromDays(1));
            await monitor.CheckAsync();
        }
        Assert.DoesNotContain(await AlertsAsync(worker, seed.Org), a => a.Open);
    }

    [PostgresFact]
    public async Task On_a_host_with_one_disk_the_system_disk_alert_covers_the_database_and_the_work_space()
    {
        var (seed, worker, api) = await SeedAsync();
        await using var _ = worker;
        await using var __ = api;
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var probe = new FakeDiskProbe { OneDisk = true };
        probe.Use("system", 0.72);
        var assessments = await new HostDiskMonitor(worker, probe, clock, new HostDiskOptions { Host = $"host-{Guid.NewGuid():N}" }).CheckAsync();
        Assert.Equal("system disk (also holding /srv/vaulty-data and /var/lib/vaulty/staging) (/): 72 % of 64 GB used, warning", Assert.Single(assessments).ToString());
        var alert = Assert.Single(await AlertsAsync(worker, seed.Org));
        Assert.Equal((HostDiskMonitor.SpaceKind("system"), "warning"), (alert.Kind, alert.Severity));
    }

    [Fact]
    public void A_directory_belongs_to_the_deepest_mount_point_above_it_and_the_real_probe_measures_it()
    {
        string[] mounts = ["/", "/boot", "/srv/vaulty-data", "/var/lib/vaulty/staging"];
        Assert.Equal("/srv/vaulty-data", SystemDiskProbe.MountOf("/srv/vaulty-data", mounts));
        Assert.Equal("/srv/vaulty-data", SystemDiskProbe.MountOf("/srv/vaulty-data/postgresql/17/main", mounts));
        Assert.Equal("/", SystemDiskProbe.MountOf("/srv/vaulty-database", mounts));
        Assert.Equal("/", SystemDiskProbe.MountOf("/", mounts));
        Assert.Equal("/", SystemDiskProbe.MountOf("/var/lib/vaulty", mounts));

        var here = Path.GetTempPath();
        var reading = Assert.Single(new SystemDiskProbe().Read([new HostDiskPath("system", here, "system disk", "-"), new HostDiskPath("staging", here, "work space disk", "-")]));
        Assert.Equal(2, reading.Holds.Count);
        Assert.True(reading.TotalBytes > 0 && reading.UsedBytes > 0 && reading.UsedBytes <= reading.TotalBytes);
    }
}
