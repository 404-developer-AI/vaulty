using Microsoft.Extensions.Logging.Abstractions;

namespace Vaulty.Vault.Tests;

/// <summary>Releases with a waiting period, legal holds, the trusted clock and the vault's own alarms.</summary>
public sealed class ReleaseTests : IDisposable
{
    private static readonly Guid Tenant = Guid.Parse("11111111-2222-3333-4444-555555555555");
    private static readonly DateTimeOffset Start = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private readonly TempVaultDirs _dirs = new();
    private readonly ManualClock _wall = new(Start);
    private readonly FakeMonotonicClock _monotonic = new();
    private readonly FakeTimeServers _timeServers = new();
    private readonly RecordingAlarmChannel _channel = new();
    private readonly MetadataStore _metadata;
    private TrustedClock _clock;
    private AlarmService _alarms;
    private ReleaseService _releases;
    private VaultMonitor _monitor;
    private FileObjectStore _store;
    private LockService _locks;

    public ReleaseTests()
    {
        _metadata = new MetadataStore(_dirs.Options().MetadataPath);
        (_clock, _alarms, _releases, _monitor, _store, _locks) = Wire();
    }

    /// <summary>Builds the services as at a (re)start of the vault, over the same database and files.</summary>
    private FakePool Pool { get; } = new();

    private (TrustedClock, AlarmService, ReleaseService, VaultMonitor, FileObjectStore, LockService) Wire()
    {
        var options = _dirs.Options();
        options.TimeServers = ["a", "b", "c", "d"];
        var clock = new TrustedClock(_wall, _monotonic, _metadata);
        var alarms = new AlarmService(_metadata, clock, [_channel], options, NullLogger<AlarmService>.Instance);
        var releases = new ReleaseService(_metadata, clock, alarms);
        var monitor = new VaultMonitor(clock, releases, alarms, _metadata, _timeServers, options, Pool, NullLogger<VaultMonitor>.Instance);
        var store = new FileObjectStore(options, _metadata, new NoSealer(), clock, NullLogger<FileObjectStore>.Instance);
        return (clock, alarms, releases, monitor, store, new LockService(_metadata, clock));
    }

    private void Restart() => (_clock, _alarms, _releases, _monitor, _store, _locks) = Wire();

    public void Dispose() => _dirs.Dispose();

    /// <summary>Real time passes: the system clock and the monotonic count move together.</summary>
    private void Pass(TimeSpan span)
    {
        _wall.Advance(span);
        _monotonic.Elapsed += span;
    }

    private Task TickAsync() => _monitor.TickAsync(CancellationToken.None);

    private static string Pack(string name, Guid? tenant = null) => $"{ObjectKeys.TenantPrefix(tenant ?? Tenant)}packs/00/{name}.pack";

    private async Task<string> StoreAsync(string key)
    {
        Assert.True((await _store.PutAsync(key, new MemoryStream([1]), null, CancellationToken.None)).Succeeded);
        return key;
    }

    private void Claim(Guid protectedObject, TimeSpan retention, params string[] keys) =>
        Assert.Equal(ClaimRefusal.None, _locks.Claim(Tenant, protectedObject, Guid.NewGuid(), _clock.GetUtcNow() + retention, keys).Refusal);

    private async Task<DeleteOutcome> DeleteAsync(string key) => (await _store.DeleteAsync(key, CancellationToken.None)).Outcome;

    private static ReleaseRequest ObjectRelease(Guid protectedObject) => new("protected-object", Tenant, protectedObject, null);

    // ---- the waiting period

    [Fact]
    public void Asking_again_keeps_the_first_date_and_cancelling_starts_over()
    {
        var protectedObject = Guid.NewGuid();
        var (_, first, created) = _releases.Request(ObjectRelease(protectedObject), "admin");
        Assert.True(created);
        Assert.Equal(Start + ReleaseService.DefaultWait, first!.EffectiveAt);

        for (var i = 0; i < 10; i++)
        {
            Pass(TimeSpan.FromDays(1));
            var (_, again, createdAgain) = _releases.Request(ObjectRelease(protectedObject), "admin");
            Assert.False(createdAgain);
            Assert.Equal(first.Id, again!.Id);
            Assert.Equal(first.EffectiveAt, again.EffectiveAt);
        }

        Assert.NotNull(_releases.Cancel(first.Id, "admin"));
        Assert.Null(_releases.Cancel(first.Id, "admin"));
        var (_, restarted, _) = _releases.Request(ObjectRelease(protectedObject), "admin");
        Assert.NotEqual(first.Id, restarted!.Id);
        Assert.Equal(_clock.GetUtcNow() + ReleaseService.DefaultWait, restarted.EffectiveAt);
    }

    [Fact]
    public void The_waiting_period_changes_only_on_the_console_and_within_bounds()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => ReleaseService.SetWait(_metadata, 0, Start));
        Assert.Throws<ArgumentOutOfRangeException>(() => ReleaseService.SetWait(_metadata, 366, Start));
        var pending = _releases.Request(ObjectRelease(Guid.NewGuid()), "admin").Release!;

        ReleaseService.SetWait(_metadata, 45, Start);

        Assert.Equal(TimeSpan.FromDays(45), ReleaseService.Wait(_metadata));
        Assert.Equal(pending.EffectiveAt, _metadata.FindRelease(pending.Id)!.EffectiveAt);
        Assert.Equal(Start.AddDays(45), _releases.Request(ObjectRelease(Guid.NewGuid()), "admin").Release!.EffectiveAt);
        Assert.Contains(_metadata.Events(10), e => e.Kind == "release-wait-changed" && e.Alarm);
    }

    [Fact]
    public async Task A_protected_object_release_frees_only_its_own_data_after_the_waiting_period()
    {
        var leaving = Guid.NewGuid();
        var staying = Guid.NewGuid();
        var own = await StoreAsync(Pack("own"));
        var shared = await StoreAsync(Pack("shared"));
        Claim(leaving, TimeSpan.FromDays(365), own, shared);
        Claim(staying, TimeSpan.FromDays(200), shared);
        _releases.Request(ObjectRelease(leaving), "admin");

        Pass(TimeSpan.FromDays(29));
        await TickAsync();
        Assert.Equal(DeleteOutcome.Locked, await DeleteAsync(own));

        Pass(TimeSpan.FromDays(1));
        await TickAsync();
        Assert.Equal(DeleteOutcome.Deletable, await DeleteAsync(own));
        var shared30 = await _store.DeleteAsync(shared, CancellationToken.None);
        Assert.Equal(DeleteOutcome.Locked, shared30.Outcome);
        Assert.Equal(Start.AddDays(200), shared30.LockedUntil);
    }

    [Fact]
    public async Task A_shorter_retention_takes_effect_after_the_waiting_period_and_never_before_it()
    {
        var protectedObject = Guid.NewGuid();
        var recent = await StoreAsync(Pack("recent"));
        Claim(protectedObject, TimeSpan.FromDays(365), recent);
        Pass(TimeSpan.FromDays(300));
        var newer = await StoreAsync(Pack("newer"));
        Claim(protectedObject, TimeSpan.FromDays(365), newer);

        // Shorten by 300 days: the first claim would end at day 65, which is before the waiting period ends (day 330).
        _releases.Request(new ReleaseRequest("retention", Tenant, protectedObject, (long)TimeSpan.FromDays(300).TotalSeconds), "admin");
        Pass(TimeSpan.FromDays(30));
        await TickAsync();

        Assert.Equal(DeleteOutcome.Deletable, await DeleteAsync(recent));
        var locked = await _store.DeleteAsync(newer, CancellationToken.None);
        Assert.Equal(DeleteOutcome.Locked, locked.Outcome);
        Assert.Equal(Start.AddDays(300 + 365 - 300), locked.LockedUntil);
    }

    [Fact]
    public async Task A_tenant_release_frees_everything_of_the_tenant_and_nothing_else()
    {
        var other = Guid.NewGuid();
        var pack = await StoreAsync(Pack("p"));
        var dataKey = await StoreAsync($"{ObjectKeys.TenantPrefix(Tenant)}keys/dek-1.json");
        var otherPack = await StoreAsync(Pack("o", other));
        Claim(Guid.NewGuid(), TimeSpan.FromDays(3650), pack);
        Assert.Equal(ClaimRefusal.None, _locks.Claim(other, Guid.NewGuid(), null, Start.AddDays(40), [otherPack]).Refusal);

        _releases.Request(new ReleaseRequest("tenant", Tenant, null, null), "admin");
        Pass(TimeSpan.FromDays(30));
        await TickAsync();

        Assert.Equal(DeleteOutcome.Deletable, await DeleteAsync(pack));
        Assert.Equal(DeleteOutcome.Deletable, await DeleteAsync(dataKey));
        Assert.Equal(DeleteOutcome.Locked, await DeleteAsync(otherPack));
    }

    [Fact]
    public async Task A_retention_that_ends_before_the_waiting_period_ends_frees_the_data_at_its_own_date()
    {
        var protectedObject = Guid.NewGuid();
        var pack = await StoreAsync(Pack("p"));
        Claim(protectedObject, TimeSpan.FromDays(10), pack);
        _releases.Request(ObjectRelease(protectedObject), "admin");

        Pass(TimeSpan.FromDays(11));
        await TickAsync();

        Assert.Equal(DeleteOutcome.Deletable, await DeleteAsync(pack));
    }

    [Theory]
    [InlineData("retention", null, null)]
    [InlineData("retention", null, -5L)]
    [InlineData("protected-object", null, null)]
    [InlineData("tenant", null, 86400L)]
    [InlineData("everything", null, null)]
    public void Invalid_requests_are_refused(string kind, string? protectedObject, long? shortenBy)
    {
        var request = new ReleaseRequest(kind, Tenant, protectedObject is null ? null : Guid.Parse(protectedObject), shortenBy);
        Assert.Equal(ReleaseRefusal.Invalid, _releases.Request(request, "admin").Refusal);
        Assert.Empty(_metadata.ListReleases(pendingOnly: false));
    }

    // ---- the clock

    [Fact]
    public async Task A_system_clock_that_jumps_31_days_ahead_releases_nothing_and_raises_an_alarm()
    {
        var protectedObject = Guid.NewGuid();
        var pack = await StoreAsync(Pack("p"));
        var unclaimed = await StoreAsync(Pack("unclaimed"));
        Claim(protectedObject, TimeSpan.FromDays(10), pack);
        var release = _releases.Request(new ReleaseRequest("tenant", Tenant, null, null), "admin").Release!;
        await TickAsync();

        _wall.Advance(TimeSpan.FromDays(31));
        _monotonic.Elapsed += TimeSpan.FromMinutes(1);
        await TickAsync();

        Assert.True(_clock.IsSuspicious);
        Assert.Contains("clock-jump-forward", _channel.Kinds);
        Assert.Equal(ReleaseStatus.Pending, _metadata.FindRelease(release.Id)!.Status);
        Assert.Equal(DeleteOutcome.Locked, await DeleteAsync(pack));
        Assert.Equal(DeleteOutcome.Locked, await DeleteAsync(unclaimed));
        Assert.Empty(_metadata.ListDeletable("", null, 100, _clock.GetUtcNow(), LockRules.UnclaimedGrace));

        // Even when real time then passes, nothing goes while the clock is not trusted, and a restart does not forget it.
        Pass(TimeSpan.FromDays(40));
        Restart();
        await TickAsync();
        Assert.True(_clock.IsSuspicious);
        Assert.Equal(ReleaseStatus.Pending, _metadata.FindRelease(release.Id)!.Status);
        Assert.Equal(DeleteOutcome.Locked, await DeleteAsync(pack));

        // Confirmed on the console: the vault continues.
        TrustedClock.RequestConfirmation(_metadata, _wall.GetUtcNow());
        await TickAsync();
        Assert.False(_clock.IsSuspicious);
        Assert.Equal(ReleaseStatus.Applied, _metadata.FindRelease(release.Id)!.Status);
        Assert.Equal(DeleteOutcome.Deletable, await DeleteAsync(pack));
    }

    [Fact]
    public async Task A_clock_set_back_is_suspicious_too()
    {
        await TickAsync();
        _wall.Advance(-TimeSpan.FromHours(3));
        _monotonic.Elapsed += TimeSpan.FromMinutes(1);
        await TickAsync();

        Assert.True(_clock.IsSuspicious);
        Assert.Contains("clock-jump-backwards", _channel.Kinds);
    }

    [Fact]
    public async Task Small_drift_is_followed_slowly_and_never_faster_than_the_limit()
    {
        await TickAsync();
        for (var i = 0; i < 60; i++)
        {
            // The system clock runs 0.05% fast: within the limit, so the trusted time follows it.
            _wall.Advance(TimeSpan.FromMinutes(1) + TimeSpan.FromMilliseconds(30));
            _monotonic.Elapsed += TimeSpan.FromMinutes(1);
            await TickAsync();
        }
        Assert.False(_clock.IsSuspicious);
        Assert.True((_wall.GetUtcNow() - _clock.GetUtcNow()).Duration() < TimeSpan.FromMilliseconds(10));

        for (var i = 0; i < 30; i++)
        {
            // Now it runs 10% fast: the trusted time follows at most 0.1% and the difference grows until it is suspicious.
            _wall.Advance(TimeSpan.FromMinutes(66));
            _monotonic.Elapsed += TimeSpan.FromMinutes(60);
            await TickAsync();
        }
        Assert.True(_clock.IsSuspicious);
    }

    [Fact]
    public async Task After_a_restart_a_gap_needs_agreeing_time_servers_or_the_console()
    {
        await TickAsync();
        _wall.Advance(TimeSpan.FromDays(2));
        Restart();
        Assert.True(_clock.IsSuspicious);
        Assert.Equal(Start, _clock.GetUtcNow());

        // Only two servers answer: not enough.
        _timeServers.Answer = server => server is "a" or "b" ? _wall.GetUtcNow() : null;
        await TickAsync();
        Assert.True(_clock.IsSuspicious);

        // Three agree with the system clock: the gap was downtime.
        _timeServers.Answer = server => server == "d" ? null : _wall.GetUtcNow().AddSeconds(1);
        Restart();
        await TickAsync();
        Assert.False(_clock.IsSuspicious);
        Assert.Equal(_wall.GetUtcNow(), _clock.GetUtcNow());
        Assert.Contains("clock-gap-confirmed", _channel.Kinds);
    }

    [Fact]
    public async Task Time_servers_that_agree_on_another_time_than_the_system_clock_cannot_confirm_a_gap()
    {
        await TickAsync();
        _wall.Advance(TimeSpan.FromDays(31));
        _timeServers.Answer = _ => Start;
        Restart();
        await TickAsync();

        Assert.True(_clock.IsSuspicious);
        Assert.Contains("time-servers-disagree", _channel.Kinds);
    }

    // ---- legal hold

    [Fact]
    public async Task A_legal_hold_refuses_new_releases_stops_pending_ones_and_keeps_the_data()
    {
        var held = Guid.NewGuid();
        var pack = await StoreAsync(Pack("p"));
        Claim(held, TimeSpan.FromDays(5), pack);
        var tenantRelease = _releases.Request(new ReleaseRequest("tenant", Tenant, null, null), "admin").Release!;
        var objectRelease = _releases.Request(ObjectRelease(held), "admin").Release!;
        var otherRelease = _releases.Request(ObjectRelease(Guid.NewGuid()), "admin").Release!;

        var stopped = _releases.PlaceHold(new LegalHoldRequest(Tenant, held), "admin");

        Assert.Equal([tenantRelease.Id, objectRelease.Id], stopped.Select(r => r.Id).Order());
        Assert.Equal(ReleaseStatus.Pending, _metadata.FindRelease(otherRelease.Id)!.Status);
        Assert.Equal(ReleaseRefusal.LegalHold, _releases.Request(ObjectRelease(held), "admin").Refusal);
        Assert.Equal(ReleaseRefusal.LegalHold, _releases.Request(new ReleaseRequest("tenant", Tenant, null, null), "admin").Refusal);

        // The claim ends at day 5, but the hold keeps the data.
        Pass(TimeSpan.FromDays(31));
        await TickAsync();
        Assert.Equal(ReleaseStatus.Stopped, _metadata.FindRelease(objectRelease.Id)!.Status);
        Assert.Equal(DeleteOutcome.Locked, await DeleteAsync(pack));
        Assert.Empty(_metadata.ListDeletable("", null, 100, _clock.GetUtcNow(), LockRules.UnclaimedGrace));

        // Lifting the hold restarts nothing; the data follows its claims again.
        Assert.True(_releases.LiftHold(new LegalHoldRequest(Tenant, held), "admin"));
        await TickAsync();
        Assert.Equal(ReleaseStatus.Stopped, _metadata.FindRelease(objectRelease.Id)!.Status);
        Assert.Equal(DeleteOutcome.Deletable, await DeleteAsync(pack));
        Assert.Contains("legal-hold-placed", _channel.Kinds);
        Assert.Contains("release-stopped", _channel.Kinds);
        Assert.Contains("legal-hold-lifted", _channel.Kinds);
    }

    [Fact]
    public async Task A_hold_on_the_tenant_keeps_every_object_of_the_tenant()
    {
        var pack = await StoreAsync(Pack("p"));
        Claim(Guid.NewGuid(), TimeSpan.FromDays(1), pack);
        _releases.PlaceHold(new LegalHoldRequest(Tenant, null), "admin");

        Pass(TimeSpan.FromDays(400));
        await TickAsync();

        Assert.Equal(DeleteOutcome.Locked, await DeleteAsync(pack));
        Assert.Equal(ReleaseRefusal.LegalHold, _releases.Request(ObjectRelease(Guid.NewGuid()), "admin").Refusal);
    }

    // ---- log and alarms

    [Fact]
    public async Task Every_request_cancellation_and_application_is_logged_and_sent_as_an_alarm()
    {
        var first = _releases.Request(ObjectRelease(Guid.NewGuid()), "admin").Release!;
        _releases.Cancel(first.Id, "admin");
        var second = _releases.Request(ObjectRelease(Guid.NewGuid()), "admin").Release!;
        Pass(TimeSpan.FromDays(30));
        await TickAsync();

        var log = _metadata.Events(100);
        foreach (var kind in new[] { "release-requested", "release-cancelled", "release-applied" })
        {
            Assert.Contains(log, e => e.Kind == kind && e.Alarm && e.SentAt is not null);
            Assert.Contains(kind, _channel.Kinds);
        }
        Assert.Contains(log, e => e.Kind == "release-applied" && e.Message.Contains($"#{second.Id}", StringComparison.Ordinal));
        Assert.Equal(2, _channel.Kinds.Count(k => k == "release-requested"));
    }

    [Fact]
    public async Task Alarms_that_could_not_be_sent_are_sent_at_the_next_attempt()
    {
        _channel.Fail = true;
        _releases.Request(ObjectRelease(Guid.NewGuid()), "admin");
        await TickAsync();
        Assert.Empty(_channel.Sent);
        Assert.NotEmpty(_metadata.Events(10, unsentAlarmsOnly: true));

        _channel.Fail = false;
        Pass(TimeSpan.FromMinutes(1));
        await TickAsync();
        Assert.Contains("release-requested", _channel.Kinds);
        Assert.Empty(_metadata.Events(10, unsentAlarmsOnly: true));
    }

    [Fact]
    public async Task A_daily_status_says_all_is_well_or_what_needs_attention_and_reminds_of_pending_releases()
    {
        await TickAsync();
        Assert.Contains("daily-all-is-well", _channel.Kinds);

        _releases.Request(ObjectRelease(Guid.NewGuid()), "admin");
        Pass(TimeSpan.FromHours(23));
        await TickAsync();
        Assert.DoesNotContain("daily-attention", _channel.Kinds);

        Pass(TimeSpan.FromHours(1));
        await TickAsync();
        Assert.Contains("daily-attention", _channel.Kinds);
        Assert.Contains("release-pending", _channel.Kinds);
    }

    [Fact]
    public void Repeating_alarms_of_one_kind_are_limited_to_one_per_hour_but_all_are_logged()
    {
        for (var i = 0; i < 5; i++) _alarms.RaiseThrottled(AlarmService.Warning, "client-refused", $"refused {i}");
        Pass(TimeSpan.FromMinutes(61));
        _alarms.RaiseThrottled(AlarmService.Warning, "client-refused", "refused later");

        var events = _metadata.Events(100).Where(e => e.Kind == "client-refused").ToList();
        Assert.Equal(6, events.Count);
        Assert.Equal(2, events.Count(e => e.Alarm));
    }
}
