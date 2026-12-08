using System.Diagnostics;
using System.Globalization;

namespace Vaulty.Vault;

/// <summary>Time that only moves forward at the real rate, whatever happens to the system clock.</summary>
public interface IMonotonicClock
{
    TimeSpan Elapsed { get; }
}

public sealed class StopwatchMonotonicClock : IMonotonicClock
{
    private readonly long _start = Stopwatch.GetTimestamp();

    public TimeSpan Elapsed => Stopwatch.GetElapsedTime(_start);
}

/// <summary>A change in the clock's state that the vault reports.</summary>
public sealed record ClockFinding(string Kind, string Message);

/// <summary>
/// The vault's own idea of the time, used for every lock and release decision. It counts elapsed time itself (monotonic)
/// and follows the system clock only slowly (at most <see cref="MaxRate"/>), so a jump of the system clock, forwards or
/// backwards, does not move it; such a jump makes the clock suspicious instead. While suspicious, the vault releases and
/// deletes nothing until the time is confirmed on its console (or, after a restart, by agreeing time servers). The state
/// is kept in the metadata database, so a restart neither resets nor clears it.
/// </summary>
public sealed class TrustedClock : TimeProvider
{
    /// <summary>How far the system clock may differ from the trusted time before the clock is suspicious.</summary>
    public static readonly TimeSpan Tolerance = TimeSpan.FromMinutes(2);

    /// <summary>The largest rate at which the trusted time follows the system clock: 1 ms per second.</summary>
    public const double MaxRate = 0.001;

    private const string TrustedSetting = "clock.trusted_ms";
    private const string SuspicionSetting = "clock.suspicion";
    private const string ConfirmSetting = "clock.confirm_requested_ms";

    private readonly TimeProvider _wall;
    private readonly IMonotonicClock _monotonic;
    private readonly MetadataStore _metadata;
    private readonly Lock _gate = new();
    private DateTimeOffset _base;
    private TimeSpan _monotonicAtBase;

    public TrustedClock(TimeProvider wall, IMonotonicClock monotonic, MetadataStore metadata)
    {
        _wall = wall;
        _monotonic = monotonic;
        _metadata = metadata;
        var wallNow = wall.GetUtcNow();
        _monotonicAtBase = monotonic.Elapsed;
        Suspicion = metadata.GetSetting(SuspicionSetting) is { Length: > 0 } stored ? stored : null;
        var persisted = metadata.GetSetting(TrustedSetting) is { } text
            ? DateTimeOffset.FromUnixTimeMilliseconds(long.Parse(text, CultureInfo.InvariantCulture))
            : (DateTimeOffset?)null;
        if (persisted is null)
        {
            _base = wallNow;
        }
        else if (wallNow < persisted.Value - Tolerance)
        {
            _base = persisted.Value;
            StartupFinding = Suspect("clock-backwards",
                $"The system clock is {Describe(persisted.Value - wallNow)} behind the time the vault last recorded.");
        }
        else if (wallNow - persisted.Value > Tolerance)
        {
            // The vault was stopped for a while, or the clock was moved while it was. Until time servers or the console
            // confirm the system clock, the vault keeps counting from where it stopped.
            _base = persisted.Value;
            GapAtStart = wallNow - persisted.Value;
            StartupFinding = Suspect("clock-gap",
                $"The system clock is {Describe(GapAtStart.Value)} ahead of the time the vault last recorded before it stopped.");
        }
        else
        {
            _base = wallNow > persisted.Value ? wallNow : persisted.Value;
        }
        Persist();
    }

    /// <summary>Why the clock is not trusted, or null when it is.</summary>
    public string? Suspicion { get; private set; }

    public bool IsSuspicious => Suspicion is not null;

    /// <summary>The finding at start, if any.</summary>
    public ClockFinding? StartupFinding { get; }

    /// <summary>How far the system clock was ahead at start; null when it matched.</summary>
    public TimeSpan? GapAtStart { get; private set; }

    public override DateTimeOffset GetUtcNow()
    {
        lock (_gate)
        {
            return _base + (_monotonic.Elapsed - _monotonicAtBase);
        }
    }

    /// <summary>The system clock, for reports only; never for decisions.</summary>
    public DateTimeOffset SystemNow => _wall.GetUtcNow();

    /// <summary>
    /// Run every minute: moves the trusted time towards the system clock within <see cref="MaxRate"/>, records it, picks
    /// up a confirmation from the console and reports a new suspicion.
    /// </summary>
    public ClockFinding? Check()
    {
        ClockFinding? finding = null;
        lock (_gate)
        {
            var wallNow = _wall.GetUtcNow();
            if (_metadata.GetSetting(ConfirmSetting) is { Length: > 0 })
            {
                _metadata.SetSetting(ConfirmSetting, "");
                AcceptSystemClock(wallNow);
                finding = new ClockFinding("clock-confirmed", $"The time was confirmed on the console: {wallNow:u}.");
            }
            else
            {
                var monotonicNow = _monotonic.Elapsed;
                var elapsed = monotonicNow - _monotonicAtBase;
                var trusted = _base + elapsed;
                var difference = wallNow - trusted;
                var step = TimeSpan.FromTicks((long)(Math.Max(elapsed.Ticks, 0) * MaxRate));
                var adjust = difference > step ? step : difference < -step ? -step : difference;
                _base = trusted + adjust;
                _monotonicAtBase = monotonicNow;
                var remaining = wallNow - _base;
                if (!IsSuspicious && (remaining > Tolerance || remaining < -Tolerance))
                {
                    finding = Suspect(remaining > TimeSpan.Zero ? "clock-jump-forward" : "clock-jump-backwards",
                        $"The system clock jumped {Describe(remaining.Duration())} {(remaining > TimeSpan.Zero ? "ahead of" : "behind")} the time the vault counts. Nothing is released until the time is confirmed on the console.");
                }
            }
            Persist();
        }
        return finding;
    }

    /// <summary>Time servers agree with the system clock: the gap at start was real downtime.</summary>
    public ClockFinding? AcceptGapConfirmedByTimeServers(int agreeing)
    {
        lock (_gate)
        {
            if (GapAtStart is null || Suspicion is null || !Suspicion.StartsWith("clock-gap", StringComparison.Ordinal)) return null;
            var gap = GapAtStart.Value;
            AcceptSystemClock(_wall.GetUtcNow());
            Persist();
            return new ClockFinding("clock-gap-confirmed",
                $"{agreeing} time servers confirm the system clock; the vault was stopped for {Describe(gap)}.");
        }
    }

    /// <summary>Called on the console: the running service accepts the system clock at its next check.</summary>
    public static void RequestConfirmation(MetadataStore metadata, DateTimeOffset at) =>
        metadata.SetSetting(ConfirmSetting, at.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture));

    /// <summary>The recorded state, for the console.</summary>
    public static (DateTimeOffset? Trusted, string? Suspicion) Recorded(MetadataStore metadata) =>
        (metadata.GetSetting(TrustedSetting) is { } t ? DateTimeOffset.FromUnixTimeMilliseconds(long.Parse(t, CultureInfo.InvariantCulture)) : null,
         metadata.GetSetting(SuspicionSetting) is { Length: > 0 } s ? s : null);

    private void AcceptSystemClock(DateTimeOffset wallNow)
    {
        _base = wallNow;
        _monotonicAtBase = _monotonic.Elapsed;
        Suspicion = null;
        GapAtStart = null;
    }

    private ClockFinding Suspect(string kind, string message)
    {
        Suspicion = $"{kind}: {message}";
        return new ClockFinding(kind, message);
    }

    private void Persist()
    {
        _metadata.SetSetting(TrustedSetting, (_base + (_monotonic.Elapsed - _monotonicAtBase)).ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture));
        _metadata.SetSetting(SuspicionSetting, Suspicion ?? "");
    }

    internal static string Describe(TimeSpan span) =>
        span.TotalDays >= 1 ? $"{span.TotalDays:0.#} days" : span.TotalHours >= 1 ? $"{span.TotalHours:0.#} hours" : $"{span.TotalMinutes:0.#} minutes";
}
