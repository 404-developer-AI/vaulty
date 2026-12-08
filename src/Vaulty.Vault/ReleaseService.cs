using System.Globalization;

namespace Vaulty.Vault;

internal static class ReleaseKinds
{
    public static string Name(ReleaseKind kind) => kind switch
    {
        ReleaseKind.Retention => "retention",
        ReleaseKind.ProtectedObject => "protected-object",
        _ => "tenant",
    };
}

public enum ReleaseRefusal
{
    None,
    Invalid,
    LegalHold,
}

/// <summary>
/// Releases with a waiting period. The waiting period is a setting of the vault itself, changed only on its console
/// (<see cref="SetWait"/>), never through the API. Asking again returns the pending release with its first date; a
/// cancelled release starts over with a full waiting period; a legal hold refuses new releases and stops pending ones.
/// Every request, cancellation, stop and application is logged and raises an alarm on the vault's own channel.
/// </summary>
public sealed class ReleaseService(MetadataStore metadata, TimeProvider clock, AlarmService alarms, IKeyVolumes? keyVolumes = null)
{
    private readonly IKeyVolumes _keyVolumes = keyVolumes ?? new NoKeyVolumes();

    public static readonly TimeSpan DefaultWait = TimeSpan.FromDays(30);
    public static readonly TimeSpan MinWait = TimeSpan.FromDays(1);
    public static readonly TimeSpan MaxWait = TimeSpan.FromDays(365);
    private const string WaitSetting = "release.wait_days";

    public static TimeSpan Wait(MetadataStore metadata) =>
        metadata.GetSetting(WaitSetting) is { } days ? TimeSpan.FromDays(int.Parse(days, CultureInfo.InvariantCulture)) : DefaultWait;

    /// <summary>Console only. Applies to releases requested from now on; pending ones keep their date.</summary>
    public static void SetWait(MetadataStore metadata, int days, DateTimeOffset at)
    {
        var wait = TimeSpan.FromDays(days);
        if (wait < MinWait || wait > MaxWait) throw new ArgumentOutOfRangeException(nameof(days), $"Between {MinWait.TotalDays} and {MaxWait.TotalDays} days.");
        var before = Wait(metadata);
        metadata.SetSetting(WaitSetting, days.ToString(CultureInfo.InvariantCulture));
        metadata.AddEvent(at, AlarmService.Warning, "release-wait-changed",
            $"The waiting period for releases was changed on the console from {before.TotalDays} to {days} days.", alarm: true);
    }

    public (ReleaseRefusal Refusal, Release? Release, bool Created) Request(ReleaseRequest request, string requestedBy)
    {
        if (!TryParse(request, out var kind, out var shortenBy)) return (ReleaseRefusal.Invalid, null, false);
        var (release, created) = metadata.RequestRelease(kind, request.TenantId, request.ProtectedObjectId, shortenBy,
            clock.GetUtcNow(), Wait(metadata), requestedBy);
        if (release is null)
        {
            alarms.Raise(AlarmService.Warning, "release-refused-legal-hold",
                $"A release ({Describe(kind, request.TenantId, request.ProtectedObjectId, shortenBy)}) requested by {requestedBy} was refused: a legal hold covers it.");
            return (ReleaseRefusal.LegalHold, null, false);
        }
        if (created)
        {
            alarms.Raise(AlarmService.Critical, "release-requested",
                $"Release #{release.Id} requested by {requestedBy}: {Describe(release)}. It takes effect on {release.EffectiveAt:u} unless cancelled.");
        }
        return (ReleaseRefusal.None, release, created);
    }

    /// <summary>
    /// <see cref="Request"/>, and for a tenant also the start of the key helper's own waiting period, so its key volume
    /// can be destroyed only after both waits. A helper that fails raises an alarm; the release itself stands, and the
    /// helper's wait then starts at the latest when shredding is asked for.
    /// </summary>
    public async Task<(ReleaseRefusal Refusal, Release? Release, bool Created)> RequestAsync(ReleaseRequest request, string requestedBy,
        CancellationToken cancellationToken)
    {
        var result = Request(request, requestedBy);
        if (result.Release is { Kind: ReleaseKind.Tenant } release) await KeyHelperAsync(release.Tenant, start: true, cancellationToken).ConfigureAwait(false);
        return result;
    }

    /// <summary><see cref="Cancel"/>, and for a tenant also the end of the key helper's waiting period.</summary>
    public async Task<Release?> CancelAsync(long id, string cancelledBy, CancellationToken cancellationToken)
    {
        var release = Cancel(id, cancelledBy);
        if (release is { Kind: ReleaseKind.Tenant }) await KeyHelperAsync(release.Tenant, start: false, cancellationToken).ConfigureAwait(false);
        return release;
    }

    /// <summary><see cref="PlaceHold"/>, and the end of the key helper's waiting period of every tenant release it stopped.</summary>
    public async Task<IReadOnlyList<Release>> PlaceHoldAsync(LegalHoldRequest request, string placedBy, CancellationToken cancellationToken)
    {
        var stopped = PlaceHold(request, placedBy);
        foreach (var release in stopped.Where(r => r.Kind == ReleaseKind.Tenant))
        {
            await KeyHelperAsync(release.Tenant, start: false, cancellationToken).ConfigureAwait(false);
        }
        return stopped;
    }

    private async Task KeyHelperAsync(Guid tenant, bool start, CancellationToken cancellationToken)
    {
        if (!_keyVolumes.Enabled) return;
        try
        {
            if (start) await _keyVolumes.ReleaseAsync(tenant, cancellationToken).ConfigureAwait(false);
            else await _keyVolumes.CancelAsync(tenant, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or KeyVolumeRefusedException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            alarms.Raise(AlarmService.Critical, "key-helper-failed",
                $"The key helper could not {(start ? "start" : "stop")} the waiting period of the key volume of tenant {tenant}: {e.Message}");
        }
    }

    public Release? Cancel(long id, string cancelledBy)
    {
        if (!metadata.CloseRelease(id, ReleaseStatus.Cancelled, clock.GetUtcNow())) return null;
        var release = metadata.FindRelease(id)!;
        alarms.Raise(AlarmService.Warning, "release-cancelled", $"Release #{id} was cancelled by {cancelledBy}: {Describe(release)}.");
        return release;
    }

    public IReadOnlyList<Release> PlaceHold(LegalHoldRequest request, string placedBy)
    {
        var stopped = metadata.PlaceLegalHold(request.TenantId, request.ProtectedObjectId, clock.GetUtcNow(), placedBy);
        var scope = request.ProtectedObjectId is { } o ? $"protected object {o} of tenant {request.TenantId}" : $"tenant {request.TenantId}";
        alarms.Raise(AlarmService.Warning, "legal-hold-placed", $"Legal hold placed on {scope} by {placedBy}.");
        foreach (var release in stopped)
        {
            alarms.Raise(AlarmService.Warning, "release-stopped", $"Release #{release.Id} was stopped by the legal hold: {Describe(release)}.");
        }
        return stopped;
    }

    public bool LiftHold(LegalHoldRequest request, string liftedBy)
    {
        if (!metadata.LiftLegalHold(request.TenantId, request.ProtectedObjectId)) return false;
        var scope = request.ProtectedObjectId is { } o ? $"protected object {o} of tenant {request.TenantId}" : $"tenant {request.TenantId}";
        alarms.Raise(AlarmService.Critical, "legal-hold-lifted", $"Legal hold lifted from {scope} by {liftedBy}.");
        return true;
    }

    /// <summary>Applies every pending release whose waiting period has ended. Never while the clock is suspicious.</summary>
    public int ApplyDue(TrustedClock trustedClock)
    {
        if (trustedClock.IsSuspicious) return 0;
        var now = trustedClock.GetUtcNow();
        var applied = 0;
        foreach (var release in metadata.ListReleases(pendingOnly: true).Where(r => r.EffectiveAt <= now))
        {
            if (!metadata.ApplyRelease(release.Id, now)) continue;
            applied++;
            alarms.Raise(AlarmService.Critical, "release-applied", $"Release #{release.Id} took effect: {Describe(release)}.");
        }
        return applied;
    }

    /// <summary>A daily reminder for every pending release.</summary>
    public void Remind()
    {
        foreach (var release in metadata.ListReleases(pendingOnly: true))
        {
            alarms.Raise(AlarmService.Warning, "release-pending",
                $"Release #{release.Id} is pending: {Describe(release)}. It takes effect on {release.EffectiveAt:u} unless cancelled.");
        }
    }

    private static bool TryParse(ReleaseRequest request, out ReleaseKind kind, out TimeSpan? shortenBy)
    {
        shortenBy = null;
        kind = ReleaseKind.Tenant;
        if (request.TenantId == Guid.Empty) return false;
        switch (request.Kind)
        {
            case "retention" when request.ShortenBySeconds is > 0 && request.ShortenBySeconds <= (long)LockRules.MaxRetention.TotalSeconds:
                kind = ReleaseKind.Retention;
                shortenBy = TimeSpan.FromSeconds(request.ShortenBySeconds.Value);
                return true;
            case "protected-object" when request.ProtectedObjectId is { } id && id != Guid.Empty && request.ShortenBySeconds is null:
                kind = ReleaseKind.ProtectedObject;
                return true;
            case "tenant" when request.ProtectedObjectId is null && request.ShortenBySeconds is null:
                kind = ReleaseKind.Tenant;
                return true;
            default:
                return false;
        }
    }

    private static string Describe(Release r) => Describe(r.Kind, r.Tenant, r.ProtectedObject, r.ShortenBy);

    private static string Describe(ReleaseKind kind, Guid tenant, Guid? protectedObject, TimeSpan? shortenBy) => kind switch
    {
        ReleaseKind.Retention => $"retention shortened by {shortenBy?.TotalDays:0.#} days for {(protectedObject is { } o ? $"protected object {o} of tenant {tenant}" : $"all of tenant {tenant}")}",
        ReleaseKind.ProtectedObject => $"protected object {protectedObject} of tenant {tenant} leaves the backup",
        _ => $"tenant {tenant} leaves; all its data may go",
    };
}
