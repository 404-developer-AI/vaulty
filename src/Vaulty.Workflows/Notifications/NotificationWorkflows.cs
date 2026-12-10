using Temporalio.Activities;
using Temporalio.Workflows;
using Vaulty.Infrastructure.Monitoring;
using Vaulty.Infrastructure.Notifications;

namespace Vaulty.Workflows.Notifications;

public sealed record NotificationSummary(int MissedRuns, int Deliveries, int Webhooks, int Mails, int Digests);

/// <summary>
/// Every minute: missed runs, webhook fan-out and delivery, alert mail and the daily digest. Each step is its own activity,
/// so a failing SMTP server never holds up webhooks, and a missed run is alerted within the grace period plus a minute.
/// </summary>
[Workflow]
public sealed class NotificationSweepWorkflow
{
    public const string Id = "notification-sweep";
    public const string Cron = "* * * * *";

    [WorkflowRun]
    public async Task<NotificationSummary> RunAsync()
    {
        var policy = ActivityPolicies.Database();
        var missed = await Safe(() => Workflow.ExecuteActivityAsync((NotificationActivities a) => a.MissedRunsAsync(), policy));
        var deliveries = await Safe(() => Workflow.ExecuteActivityAsync((NotificationActivities a) => a.FanOutAsync(), policy));
        var webhooks = await Safe(() => Workflow.ExecuteActivityAsync((NotificationActivities a) => a.WebhooksAsync(), ActivityPolicies.External(TimeSpan.FromMinutes(10))))
            ;
        var mails = await Safe(() => Workflow.ExecuteActivityAsync((NotificationActivities a) => a.MailAsync(), ActivityPolicies.External(TimeSpan.FromMinutes(10))))
            ;
        var digests = await Safe(() => Workflow.ExecuteActivityAsync((NotificationActivities a) => a.DigestAsync(), ActivityPolicies.External(TimeSpan.FromMinutes(20))))
            ;
        return new NotificationSummary(missed, deliveries, webhooks, mails, digests);
    }

    private static async Task<int> Safe(Func<Task<int>> step)
    {
        try
        {
            return await step();
        }
        catch (Temporalio.Exceptions.ActivityFailureException)
        {
            return -1; // the next minute tries again
        }
    }
}

public sealed class NotificationActivities(NotificationDispatcher dispatcher)
{
    [Activity("NotifyMissedRuns")]
    public Task<int> MissedRunsAsync() => dispatcher.FindMissedRunsAsync(ActivityExecutionContext.Current.CancellationToken);

    [Activity("NotifyFanOut")]
    public Task<int> FanOutAsync() => dispatcher.FanOutEventsAsync(ActivityExecutionContext.Current.CancellationToken);

    [Activity("NotifyWebhooks")]
    public Task<int> WebhooksAsync() => dispatcher.DeliverWebhooksAsync(ActivityExecutionContext.Current.CancellationToken);

    [Activity("NotifyMail")]
    public Task<int> MailAsync() => dispatcher.MailAlertsAsync(ActivityExecutionContext.Current.CancellationToken);

    [Activity("NotifyDigest")]
    public Task<int> DigestAsync() => dispatcher.SendDigestsAsync(ActivityExecutionContext.Current.CancellationToken);
}

/// <summary>
/// Every five minutes: measures the disks of the Vaulty host and raises or closes their alerts. With the alert mail of the
/// notification sweep a minute later, a disk over its threshold is in the portal and in the mail within ten minutes.
/// </summary>
[Workflow]
public sealed class HostDiskWatchWorkflow
{
    public const string Id = "host-disk-watch";
    public const string Cron = "*/5 * * * *";

    [WorkflowRun]
    public async Task<int> RunAsync()
    {
        try
        {
            return await Workflow.ExecuteActivityAsync((HostDiskActivities a) => a.CheckAsync(), ActivityPolicies.Database());
        }
        catch (Temporalio.Exceptions.ActivityFailureException)
        {
            return -1; // the next run tries again
        }
    }
}

public sealed class HostDiskActivities(HostDiskMonitor monitor)
{
    /// <summary>Returns the number of disks above a threshold or filling within the trend horizon.</summary>
    [Activity("HostDiskCheck")]
    public async Task<int> CheckAsync()
    {
        var assessments = await monitor.CheckAsync(ActivityExecutionContext.Current.CancellationToken).ConfigureAwait(false);
        return assessments.Count(a => a.Level != DiskLevel.Ok || a.FillsSoon);
    }
}

/// <summary>
/// Every five minutes: follows the moves between vaults, then reads the capacity of every paired vault and raises or
/// closes its alerts (no new tenants from 80 %, move from 85 %, add a vault from 90 %, unreachable). Does nothing when
/// the storage is not vaults.
/// </summary>
[Workflow]
public sealed class VaultWatchWorkflow
{
    public const string Id = "vault-watch";
    public const string Cron = "*/5 * * * *";

    [WorkflowRun]
    public async Task<int> RunAsync()
    {
        try
        {
            // Moves between vaults first: a completed move moves the placement before the capacities are read.
            if (Workflow.Patched("vault-moves")) await Workflow.ExecuteActivityAsync((VaultWatchActivities a) => a.FollowMovesAsync(), ActivityPolicies.Database());
            return await Workflow.ExecuteActivityAsync((VaultWatchActivities a) => a.CheckAsync(), ActivityPolicies.Database());
        }
        catch (Temporalio.Exceptions.ActivityFailureException)
        {
            return -1; // the next run tries again
        }
    }
}

public sealed class VaultWatchActivities(Vaulty.Infrastructure.Storage.VaultPlacement placement, Vaulty.Infrastructure.Storage.VaultMoves moves)
{
    /// <summary>Follows the moves between vaults; returns the number that completed or ended.</summary>
    [Activity("VaultFollowMoves")]
    public Task<int> FollowMovesAsync() => moves.FollowAsync(ActivityExecutionContext.Current.CancellationToken);

    /// <summary>Returns the number of vaults that take no new tenants or cannot be reached.</summary>
    [Activity("VaultCapacityCheck")]
    public async Task<int> CheckAsync()
    {
        var capacities = await placement.CheckCapacityAsync(ActivityExecutionContext.Current.CancellationToken).ConfigureAwait(false);
        return capacities.Count(c => !c.Reachable || c.Level != Vaulty.Infrastructure.Storage.VaultFillLevel.Accepting);
    }
}
