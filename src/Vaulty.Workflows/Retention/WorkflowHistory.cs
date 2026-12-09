using Temporalio.Api.Enums.V1;
using Temporalio.Api.WorkflowService.V1;
using Temporalio.Client;
using Vaulty.Infrastructure.Retention;

namespace Vaulty.Workflows.Retention;

/// <summary>
/// Erases the workflow history of a purged tenant or protected object from Temporal. Every workflow id that carries a
/// tenant, protected object or restore is derived from that id (child workflows extend their parent's id), so a prefix
/// search in the visibility store finds every run, child workflows included. Only closed runs are deleted; a run that
/// still runs is counted and left to the namespace's retention.
/// </summary>
public sealed class TemporalWorkflowHistory(ITemporalClient client) : IWorkflowHistory
{
    public async Task<WorkflowEraseResult> EraseAsync(WorkflowScope scope, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        var prefixes = new List<string>();
        if (scope.TenantId is { } tenantId)
        {
            prefixes.Add(Tenants.TemporalWorkflowStarter.DiscoveryWorkflowId(tenantId));
            prefixes.Add(BackupDataDeletionWorkflow.IdFor(tenantId));
        }
        prefixes.AddRange(scope.ObjectIds.Select(Backup.BackupStarter.WorkflowId));
        prefixes.AddRange(scope.RestoreIds.Select(Tenants.TemporalWorkflowStarter.RestoreWorkflowId));

        var rpc = new RpcOptions { CancellationToken = cancellationToken };
        int erased = 0, running = 0;
        foreach (var prefix in prefixes)
        {
            // The ids are built from GUIDs above, never from input; collect first, then delete, so paging is not disturbed.
            var runs = new List<(string Id, string RunId)>();
            await foreach (var execution in client.ListWorkflowsAsync($"WorkflowId STARTS_WITH '{prefix}'", new WorkflowListOptions { Rpc = rpc })
                               .WithCancellation(cancellationToken).ConfigureAwait(false))
            {
                if (execution.Status == WorkflowExecutionStatus.Running)
                {
                    running++;
                    continue;
                }
                if (scope.ClosedBefore is { } before && execution.CloseTime is { } closed
                    && new DateTimeOffset(DateTime.SpecifyKind(closed, DateTimeKind.Utc)) > before) continue;
                runs.Add((execution.Id, execution.RunId));
            }
            foreach (var (id, runId) in runs)
            {
                await client.WorkflowService.DeleteWorkflowExecutionAsync(new DeleteWorkflowExecutionRequest
                {
                    Namespace = client.Options.Namespace,
                    WorkflowExecution = new Temporalio.Api.Common.V1.WorkflowExecution { WorkflowId = id, RunId = runId },
                }, rpc).ConfigureAwait(false);
                erased++;
            }
        }
        return new WorkflowEraseResult(erased, running);
    }
}
