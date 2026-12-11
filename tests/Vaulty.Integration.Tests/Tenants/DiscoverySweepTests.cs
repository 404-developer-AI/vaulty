using System.Security.Cryptography;
using Dapper;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Temporalio.Client;
using Temporalio.Worker;
using Vaulty.Core.Crypto;
using Vaulty.Graph.Auth;
using Vaulty.Infrastructure.Access;
using Vaulty.Infrastructure.Database;
using Vaulty.Infrastructure.Secrets;
using Vaulty.Infrastructure.Tenants;
using Vaulty.Integration.Tests.Temporal;
using Vaulty.Workflows.Jobs;
using Vaulty.Workflows.Tenants;
using WireMock.RequestBuilders;
using WireMock.ResponseBuilders;
using WireMock.Server;

namespace Vaulty.Integration.Tests.Tenants;

/// <summary>The daily discovery: every connected tenant once a day, a 24th of them per hourly run, without anyone pressing Discover.</summary>
public sealed class DiscoverySweepTests(TemporalFixture fixture) : IClassFixture<TemporalFixture>, IDisposable
{
    private readonly WireMockServer _graph = WireMockServer.Start();

    [TemporalFact]
    public async Task The_hourly_run_discovers_the_longest_waiting_tenants_and_each_tenant_once_a_day()
    {
        // Two connected tenants with consent; a third whose consent was never granted is left alone.
        var api = VaultyDataSource.Create(fixture.Database.Api);
        var admin = Guid.NewGuid();
        var org = await new OrganizationSetup(api, new AccessService(api)).CreateOrganizationAsync("Sweep org", admin);
        var customer = await new CustomerService(api).CreateAsync(org, admin, "SWEEP1", "Contoso", []);
        var secrets = new PostgresSecretStore(api, new SecretCipher(RandomNumberGenerator.GetBytes(32), "host-a"), TimeProvider.System, TimeSpan.Zero);
        var graph = new GraphServices(new ScriptedTokens(), graphBaseUri: new Uri($"{_graph.Url}/v1.0/"));
        var tenants = new TenantService(api, secrets, new DedicatedAppCredentialProvider(api, secrets, TimeProvider.System), graph, TimeProvider.System);
        async Task<Guid> Connect(string name) =>
            await tenants.CompleteConnectAsync(org, admin, (await tenants.BeginConnectAsync(org, admin, customer, name)).Id, Guid.NewGuid(), Guid.NewGuid());
        var a = await Connect("Sweep A");
        var b = await Connect("Sweep B");
        var c = await Connect("Sweep C");
        await using var owner = new NpgsqlConnection(fixture.Database.Migrator);
        await owner.ExecuteAsync("UPDATE vaulty.tenants SET consent_state = 'granted' WHERE id = ANY(@ids)", new { ids = new[] { a, b } });
        _graph.Given(Request.Create().WithPath("/v1.0/users").UsingGet())
            .RespondWith(Response.Create().WithHeader("Content-Type", "application/json").WithBody("""{"value":[]}"""));

        var queue = $"discovery-test-{Guid.NewGuid():N}";
        var worker = VaultyDataSource.Create(fixture.Database.Worker);
        using var running = new TemporalWorker(fixture.Server.Client, new TemporalWorkerOptions(queue)
        {
            Interceptors = [new JobMirrorInterceptor()],
            GracefulShutdownTimeout = TimeSpan.Zero,
        }.AddAllActivities(new TenantActivities(worker, graph, TimeProvider.System, NullLogger<TenantActivities>.Instance))
         .AddAllActivities(new JobActivities(worker))
         .AddWorkflow<DiscoveryWorkflow>().AddWorkflow<DiscoverySweepWorkflow>());
        using var stop = new CancellationTokenSource();
        var execution = running.ExecuteAsync(stop.Token);

        async Task<DiscoverySweepResult> SweepAsync() =>
            await fixture.Server.Client.ExecuteWorkflowAsync((DiscoverySweepWorkflow w) => w.RunAsync(),
                new WorkflowOptions($"sweep-{Guid.NewGuid():N}", queue) { RunTimeout = TimeSpan.FromMinutes(1) });
        // Two connected tenants: one per hourly run, so the load is spread over the day.
        Assert.Equal(new DiscoverySweepResult(1, 0), await SweepAsync());
        Assert.Equal(new DiscoverySweepResult(1, 0), await SweepAsync());
        // Both were discovered within the last day: nothing more until tomorrow.
        Assert.Equal(new DiscoverySweepResult(0, 0), await SweepAsync());

        // Each discovery is a job of its own, started by the system (no user), and finishes like one started by hand.
        List<(Guid Tenant, string State, Guid? RequestedBy)> jobs = [];
        for (var wait = 0; wait < 60; wait++)
        {
            jobs = (await owner.QueryAsync<(Guid Tenant, string State, Guid? RequestedBy)>(
                "SELECT tenant_id, state, requested_by FROM vaulty.jobs WHERE kind = 'discovery' ORDER BY created_at")).ToList();
            if (jobs.Count == 2 && jobs.All(j => j.State is not ("queued" or "running"))) break;
            await Task.Delay(500);
        }
        Assert.Equal(new[] { a, b }.Order(), jobs.Select(j => j.Tenant).Order());
        Assert.All(jobs, j => Assert.Equal(("succeeded", (Guid?)null), (j.State, j.RequestedBy)));
        Assert.DoesNotContain(jobs, j => j.Tenant == c);

        await stop.CancelAsync();
        try { await execution; } catch (OperationCanceledException) { }
    }

    public void Dispose() => _graph.Dispose();
}
