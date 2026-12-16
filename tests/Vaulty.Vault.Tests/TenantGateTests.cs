using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using Microsoft.Data.Sqlite;

namespace Vaulty.Vault.Tests;

/// <summary>A vault serves only the tenants it holds; everything else is refused with 421 and an alarm, and nothing changes.</summary>
public sealed class TenantGateTests
{
    [Fact]
    public async Task A_request_for_a_tenant_the_vault_does_not_hold_is_refused_with_an_alarm_and_changes_nothing()
    {
        await using var vault = await RunningVault.StartAsync(admitTenants: false);
        using var worker = vault.Client(vault.AddClient(VaultRole.Worker));
        using var reader = vault.Client(vault.AddClient(VaultRole.Reader));
        using var gc = vault.Client(vault.AddClient(VaultRole.Gc));
        using var admin = vault.Client(vault.AddClient(VaultRole.Admin));
        var stranger = Guid.NewGuid();
        var key = $"tenants/{stranger:D}/packs/aa/one.pack";

        var refusals = new[]
        {
            await worker.PutAsync($"v1/objects/{key}", new ByteArrayContent([1, 2, 3])),
            await reader.GetAsync($"v1/objects/{key}"),
            await reader.SendAsync(new HttpRequestMessage(HttpMethod.Head, $"v1/objects/{key}")),
            await reader.GetAsync($"v1/list?prefix=tenants/{stranger:D}/"),
            await gc.DeleteAsync($"v1/objects/{key}"),
            await gc.PostAsync($"v1/tenants/{stranger:D}/shred", null),
            await worker.PostAsJsonAsync($"v1/tenants/{stranger:D}/protected-objects/{Guid.NewGuid():D}/snapshots",
                new CommitSnapshotRequest(Guid.NewGuid(), DateTimeOffset.UtcNow.AddDays(1), [key])),
            await admin.PostAsJsonAsync("v1/releases", new ReleaseRequest("tenant", stranger, null, null)),
            await admin.PostAsJsonAsync("v1/legal-holds/lift", new LegalHoldRequest(stranger, null)),
        };
        foreach (var response in refusals)
        {
            Assert.Equal((HttpStatusCode)421, response.StatusCode);
            if (response.RequestMessage!.Method != HttpMethod.Head)
            {
                var body = await response.Content.ReadFromJsonAsync<UnknownTenantDto>();
                Assert.Equal(("unknown-tenant", stranger), (body!.Error, body.Tenant));
            }
        }

        // Nothing was stored, released or held; the vault raised one alarm for the tenant (throttled), not one per request.
        Assert.Equal(0, vault.Metadata.TenantTotals(stranger).Objects);
        Assert.Empty(vault.Metadata.ListTenants());
        var alarms = vault.Metadata.Events(100).Where(e => e.Kind == "unknown-tenant").ToList();
        var alarm = Assert.Single(alarms, e => e.Alarm);
        Assert.Equal("critical", alarm.Severity);
        Assert.Contains(stranger.ToString(), alarm.Message, StringComparison.Ordinal);

        // Asking whether the vault holds a tenant is no request for its data: 404, no new alarm.
        Assert.Equal(HttpStatusCode.NotFound, (await reader.GetAsync($"v1/tenants/{stranger:D}")).StatusCode);
        Assert.Equal(alarms.Count, vault.Metadata.Events(100).Count(e => e.Kind == "unknown-tenant"));

        // The probe tenant of the connection test is always served.
        Assert.Equal(HttpStatusCode.Created,
            (await worker.PutAsync($"v1/objects/tenants/{Guid.Empty:D}/probe/{Guid.NewGuid():N}", new ByteArrayContent([7]))).StatusCode);
    }

    [Fact]
    public async Task Only_the_admin_role_admits_a_tenant_and_a_tenant_that_left_is_never_admitted_again()
    {
        await using var vault = await RunningVault.StartAsync(admitTenants: false);
        using var workerCertificate = vault.AddClient(VaultRole.Worker);
        using var adminCertificate = vault.AddClient(VaultRole.Admin);
        using var readerCertificate = vault.AddClient(VaultRole.Reader);
        using var workerHttp = vault.Connection(workerCertificate).CreateHttpClient();
        using var adminHttp = vault.Connection(adminCertificate).CreateHttpClient();
        using var readerHttp = vault.Connection(readerCertificate).CreateHttpClient();
        var tenant = Guid.NewGuid();
        var key = $"tenants/{tenant:D}/packs/aa/one.pack";

        // The adapter maps the refusal to its own exception, naming the tenant.
        using var store = new VaultObjectStore(vault.Connection(workerCertificate));
        var refused = await Assert.ThrowsAsync<VaultTenantUnknownException>(() =>
            store.PutAsync(key, new MemoryStream([1]), new Vaulty.Core.Abstractions.ObjectPutOptions(null, FailIfExists: true)));
        Assert.Equal(tenant, refused.TenantId);

        Assert.Equal(HttpStatusCode.Forbidden, (await workerHttp.PostAsync($"v1/tenants/{tenant:D}", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await adminHttp.PostAsync($"v1/tenants/{tenant:D}", null)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await adminHttp.PostAsync($"v1/tenants/{tenant:D}", null)).StatusCode);
        Assert.Contains(vault.Metadata.Events(20), e => e.Kind == "tenant-admitted" && e.Message.Contains(tenant.ToString(), StringComparison.Ordinal));

        await store.PutAsync(key, new MemoryStream([1, 2]), new Vaulty.Core.Abstractions.ObjectPutOptions(null, FailIfExists: true));
        var held = await new VaultApi(readerHttp).TenantAsync(tenant);
        Assert.Equal(("admitted", 1L, 2L), (held!.State, held.Objects, held.Bytes));
        Assert.Contains(await new VaultApi(readerHttp).TenantsAsync(), t => t.Tenant == tenant);
        Assert.Equal(1, (await new VaultApi(readerHttp).StatusAsync()).Tenants);

        // A tenant that left (shredded) stays left: admitting it again is refused, writing too; reading finds nothing.
        Assert.True(vault.Metadata.CloseTenant(tenant, DateTimeOffset.UtcNow));
        await Assert.ThrowsAsync<VaultTenantLeftException>(() => new VaultApi(adminHttp).AdmitTenantAsync(tenant));
        Assert.Equal(VaultTenantState.Left, vault.Metadata.FindTenant(tenant)!.State);
        await Assert.ThrowsAsync<VaultTenantUnknownException>(() =>
            store.PutAsync($"tenants/{tenant:D}/packs/aa/two.pack", new MemoryStream([1]), new Vaulty.Core.Abstractions.ObjectPutOptions(null, FailIfExists: true)));
        Assert.Null(await store.HeadAsync($"tenants/{tenant:D}/packs/aa/missing.pack"));
        Assert.Equal("left", (await new VaultApi(readerHttp).TenantAsync(tenant))!.State);
    }

    [Fact]
    public void An_existing_vault_upgraded_to_tenant_lists_holds_every_tenant_it_has_objects_of()
    {
        using var dirs = new TempVaultDirs();
        var options = dirs.Options();
        Directory.CreateDirectory(options.StateDirectory);
        var (a, b) = (Guid.NewGuid(), Guid.NewGuid());
        var metadata = new MetadataStore(options.MetadataPath);
        foreach (var key in new[] { $"tenants/{a:D}/packs/aa/1.pack", $"tenants/{a:D}/keys/dek-1.json", $"tenants/{b:D}/snapshots/x.snap", "vault/probe" })
        {
            metadata.AddObject(new VaultObject(key, 1, new byte[32], DateTimeOffset.UtcNow, Sealed: true));
        }

        // Back to how a vault of the previous version left it: no list of tenants.
        using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = options.MetadataPath, Pooling = false }.ToString()))
        {
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = "DROP TABLE tenants; DROP TABLE peers; DROP TABLE moves; DROP TABLE alarm_channels; DROP TABLE alarm_channel_status; PRAGMA user_version = 2;";
            command.ExecuteNonQuery();
        }

        var upgraded = new MetadataStore(options.MetadataPath);
        var tenants = upgraded.ListTenants();
        Assert.Equal(new[] { a, b }.Order(), tenants.Select(t => t.Tenant).Order());
        Assert.All(tenants, t => Assert.Equal((VaultTenantState.Admitted, "existing data"), (t.State, t.AdmittedBy)));
        Assert.True(upgraded.KnowsTenant(a));
        Assert.False(upgraded.KnowsTenant(Guid.NewGuid()));
        // Version 4 on top: every tenant holds the whole of itself, no peers, no moves.
        Assert.All(tenants, t => Assert.False(t.Partial));
        Assert.Empty(upgraded.ListPeers());
        Assert.Empty(upgraded.ListMoves());
        Assert.True(upgraded.HoldsObject(a, Guid.NewGuid()));
    }
}
