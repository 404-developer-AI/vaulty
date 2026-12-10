using System.Security.Cryptography;
using Dapper;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Vaulty.Core.Abstractions;
using Vaulty.Core.Crypto;
using Vaulty.Infrastructure.Backup;
using Vaulty.Infrastructure.Database;
using Vaulty.Infrastructure.Secrets;
using Vaulty.Infrastructure.Storage;
using Vaulty.Integration.Tests.Database;
using Vaulty.Vault;

namespace Vaulty.Integration.Tests.Storage;

/// <summary>A disk whose size and free space the test sets.</summary>
internal sealed class FakeDisk(long total, double usedFraction) : IDiskSpace
{
    public long Total { get; set; } = total;
    public double UsedFraction { get; set; } = usedFraction;

    public (long FreeBytes, long TotalBytes) Measure() => ((long)(Total * (1 - UsedFraction)), Total);
}

public sealed class VaultPlacementRulesTests
{
    private static VaultCapacity Capacity(string name, long total, double used, int tenants = 0) =>
        new(new VaultSettings("vault.example.com:8475", name, new string('a', 64), DateTimeOffset.UtcNow, new Dictionary<string, string>()) { Id = Guid.NewGuid() }, total, (long)(total * (1 - used)), tenants);

    [Fact]
    public void A_vault_on_an_older_release_gets_a_warning_with_the_update_command_and_an_equal_newer_or_unreachable_one_none()
    {
        var older = Capacity("vault1", 1L << 40, 0.1) with { Version = "0.0.1" };
        var alert = VaultPlacement.VersionAlert(older);
        Assert.NotNull(alert);
        Assert.Equal("warning", alert.Value.Severity);
        Assert.Contains("runs 0.0.1", alert.Value.Message, StringComparison.Ordinal);
        Assert.Contains($"vaulty update --to {Vaulty.Core.ProductInfo.Version}", alert.Value.Message, StringComparison.Ordinal);
        Assert.Null(VaultPlacement.VersionAlert(older with { Version = Vaulty.Core.ProductInfo.Version }));
        Assert.Null(VaultPlacement.VersionAlert(older with { Version = "999.0.0" }));
        Assert.Null(VaultPlacement.VersionAlert(older with { Version = null }));
        Assert.Null(VaultPlacement.VersionAlert(older with { Error = "connection refused" }));
    }

    [Theory]
    [InlineData(0.0, VaultFillLevel.Accepting)]
    [InlineData(0.799, VaultFillLevel.Accepting)]
    [InlineData(0.80, VaultFillLevel.Full)]
    [InlineData(0.849, VaultFillLevel.Full)]
    [InlineData(0.85, VaultFillLevel.Move)]
    [InlineData(0.90, VaultFillLevel.AddVault)]
    [InlineData(1.0, VaultFillLevel.AddVault)]
    public void Fill_levels_follow_the_thresholds(double used, VaultFillLevel level) => Assert.Equal(level, VaultPlacementRules.LevelOf(used));

    [Fact]
    public void A_new_tenant_goes_to_the_vault_with_the_most_free_bytes_below_the_threshold()
    {
        // The largest free space wins, not the lowest percentage: a big vault at 60 % has more room than a small one at 10 %.
        var small = Capacity("small", 1_000, 0.10);
        var big = Capacity("big", 100_000, 0.60);
        var fullButHuge = Capacity("full", 10_000_000, 0.81);
        Assert.Same(big, VaultPlacementRules.ChooseForNewTenant([small, big, fullButHuge]));
        Assert.Same(small, VaultPlacementRules.ChooseForNewTenant([small, fullButHuge]));
        Assert.Null(VaultPlacementRules.ChooseForNewTenant([fullButHuge]));
        Assert.Null(VaultPlacementRules.ChooseForNewTenant([small with { Error = "cannot be reached" }]));
    }
}

/// <summary>Two local vaults behind one Vaulty: placement, the threshold, and a changed placement list.</summary>
public sealed class VaultPlacementTests(PostgresDatabase db) : IClassFixture<PostgresDatabase>
{
    private sealed class Rig : IAsyncDisposable
    {
        public required LocalVault A { get; init; }
        public required LocalVault B { get; init; }
        public required FakeDisk DiskA { get; init; }
        public required FakeDisk DiskB { get; init; }
        public required NpgsqlDataSource DataSource { get; init; }
        public required StorageClientFactory Factory { get; init; }
        public required StorageSettings Settings { get; init; }

        public VaultSettings VaultA => Settings.AllVaults.Single(v => v.Address.Contains(A.Address, StringComparison.Ordinal));
        public VaultSettings VaultB => Settings.AllVaults.Single(v => v.Address.Contains(B.Address, StringComparison.Ordinal));

        public VaultPlacement NewPlacement() => new(DataSource, Factory, TimeProvider.System, NullLogger<VaultPlacement>.Instance);

        public async ValueTask DisposeAsync()
        {
            await A.DisposeAsync();
            await B.DisposeAsync();
            await DataSource.DisposeAsync();
        }
    }

    private async Task<Rig> StartAsync(double usedA, double usedB)
    {
        var diskA = new FakeDisk(1L << 40, usedA);
        var diskB = new FakeDisk(1L << 40, usedB);
        var a = await LocalVault.StartAsync(disk: diskA);
        var b = await LocalVault.StartAsync(disk: diskB);
        var dataSource = VaultyDataSource.Create(db.Api);
        var secrets = new PostgresSecretStore(dataSource, new SecretCipher(RandomNumberGenerator.GetBytes(32), "host-a"), TimeProvider.System, TimeSpan.Zero);
        var settings = new PlatformSettings(dataSource);
        await using (var owner = new NpgsqlConnection(db.Admin))
        {
            // Every test starts without storage settings or placements of an earlier one.
            await owner.ExecuteAsync("DELETE FROM vaulty.platform_settings WHERE key = @key; DELETE FROM vaulty.vault_placements;",
                new { key = StorageSettings.SettingKey });
        }
        var factory = new StorageClientFactory(settings, secrets, TimeProvider.System);
        var setup = new VaultSetup(settings, secrets, factory, TimeProvider.System, NullLogger<VaultSetup>.Instance);
        await setup.PairAsync(a.Address, PairingService.Open(a.Metadata, DateTimeOffset.UtcNow).Code, "user:test");
        var paired = await setup.PairAsync(b.Address, PairingService.Open(b.Metadata, DateTimeOffset.UtcNow).Code, "user:test");
        Assert.Equal(2, paired.AllVaults.Count);
        Assert.True(paired.Ready, string.Join("; ", paired.LastTest!.Checks.Where(c => !c.Passed).Select(c => $"{c.Name}: {c.Detail}")));
        return new Rig { A = a, B = b, DiskA = diskA, DiskB = diskB, DataSource = dataSource, Factory = factory, Settings = paired };
    }

    private async Task<(Guid Org, Guid Tenant)> SeedTenantAsync(Guid? org = null)
    {
        await using var owner = new NpgsqlConnection(db.Admin);
        var organization = org ?? Guid.NewGuid();
        var (customer, tenant) = (Guid.NewGuid(), Guid.NewGuid());
        if (org is null) await owner.ExecuteAsync("INSERT INTO vaulty.organizations (id, name) VALUES (@organization, 'O')", new { organization });
        await owner.ExecuteAsync("""
            INSERT INTO vaulty.customers (id, organization_id, code, name) VALUES (@customer, @organization, @code, 'C');
            INSERT INTO vaulty.tenants (id, organization_id, customer_id, entra_tenant_id, display_name) VALUES (@tenant, @organization, @customer, @entra, 'T');
            """, new { organization, customer, code = $"C{tenant:N}"[..10], tenant, entra = Guid.NewGuid() });
        return (organization, tenant);
    }

    private async Task<List<(string Kind, string Severity, Guid? Tenant)>> OpenAlertsAsync()
    {
        await using var owner = new NpgsqlConnection(db.Admin);
        return (await owner.QueryAsync<(string, string, Guid?)>(
            "SELECT kind, severity, tenant_id FROM vaulty.alerts WHERE resolved_at IS NULL AND kind LIKE 'vault.%' ORDER BY created_at")).ToList();
    }

    [PostgresFact]
    public async Task New_tenants_go_to_the_vault_with_the_most_free_space_and_a_vault_above_the_threshold_takes_none()
    {
        await using var rig = await StartAsync(usedA: 0.40, usedB: 0.20);
        var placement = rig.NewPlacement();
        var stores = new VaultStores(rig.Factory, placement);
        var (org, first) = await SeedTenantAsync();

        // B has the most free space: the tenant is placed there, admitted there and only there, and written there.
        var store = await stores.ForTenantAsync(first, VaultRoleNames.Worker, place: true, default);
        await store.PutAsync($"tenants/{first:D}/keys/dek-1.json", new MemoryStream([1, 2, 3]), new ObjectPutOptions(null));
        Assert.True(rig.B.Metadata.KnowsTenant(first));
        Assert.False(rig.A.Metadata.KnowsTenant(first));
        Assert.Equal(1, rig.B.Metadata.TenantTotals(first).Objects);
        var listed = Assert.Single(await placement.ListAsync(org));
        Assert.Equal((first, rig.VaultB.Id, "new-tenant"), (listed.TenantId, listed.VaultId, listed.Reason));

        // B fills to 82 %: above the threshold, so the next tenant goes to A; the first one stays on B.
        rig.DiskB.UsedFraction = 0.82;
        var (_, second) = await SeedTenantAsync(org);
        Assert.Equal(rig.VaultA.Id, (await placement.VaultOfAsync(second, place: true))!.Id);
        Assert.True(rig.A.Metadata.KnowsTenant(second));
        Assert.False(rig.B.Metadata.KnowsTenant(second));
        Assert.Equal(rig.VaultB.Id, (await rig.NewPlacement().VaultOfAsync(first, place: true))!.Id);

        // A at 81 % too: no vault takes a new tenant; nothing is admitted anywhere and the platform asks for another vault.
        rig.DiskA.UsedFraction = 0.81;
        var (_, third) = await SeedTenantAsync(org);
        await Assert.ThrowsAsync<VaultPlacementException>(() => placement.VaultOfAsync(third, place: true));
        Assert.False(rig.A.Metadata.KnowsTenant(third) || rig.B.Metadata.KnowsTenant(third));
        Assert.Contains(await OpenAlertsAsync(), a => a is { Kind: "vault.capacity.no-room", Severity: "critical" });

        // Capacity alerts per vault: 85 % asks to move tenants (warning), 90 % to add a vault (critical).
        rig.DiskA.UsedFraction = 0.86;
        rig.DiskB.UsedFraction = 0.91;
        await placement.CheckCapacityAsync();
        var alerts = await OpenAlertsAsync();
        Assert.Contains(alerts, a => a.Kind == $"vault.capacity.{rig.VaultA.Id:N}" && a.Severity == "warning");
        Assert.Contains(alerts, a => a.Kind == $"vault.capacity.{rig.VaultB.Id:N}" && a.Severity == "critical");
        // Both vaults run this same release: no version warning.
        Assert.DoesNotContain(alerts, a => a.Kind.StartsWith(VaultPlacement.VersionAlertKind, StringComparison.Ordinal));

        // Room again: the alerts close.
        rig.DiskA.UsedFraction = 0.30;
        rig.DiskB.UsedFraction = 0.30;
        await placement.CheckCapacityAsync();
        Assert.DoesNotContain(await OpenAlertsAsync(), a => a.Kind.StartsWith("vault.capacity", StringComparison.Ordinal));
    }

    [PostgresFact]
    public async Task A_changed_placement_list_leads_to_a_refusal_and_an_alert_never_to_data_loss()
    {
        await using var rig = await StartAsync(usedA: 0.10, usedB: 0.50);
        var (org, tenant) = await SeedTenantAsync();
        var stores = new VaultStores(rig.Factory, rig.NewPlacement());
        var key = $"tenants/{tenant:D}/packs/aa/one.pack";
        var worker = await stores.ForTenantAsync(tenant, VaultRoleNames.Worker, place: true, default);
        await worker.PutAsync(key, new MemoryStream([4, 5, 6]), new ObjectPutOptions(null));
        Assert.True(rig.A.Metadata.KnowsTenant(tenant));
        await using (var owner = new NpgsqlConnection(db.Admin))
        {
            // Vaulty now holds backups of the tenant.
            await owner.ExecuteAsync("""
                INSERT INTO vaulty.packs (id, organization_id, tenant_id, object_key, size, state, lock_until)
                VALUES (gen_random_uuid(), @org, @tenant, @key, 3, 'committed', now() + interval '30 days')
                """, new { org, tenant, key });
            // Someone points the tenant at the other vault.
            Assert.Equal(1, await owner.ExecuteAsync("UPDATE vaulty.vault_placements SET vault_id = @b WHERE tenant_id = @tenant",
                new { b = rig.VaultB.Id, tenant }));
        }

        // A fresh service believes the list, and the wrongly named vault refuses: writing, reading and listing.
        var placement = rig.NewPlacement();
        var misled = new VaultStores(rig.Factory, placement);
        var write = await misled.ForTenantAsync(tenant, VaultRoleNames.Worker, place: true, default);
        await Assert.ThrowsAsync<VaultTenantUnknownException>(() =>
            write.PutAsync($"tenants/{tenant:D}/packs/bb/two.pack", new MemoryStream([7]), new ObjectPutOptions(null)));
        var read = await misled.ForTenantAsync(tenant, VaultRoleNames.Reader, place: false, default);
        await Assert.ThrowsAsync<VaultTenantUnknownException>(() => read.HeadAsync(key));
        await Assert.ThrowsAsync<VaultTenantUnknownException>(async () =>
        {
            await foreach (var _ in read.ListAsync($"tenants/{tenant:D}/")) { }
        });

        // Both sides raised the alarm: the vault on its own channel, Vaulty as a critical alert on the tenant.
        Assert.Contains(rig.B.Metadata.Events(50), e => e.Kind == "unknown-tenant" && e.Severity == "critical");
        Assert.Contains(await OpenAlertsAsync(), a => a.Kind == VaultPlacement.AlertKind && a.Severity == "critical" && a.Tenant == tenant);

        // Nothing was lost or created: the data is on A as it was, B holds nothing of the tenant.
        Assert.Equal(1, rig.A.Metadata.TenantTotals(tenant).Objects);
        Assert.Equal(0, rig.B.Metadata.TenantTotals(tenant).Objects);
        Assert.False(rig.B.Metadata.KnowsTenant(tenant));

        // The check names the difference; repairing makes the list follow the vaults, and writing works again, on A.
        var check = await placement.CheckAsync(org);
        var mismatch = Assert.Single(check.Mismatches);
        Assert.Equal(("wrong-vault", rig.VaultB.Id, rig.VaultA.Id), (mismatch.Problem, mismatch.ListedVault!.Value, Assert.Single(mismatch.HeldBy)));
        Assert.Equal(1, await placement.RepairAsync(org, "user:test"));
        Assert.Empty((await placement.CheckAsync(org)).Mismatches);
        Assert.DoesNotContain(await OpenAlertsAsync(), a => a.Kind == VaultPlacement.AlertKind && a.Tenant == tenant);
        var repaired = await misled.ForTenantAsync(tenant, VaultRoleNames.Worker, place: true, default);
        await repaired.PutAsync($"tenants/{tenant:D}/packs/bb/two.pack", new MemoryStream([7]), new ObjectPutOptions(null));
        Assert.Equal(2, rig.A.Metadata.TenantTotals(tenant).Objects);

        // A removed row is restored from the vault that holds the tenant, with a warning, never placed anew.
        await using (var owner = new NpgsqlConnection(db.Admin))
        {
            await owner.ExecuteAsync("DELETE FROM vaulty.vault_placements WHERE tenant_id = @tenant", new { tenant });
        }
        var restored = rig.NewPlacement();
        Assert.Equal(rig.VaultA.Id, (await restored.VaultOfAsync(tenant, place: true))!.Id);
        Assert.Equal("found-on-vault", Assert.Single(await restored.ListAsync(org)).Reason);
        Assert.Contains(await OpenAlertsAsync(), a => a.Kind == VaultPlacement.AlertKind && a.Severity == "warning" && a.Tenant == tenant);

        // A tenant with backups that no vault holds is refused, not placed anew on an empty vault.
        var (_, orphan) = await SeedTenantAsync(org);
        await using (var owner = new NpgsqlConnection(db.Admin))
        {
            await owner.ExecuteAsync("""
                INSERT INTO vaulty.packs (id, organization_id, tenant_id, object_key, size, state, lock_until)
                VALUES (gen_random_uuid(), @org, @orphan, @key, 3, 'committed', now() + interval '30 days')
                """, new { org, orphan, key = $"tenants/{orphan:D}/packs/aa/x.pack" });
        }
        await Assert.ThrowsAsync<VaultPlacementException>(() => restored.VaultOfAsync(orphan, place: true));
        Assert.False(rig.A.Metadata.KnowsTenant(orphan) || rig.B.Metadata.KnowsTenant(orphan));
    }
}
