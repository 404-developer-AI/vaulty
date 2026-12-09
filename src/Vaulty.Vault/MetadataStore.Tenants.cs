using Microsoft.Data.Sqlite;

namespace Vaulty.Vault;

/// <summary>Where a tenant stands on this vault.</summary>
public enum VaultTenantState
{
    /// <summary>The vault holds (or may receive) the tenant's data.</summary>
    Admitted,

    /// <summary>The tenant left this vault (its data was released and its keys shredded); it is never admitted again.</summary>
    Left,
}

/// <summary>A tenant the vault knows.</summary>
public sealed record VaultTenant(Guid Tenant, VaultTenantState State, DateTimeOffset AdmittedAt, string AdmittedBy, DateTimeOffset? ClosedAt);

public sealed partial class MetadataStore
{
    /// <summary>
    /// The probe tenant (all zeroes): the connection test writes its pointer there, so it is always known. It never holds
    /// backup data.
    /// </summary>
    public static readonly Guid ProbeTenant = Guid.Empty;

    /// <summary>True when the vault holds this tenant (admitted and not left). The probe tenant is always known.</summary>
    public bool KnowsTenant(Guid tenant)
    {
        if (tenant == ProbeTenant) return true;
        return FindTenant(tenant) is { State: VaultTenantState.Admitted };
    }

    public VaultTenant? FindTenant(Guid tenant)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT tenant, state, admitted_ms, admitted_by, closed_ms FROM tenants WHERE tenant = $tenant";
        command.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
        using var reader = command.ExecuteReader();
        return reader.Read() ? ReadTenant(reader) : null;
    }

    public IReadOnlyList<VaultTenant> ListTenants()
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT tenant, state, admitted_ms, admitted_by, closed_ms FROM tenants ORDER BY admitted_ms, tenant";
        using var reader = command.ExecuteReader();
        var list = new List<VaultTenant>();
        while (reader.Read()) list.Add(ReadTenant(reader));
        return list;
    }

    /// <summary>
    /// Admits a tenant. Returns the tenant as it now stands: an admitted tenant stays as it was (admitting twice is
    /// harmless), a tenant that left stays left.
    /// </summary>
    public VaultTenant AdmitTenant(Guid tenant, DateTimeOffset at, string by)
    {
        if (tenant == ProbeTenant) throw new ArgumentException("The probe tenant cannot be admitted.", nameof(tenant));
        using (var connection = Open())
        using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                INSERT INTO tenants (tenant, state, admitted_ms, admitted_by) VALUES ($tenant, 'admitted', $at, $by)
                ON CONFLICT (tenant) DO NOTHING
                """;
            command.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
            command.Parameters.AddWithValue("$at", at.ToUnixTimeMilliseconds());
            command.Parameters.AddWithValue("$by", by);
            command.ExecuteNonQuery();
        }
        return FindTenant(tenant)!;
    }

    /// <summary>Records that a tenant left this vault (after its keys were shredded here). False when it was not admitted.</summary>
    public bool CloseTenant(Guid tenant, DateTimeOffset at)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "UPDATE tenants SET state = 'left', closed_ms = $at WHERE tenant = $tenant AND state = 'admitted'";
        command.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
        command.Parameters.AddWithValue("$at", at.ToUnixTimeMilliseconds());
        return command.ExecuteNonQuery() == 1;
    }

    /// <summary>Objects and bytes of one tenant on this vault.</summary>
    public (long Objects, long Bytes) TenantTotals(Guid tenant)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT count(*), coalesce(sum(size), 0) FROM objects WHERE key >= $from AND key < $to";
        var prefix = ObjectKeys.TenantPrefix(tenant);
        command.Parameters.AddWithValue("$from", prefix);
        command.Parameters.AddWithValue("$to", prefix[..^1] + "0");
        using var reader = command.ExecuteReader();
        reader.Read();
        return (reader.GetInt64(0), reader.GetInt64(1));
    }

    private static VaultTenant ReadTenant(SqliteDataReader reader) => new(
        Guid.ParseExact(reader.GetString(0), "D"),
        reader.GetString(1) == "left" ? VaultTenantState.Left : VaultTenantState.Admitted,
        DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(2)),
        reader.GetString(3),
        reader.IsDBNull(4) ? null : DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(4)));
}
