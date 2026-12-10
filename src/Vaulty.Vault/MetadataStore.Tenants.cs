using Microsoft.Data.Sqlite;

namespace Vaulty.Vault;

/// <summary>Where a tenant stands on this vault.</summary>
public enum VaultTenantState
{
    /// <summary>The vault holds (or may receive) the tenant's data.</summary>
    Admitted,

    /// <summary>The tenant left this vault (its data was released and its keys shredded); it is never admitted again.</summary>
    Left,

    /// <summary>A move of the tenant to this vault is under way: the vault takes in its data, and serves nobody for it until the move completes.</summary>
    Receiving,

    /// <summary>
    /// The tenant moved to another vault, with that vault's signed receipt: this vault serves it no more, and its copy here
    /// may be removed by garbage collection. A later move can bring it back.
    /// </summary>
    Moved,
}

/// <summary>A tenant the vault knows.</summary>
/// <param name="Partial">The vault holds only the protected objects that moved here, not the whole tenant.</param>
public sealed record VaultTenant(Guid Tenant, VaultTenantState State, DateTimeOffset AdmittedAt, string AdmittedBy, DateTimeOffset? ClosedAt,
    bool Partial = false);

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
        command.CommandText = $"SELECT {TenantColumns} FROM tenants WHERE tenant = $tenant";
        command.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
        using var reader = command.ExecuteReader();
        return reader.Read() ? ReadTenant(reader) : null;
    }

    public IReadOnlyList<VaultTenant> ListTenants()
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {TenantColumns} FROM tenants ORDER BY admitted_ms, tenant";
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

    private const string TenantColumns = "tenant, state, admitted_ms, admitted_by, closed_ms, scope";

    internal static string Name(VaultTenantState state) => state switch
    {
        VaultTenantState.Left => "left",
        VaultTenantState.Receiving => "receiving",
        VaultTenantState.Moved => "moved",
        _ => "admitted",
    };

    private static VaultTenantState ParseTenantState(string value) => value switch
    {
        "left" => VaultTenantState.Left,
        "receiving" => VaultTenantState.Receiving,
        "moved" => VaultTenantState.Moved,
        "admitted" => VaultTenantState.Admitted,
        // A state this version does not know (written by hand or by a newer version) never lets anything through.
        _ => VaultTenantState.Left,
    };

    private static VaultTenant ReadTenant(SqliteDataReader reader) => new(
        Guid.ParseExact(reader.GetString(0), "D"),
        ParseTenantState(reader.GetString(1)),
        DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(2)),
        reader.GetString(3),
        reader.IsDBNull(4) ? null : DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(4)),
        reader.GetString(5) == "partial");

    /// <summary>
    /// Whether this vault holds a protected object of a tenant it holds: the last completed move of the object decides (to
    /// here: yes, away: no); without one, a vault that holds the whole tenant holds all its objects.
    /// </summary>
    public bool HoldsObject(Guid tenant, Guid protectedObject)
    {
        if (tenant == ProbeTenant) return true;
        if (FindTenant(tenant) is not { State: VaultTenantState.Admitted } known) return false;
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT direction FROM moves WHERE tenant = $tenant AND protected_object = $object AND status = 'completed'
            ORDER BY closed_ms DESC, id DESC LIMIT 1
            """;
        command.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
        command.Parameters.AddWithValue("$object", protectedObject.ToString("D"));
        return command.ExecuteScalar() switch
        {
            "in" => true,
            "out" => false,
            _ => !known.Partial,
        };
    }

    /// <summary>The protected objects of a tenant whose last completed move went in the given direction (in: they are here; out: they left).</summary>
    public IReadOnlyList<Guid> ObjectsMoved(Guid tenant, string direction)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT m.protected_object FROM moves m
            WHERE m.tenant = $tenant AND m.protected_object IS NOT NULL AND m.status = 'completed' AND m.direction = $direction
              AND NOT EXISTS (SELECT 1 FROM moves l WHERE l.tenant = m.tenant AND l.protected_object = m.protected_object AND l.status = 'completed'
                              AND (l.closed_ms > m.closed_ms OR (l.closed_ms = m.closed_ms AND l.id > m.id)))
            ORDER BY m.protected_object
            """;
        command.Parameters.AddWithValue("$tenant", tenant.ToString("D"));
        command.Parameters.AddWithValue("$direction", direction);
        using var reader = command.ExecuteReader();
        var list = new List<Guid>();
        while (reader.Read()) list.Add(Guid.Parse(reader.GetString(0)));
        return list;
    }
}
