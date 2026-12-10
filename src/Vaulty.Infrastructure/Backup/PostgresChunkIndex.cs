using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using Dapper;
using Npgsql;
using Vaulty.Infrastructure.Database;
using Vaulty.Repository.Engine;
using Vaulty.Repository.Format;

namespace Vaulty.Infrastructure.Backup;

/// <summary>
/// The chunk index of one tenant in PostgreSQL (tables packs and chunk_index). Entries are written in one transaction per
/// pack, after the pack and its index file are stored. Lookups that found a chunk are cached
/// for the lifetime of the index object (one backup activity).
/// A tenant split over several vaults (protected objects moved to another vault) has one index per vault for writing, so
/// a backup never refers to a pack its vault does not hold:
/// <list type="bullet">
/// <item>With <paramref name="vaultId"/>: the index of another vault than the tenant's own (table vault_chunk_index), for
/// the backups of the protected objects that moved there.</item>
/// <item>With <paramref name="write"/>: the index a backup on the tenant's own vault writes with; it leaves out packs
/// that left that vault (vault_moved_packs).</item>
/// <item>Otherwise, for reading: the tenant's own index, then the index of any other vault; the store reads from the
/// vault that holds the pack.</item>
/// </list>
/// </summary>
public sealed class PostgresChunkIndex(NpgsqlDataSource dataSource, Guid organizationId, Guid tenantId, Guid? vaultId = null, bool write = false) : IChunkIndex
{
    private readonly ConcurrentDictionary<ChunkId, ChunkLocation> _known = new();

    private string Lookup => vaultId is not null
        ? """
          SELECT c.pack_id, p.object_key, c."offset", c.length, c.plaintext_length
            FROM vaulty.vault_chunk_index c JOIN vaulty.packs p ON p.id = c.pack_id
           WHERE c.tenant_id = @tenantId AND c.vault_id = @vaultId AND c.chunk_hash = @hash AND p.state <> 'deleted'
          """
        : write
            ? """
              SELECT c.pack_id, p.object_key, c."offset", c.length, c.plaintext_length
                FROM vaulty.chunk_index c JOIN vaulty.packs p ON p.id = c.pack_id
               WHERE c.tenant_id = @tenantId AND c.chunk_hash = @hash AND p.state <> 'deleted'
                 AND NOT EXISTS (SELECT 1 FROM vaulty.vault_moved_packs m WHERE m.pack_id = c.pack_id)
              """
            : """
              SELECT * FROM (
                  SELECT c.pack_id, p.object_key, c."offset", c.length, c.plaintext_length, 0 AS rank
                    FROM vaulty.chunk_index c JOIN vaulty.packs p ON p.id = c.pack_id
                   WHERE c.tenant_id = @tenantId AND c.chunk_hash = @hash AND p.state <> 'deleted'
                  UNION ALL
                  SELECT c.pack_id, p.object_key, c."offset", c.length, c.plaintext_length, 1
                    FROM vaulty.vault_chunk_index c JOIN vaulty.packs p ON p.id = c.pack_id
                   WHERE c.tenant_id = @tenantId AND c.chunk_hash = @hash AND p.state <> 'deleted') found
               ORDER BY rank LIMIT 1
              """;

    public async ValueTask<ChunkLocation?> FindAsync(ChunkId id, CancellationToken cancellationToken = default)
    {
        if (_known.TryGetValue(id, out var cached)) return cached;
        await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
        var row = await session.Connection.QueryFirstOrDefaultAsync<(Guid PackId, string ObjectKey, long Offset, int Length, int PlaintextLength)?>(
            new CommandDefinition(Lookup, new { tenantId, hash = id.Value, vaultId }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
        if (row is not { } r) return null;
        var location = new ChunkLocation(id, RepositoryLayout.PackHashFromKey(r.ObjectKey), r.Offset, r.Length, r.PlaintextLength);
        _known[id] = location;
        return location;
    }

    public async Task AddAsync(PackInfo pack, IReadOnlyList<ChunkLocation> entries, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pack);
        ArgumentNullException.ThrowIfNull(entries);
        await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
        var packId = await session.Connection.ExecuteScalarAsync<Guid>(new CommandDefinition(
            """
            INSERT INTO vaulty.packs (id, organization_id, tenant_id, object_key, size, sha256, state, lock_until)
            VALUES (@id, @organizationId, @tenantId, @key, @size, @sha, 'staged', @lockUntil)
            ON CONFLICT (object_key) DO UPDATE SET lock_until = greatest(vaulty.packs.lock_until, excluded.lock_until)
            RETURNING id
            """, new { id = Guid.CreateVersion7(), organizationId, tenantId, key = pack.ObjectKey, size = pack.Size, sha = pack.Sha256, lockUntil = pack.LockUntil },
            session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);

        // One statement with arrays; a chunk another writer stored meanwhile is skipped, unless the index names a pack that
        // left the tenant's own vault: then it names the pack just written there.
        await session.Connection.ExecuteAsync(new CommandDefinition(
            vaultId is null
                ? """
                  INSERT INTO vaulty.chunk_index (organization_id, tenant_id, chunk_hash, pack_id, "offset", length, plaintext_length)
                  SELECT @organizationId, @tenantId, h, @packId, o, l, p FROM unnest(@hashes, @offsets, @lengths, @plain) AS t(h, o, l, p)
                  ON CONFLICT (tenant_id, chunk_hash) DO UPDATE
                     SET pack_id = excluded.pack_id, "offset" = excluded."offset", length = excluded.length, plaintext_length = excluded.plaintext_length
                   WHERE EXISTS (SELECT 1 FROM vaulty.vault_moved_packs m WHERE m.pack_id = vaulty.chunk_index.pack_id)
                  """
                : """
                  INSERT INTO vaulty.vault_chunk_index (organization_id, tenant_id, vault_id, chunk_hash, pack_id, "offset", length, plaintext_length)
                  SELECT @organizationId, @tenantId, @vaultId, h, @packId, o, l, p FROM unnest(@hashes, @offsets, @lengths, @plain) AS t(h, o, l, p)
                  ON CONFLICT (tenant_id, vault_id, chunk_hash) DO NOTHING
                  """,
            new
            {
                organizationId, tenantId, packId, vaultId, hashes = entries.Select(e => e.Id.Value).ToArray(), offsets = entries.Select(e => e.Offset).ToArray(),
                lengths = entries.Select(e => e.Length).ToArray(), plain = entries.Select(e => e.PlaintextLength).ToArray(),
            }, session.Transaction, cancellationToken: cancellationToken)).ConfigureAwait(false);
        await session.CommitAsync(cancellationToken).ConfigureAwait(false);
        foreach (var entry in entries) _known[entry.Id] = entry;
    }

    public async IAsyncEnumerable<string> PackHashesAsync([EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        await using var session = await OrganizationSession.BeginAsync(dataSource, organizationId, cancellationToken).ConfigureAwait(false);
        var keys = await session.Connection.QueryAsync<string>(new CommandDefinition(
            "SELECT object_key FROM vaulty.packs WHERE tenant_id = @tenantId AND state <> 'deleted'", new { tenantId }, session.Transaction,
            cancellationToken: cancellationToken)).ConfigureAwait(false);
        foreach (var key in keys) yield return RepositoryLayout.PackHashFromKey(key);
    }
}
