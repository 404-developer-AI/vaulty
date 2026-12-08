using System.Diagnostics;
using FsCheck.Xunit;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Xunit.Abstractions;

namespace Vaulty.Vault.Tests;

public sealed class LockModelTests(ITestOutputHelper output)
{
    private static readonly Guid Tenant = Guid.Parse("11111111-2222-3333-4444-555555555555");
    private static readonly DateTimeOffset Start = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private sealed class Vault : IDisposable
    {
        public TempVaultDirs Dirs { get; } = new();
        public FakeTimeProvider Clock { get; } = new(Start);
        public MetadataStore Metadata { get; }
        public FileObjectStore Store { get; }
        public LockService Locks { get; }

        public Vault()
        {
            var options = Dirs.Options();
            Metadata = new MetadataStore(options.MetadataPath);
            Store = new FileObjectStore(options, Metadata, new NoSealer(), Clock, NullLogger<FileObjectStore>.Instance);
            Locks = new LockService(Metadata, Clock);
        }

        public FileObjectStore Reopen() =>
            new(Dirs.Options(), new MetadataStore(Dirs.Options().MetadataPath), new NoSealer(), Clock, NullLogger<FileObjectStore>.Instance);

        public async Task PutAsync(string key) =>
            Assert.True((await Store.PutAsync(key, new MemoryStream([1, 2, 3]), null, CancellationToken.None)).Succeeded, key);

        public void Dispose() => Dirs.Dispose();
    }

    private static string Pack(int i) => $"{ObjectKeys.TenantPrefix(Tenant)}packs/{i % 7:x2}/p{i}.pack";

    private static string SnapshotKey(Guid protectedObject, Guid snapshot) =>
        $"{ObjectKeys.TenantPrefix(Tenant)}snapshots/{protectedObject:D}/{snapshot:D}.snap";

    /// <summary>
    /// Random protected objects with their own retention commit snapshots over shared (deduplicated) packs while time
    /// runs, retentions are lengthened and garbage collection tries to delete every stored object again and again. The
    /// vault's decision for every object always equals an independent model: deletable exactly when no snapshot that
    /// uses it has an end date in the future (or, for content nobody ever claimed, after the grace period).
    /// </summary>
    [Property(MaxTest = 60)]
    public bool The_vault_never_releases_an_object_a_live_snapshot_uses(int seed)
    {
        var random = new Random(seed);
        using var vault = new Vault();
        var objects = Enumerable.Range(0, random.Next(1, 5)).Select(_ => Guid.NewGuid()).ToList();
        var retention = objects.ToDictionary(o => o, _ => TimeSpan.FromDays(random.Next(1, 400)));
        // Model: per stored key its creation time and the end dates of the snapshots (per object) that use it.
        var created = new Dictionary<string, DateTimeOffset>();
        var uses = new Dictionary<string, List<(Guid Object, DateTimeOffset End)>>();
        var nextPack = 0;

        for (var step = 0; step < 40; step++)
        {
            vault.Clock.Advance(TimeSpan.FromHours(random.Next(0, 24 * 45)));
            var now = vault.Clock.GetUtcNow();
            switch (random.Next(4))
            {
                case 0:
                case 1:
                {
                    // A backup: writes a few new packs, reuses some stored ones, commits a snapshot that uses them.
                    var protectedObject = objects[random.Next(objects.Count)];
                    var used = created.Keys.Where(k => ObjectKeys.IsContent(k) && random.Next(3) == 0).ToList();
                    for (var i = random.Next(0, 4); i > 0; i--)
                    {
                        var key = Pack(nextPack++);
                        vault.PutAsync(key).GetAwaiter().GetResult();
                        created[key] = now;
                        used.Add(key);
                    }
                    if (random.Next(5) == 0) break; // an interrupted backup: its packs stay unclaimed
                    var snapshot = Guid.NewGuid();
                    var snapshotKey = SnapshotKey(protectedObject, snapshot);
                    vault.PutAsync(snapshotKey).GetAwaiter().GetResult();
                    created[snapshotKey] = now;
                    used.Add(snapshotKey);
                    var end = now + retention[protectedObject];
                    var (refusal, outcome) = vault.Locks.Claim(Tenant, protectedObject, snapshot, end, used);
                    if (refusal != ClaimRefusal.None || outcome is not { Succeeded: true }) return false;
                    foreach (var key in used)
                    {
                        if (!uses.TryGetValue(key, out var list)) uses[key] = list = [];
                        list.Add((protectedObject, end));
                    }
                    break;
                }
                case 2:
                {
                    // A longer retention for one object: all its end dates move later.
                    var protectedObject = objects[random.Next(objects.Count)];
                    var by = TimeSpan.FromDays(random.Next(1, 120));
                    retention[protectedObject] += by;
                    if (vault.Locks.Extend(Tenant, protectedObject, (long)by.TotalSeconds) is null) return false;
                    foreach (var list in uses.Values)
                    {
                        for (var i = 0; i < list.Count; i++)
                        {
                            if (list[i].Object == protectedObject) list[i] = list[i] with { End = list[i].End + by };
                        }
                    }
                    break;
                }
                default:
                {
                    // The list of what may go matches the model, and so does the decision for every single object.
                    var expectedSet = created.Keys.Where(key => uses.TryGetValue(key, out var l)
                        ? l.Max(u => u.End) <= now
                        : ObjectKeys.IsContent(key) && created[key] + LockRules.UnclaimedGrace <= now).Order(StringComparer.Ordinal).ToList();
                    var listed = vault.Metadata.ListDeletable("", null, 100_000, now, LockRules.UnclaimedGrace);
                    if (!listed.SequenceEqual(expectedSet)) return false;
                    foreach (var key in created.Keys.ToList())
                    {
                        var expected = uses.TryGetValue(key, out var list)
                            ? list.Max(u => u.End) <= now
                            : ObjectKeys.IsContent(key) && created[key] + LockRules.UnclaimedGrace <= now;
                        var decision = vault.Store.DeleteAsync(key, CancellationToken.None).GetAwaiter().GetResult();
                        if (decision.Outcome == DeleteOutcome.Deletable != expected) return false;
                        if (decision.Outcome == DeleteOutcome.Deletable)
                        {
                            created.Remove(key);
                            uses.Remove(key);
                        }
                    }
                    break;
                }
            }
        }
        // Whatever is left is still stored, readable and reported with the right lock.
        return created.Keys.All(k => vault.Store.Head(k) is { } head &&
            head.LockedUntil == (uses.TryGetValue(k, out var list) ? list.Max(u => u.End) : null));
    }

    [Fact]
    public async Task With_different_retentions_in_one_tenant_the_longest_wins()
    {
        using var vault = new Vault();
        var key = Pack(1);
        await vault.PutAsync(key);
        var shortObject = Guid.NewGuid();
        var longObject = Guid.NewGuid();
        Assert.Equal(ClaimRefusal.None, vault.Locks.Claim(Tenant, shortObject, Guid.NewGuid(), Start.AddDays(30), [key]).Refusal);
        Assert.Equal(ClaimRefusal.None, vault.Locks.Claim(Tenant, longObject, Guid.NewGuid(), Start.AddDays(365), [key]).Refusal);
        // A later claim with an earlier date does not shorten anything either.
        Assert.Equal(ClaimRefusal.None, vault.Locks.Claim(Tenant, longObject, Guid.NewGuid(), Start.AddDays(10), [key]).Refusal);

        vault.Clock.Advance(TimeSpan.FromDays(31));
        var locked = await vault.Store.DeleteAsync(key, CancellationToken.None);
        Assert.Equal(DeleteOutcome.Locked, locked.Outcome);
        Assert.Equal(Start.AddDays(365), locked.LockedUntil);

        vault.Clock.Advance(TimeSpan.FromDays(335));
        Assert.Equal(DeleteOutcome.Deletable, (await vault.Store.DeleteAsync(key, CancellationToken.None)).Outcome);
        Assert.Null(vault.Store.Head(key));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(-86400 * 365)]
    public async Task Shortening_through_extend_is_refused_and_changes_nothing(long bySeconds)
    {
        using var vault = new Vault();
        var key = Pack(1);
        await vault.PutAsync(key);
        var protectedObject = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        vault.Locks.Claim(Tenant, protectedObject, snapshot, Start.AddDays(30), [key]);

        Assert.Null(vault.Locks.Extend(Tenant, protectedObject, bySeconds));
        Assert.Throws<ArgumentOutOfRangeException>(() => vault.Metadata.Extend(Tenant, protectedObject, TimeSpan.FromSeconds(bySeconds), Start.AddYears(30)));

        Assert.Equal(Start.AddDays(30), vault.Store.Head(key)!.LockedUntil);
        Assert.Equal(Start.AddDays(30), vault.Metadata.SnapshotRetainUntil(snapshot));
    }

    [Fact]
    public async Task Extend_moves_every_end_date_of_the_object_and_nothing_else()
    {
        using var vault = new Vault();
        var shared = Pack(1);
        var own = Pack(2);
        await vault.PutAsync(shared);
        await vault.PutAsync(own);
        var a = Guid.NewGuid();
        var b = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        vault.Locks.Claim(Tenant, a, snapshot, Start.AddDays(30), [shared, own]);
        vault.Locks.Claim(Tenant, b, Guid.NewGuid(), Start.AddDays(40), [shared]);

        Assert.Equal(2, vault.Locks.Extend(Tenant, a, (long)TimeSpan.FromDays(100).TotalSeconds));

        Assert.Equal(Start.AddDays(130), vault.Store.Head(own)!.LockedUntil);
        Assert.Equal(Start.AddDays(130), vault.Store.Head(shared)!.LockedUntil);
        Assert.Equal(Start.AddDays(130), vault.Metadata.SnapshotRetainUntil(snapshot));
        // Another tenant's object with the same id is never touched.
        Assert.Equal(0, vault.Locks.Extend(Guid.NewGuid(), a, 86400));
    }

    [Fact]
    public async Task Claims_are_refused_for_other_tenants_past_dates_and_missing_keys_and_record_nothing()
    {
        using var vault = new Vault();
        var key = Pack(1);
        await vault.PutAsync(key);
        var protectedObject = Guid.NewGuid();
        var otherTenant = $"tenants/{Guid.NewGuid():D}/packs/00/x.pack";

        Assert.Equal(ClaimRefusal.OtherTenant, vault.Locks.Claim(Tenant, protectedObject, null, Start.AddDays(1), [key, otherTenant]).Refusal);
        Assert.Equal(ClaimRefusal.EndDateNotInFuture, vault.Locks.Claim(Tenant, protectedObject, null, Start, [key]).Refusal);
        Assert.Equal(ClaimRefusal.EndDateTooFar, vault.Locks.Claim(Tenant, protectedObject, null, Start.AddYears(40), [key]).Refusal);
        Assert.Equal(ClaimRefusal.NoKeys, vault.Locks.Claim(Tenant, protectedObject, null, Start.AddDays(1), []).Refusal);
        Assert.Equal(ClaimRefusal.InvalidKey, vault.Locks.Claim(Tenant, protectedObject, null, Start.AddDays(1), ["tenants/../x"]).Refusal);

        var missing = Pack(99);
        var (refusal, outcome) = vault.Locks.Claim(Tenant, protectedObject, Guid.NewGuid(), Start.AddDays(1), [key, missing]);
        Assert.Equal(ClaimRefusal.None, refusal);
        Assert.Equal([missing], outcome!.Missing);
        Assert.Null(vault.Store.Head(key)!.LockedUntil);
    }

    [Fact]
    public async Task Unclaimed_content_goes_after_the_grace_period_and_other_unclaimed_objects_never()
    {
        using var vault = new Vault();
        var pack = Pack(1);
        var dataKey = $"{ObjectKeys.TenantPrefix(Tenant)}keys/dek-1.json";
        var snapshot = SnapshotKey(Guid.NewGuid(), Guid.NewGuid());
        await vault.PutAsync(pack);
        await vault.PutAsync(dataKey);
        await vault.PutAsync(snapshot);

        vault.Clock.Advance(LockRules.UnclaimedGrace - TimeSpan.FromMinutes(1));
        Assert.Equal(DeleteOutcome.Locked, (await vault.Store.DeleteAsync(pack, CancellationToken.None)).Outcome);

        vault.Clock.Advance(TimeSpan.FromDays(3650));
        Assert.Equal(DeleteOutcome.Deletable, (await vault.Store.DeleteAsync(pack, CancellationToken.None)).Outcome);
        var dataKeyDecision = await vault.Store.DeleteAsync(dataKey, CancellationToken.None);
        Assert.Equal(DeleteOutcome.Locked, dataKeyDecision.Outcome);
        Assert.Null(dataKeyDecision.LockedUntil);
        Assert.Equal(DeleteOutcome.Locked, (await vault.Store.DeleteAsync(snapshot, CancellationToken.None)).Outcome);
    }

    [Fact]
    public async Task A_claim_on_an_object_being_deleted_is_refused()
    {
        using var vault = new Vault();
        var key = Pack(1);
        await vault.PutAsync(key);
        vault.Clock.Advance(LockRules.UnclaimedGrace + TimeSpan.FromDays(1));

        // The decision is taken and recorded; the file is not removed yet (as if the vault stopped right here).
        Assert.Equal(DeleteOutcome.Deletable, vault.Metadata.BeginDelete(key, vault.Clock.GetUtcNow(), LockRules.UnclaimedGrace).Outcome);
        var (_, outcome) = vault.Locks.Claim(Tenant, Guid.NewGuid(), null, vault.Clock.GetUtcNow().AddDays(1), [key]);

        Assert.Equal([key], outcome!.Missing);
        Assert.Null(vault.Store.Head(key));
    }

    [Fact]
    public async Task A_deletion_interrupted_after_the_decision_is_finished_at_restart()
    {
        using var vault = new Vault();
        var key = Pack(1);
        await vault.PutAsync(key);
        vault.Clock.Advance(LockRules.UnclaimedGrace + TimeSpan.FromDays(1));
        vault.Metadata.BeginDelete(key, vault.Clock.GetUtcNow(), LockRules.UnclaimedGrace);
        var path = ObjectKeys.PathOf(vault.Dirs.Options().DataRoot, key);
        Assert.True(File.Exists(path));

        var report = await vault.Reopen().RecoverAsync(CancellationToken.None);

        Assert.False(File.Exists(path));
        Assert.Empty(vault.Metadata.DeletingKeys());
        Assert.Equal(0, report.ObjectsRecorded);
        // The key is free again: a new backup may store it.
        await vault.PutAsync(key);
    }

    /// <summary>
    /// One touch of 100,000 objects in one call. The bound is generous for a shared CI runner; the measured time goes into
    /// the test output for the work package report.
    /// </summary>
    [Fact]
    public void A_touch_of_100000_objects_in_one_call_stays_under_the_bound()
    {
        using var vault = new Vault();
        var keys = Enumerable.Range(0, LockRules.MaxKeysPerCall).Select(Pack).ToList();
        using (var connection = new SqliteConnection($"Data Source={vault.Dirs.Options().MetadataPath}"))
        {
            connection.Open();
            using var transaction = connection.BeginTransaction();
            using var insert = connection.CreateCommand();
            insert.Transaction = transaction;
            insert.CommandText = "INSERT INTO objects (key, size, sha256, created_ms, sealed, content) VALUES ($key, 1, x'00', $created, 1, 1)";
            var keyParameter = insert.Parameters.Add("$key", SqliteType.Text);
            insert.Parameters.AddWithValue("$created", Start.ToUnixTimeMilliseconds());
            foreach (var key in keys)
            {
                keyParameter.Value = key;
                insert.ExecuteNonQuery();
            }
            transaction.Commit();
        }
        var protectedObject = Guid.NewGuid();

        var first = Stopwatch.StartNew();
        var (refusal, outcome) = vault.Locks.Claim(Tenant, protectedObject, null, Start.AddDays(30), keys);
        first.Stop();
        var again = Stopwatch.StartNew();
        vault.Locks.Claim(Tenant, protectedObject, null, Start.AddDays(31), keys);
        again.Stop();

        output.WriteLine($"touch of {keys.Count} objects: first {first.ElapsedMilliseconds} ms, again {again.ElapsedMilliseconds} ms");
        Assert.Equal(ClaimRefusal.None, refusal);
        Assert.Equal(keys.Count, outcome!.Claimed);
        Assert.True(first.Elapsed < TimeSpan.FromSeconds(5), $"first touch took {first.ElapsedMilliseconds} ms");
        Assert.True(again.Elapsed < TimeSpan.FromSeconds(5), $"second touch took {again.ElapsedMilliseconds} ms");
        Assert.Equal(Start.AddDays(31), vault.Store.Head(keys[^1])!.LockedUntil);
    }
}
