using System.Security.Cryptography;
using Microsoft.Extensions.Logging;

namespace Vaulty.Vault;

/// <summary>Why a write was refused.</summary>
public enum PutRefusal
{
    None,
    InvalidKey,
    AlreadyExists,
    TooLarge,
    HashMismatch,

    /// <summary>Replacing was asked for an object that is not a pointer, or a pointer is too large.</summary>
    NotReplaceable,
}

public sealed record PutResult(PutRefusal Refusal, VaultObject? Object)
{
    public bool Succeeded => Refusal == PutRefusal.None;
}

/// <summary>The points of a write where a crash is simulated in tests.</summary>
internal enum PutStage
{
    TempWritten,
    TempFlushed,
    Renamed,
    DirectoryFlushed,
    Recorded,
    Sealed,
}

/// <summary>Thrown by the test hook to stop a write as a crash would: nothing after it runs, no clean-up.</summary>
internal sealed class SimulatedCrashException(PutStage stage) : Exception($"Simulated crash after {stage}.")
{
    public PutStage Stage { get; } = stage;
}

/// <summary>
/// Objects as files under the data root. A write goes to a temporary file in the same file system, is flushed, renamed
/// to its final name without overwriting and the directory is flushed: the object exists only from the rename on, and
/// then completely. Only after that is it recorded and sealed. After a crash <see cref="RecoverAsync"/> removes
/// temporary files and records and seals objects whose write was interrupted after the rename.
/// </summary>
public sealed class FileObjectStore
{
    private readonly VaultOptions _options;
    private readonly MetadataStore _metadata;
    private readonly IObjectSealer _sealer;
    private readonly TimeProvider _clock;
    private readonly ILogger _logger;

    internal Func<PutStage, ValueTask>? CrashHook { get; set; }

    private readonly IKeyVolumes _keyVolumes;

    public FileObjectStore(VaultOptions options, MetadataStore metadata, IObjectSealer sealer, TimeProvider clock, ILogger<FileObjectStore> logger,
        IKeyVolumes? keyVolumes = null)
    {
        _keyVolumes = keyVolumes ?? new NoKeyVolumes();
        _options = options;
        _metadata = metadata;
        _sealer = sealer;
        _clock = clock;
        _logger = logger;
        Directory.CreateDirectory(options.DataRoot);
        Directory.CreateDirectory(options.TempDirectory);
    }

    private async ValueTask Reached(PutStage stage)
    {
        if (CrashHook is { } hook) await hook(stage).ConfigureAwait(false);
    }

    public async Task<PutResult> PutAsync(string key, Stream content, byte[]? expectedSha256, CancellationToken cancellationToken,
        bool replacePointer = false)
    {
        if (!ObjectKeys.IsValid(key)) return new PutResult(PutRefusal.InvalidKey, null);
        if (replacePointer) return await ReplacePointerAsync(key, content, cancellationToken).ConfigureAwait(false);
        var path = ObjectKeys.PathOf(_options.DataRoot, key);
        if (File.Exists(path)) return new PutResult(PutRefusal.AlreadyExists, null);

        var temp = Path.Combine(_options.TempDirectory, $"{Guid.NewGuid():N}.part");
        var crashed = false;
        try
        {
            byte[] sha;
            long size;
            await using (var file = new FileStream(temp, PrivateFile.CreateOptions(FileOptions.Asynchronous)))
            {
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                var buffer = new byte[81920];
                size = 0;
                int read;
                while ((read = await content.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
                {
                    size += read;
                    if (size > _options.MaxObjectBytes) return new PutResult(PutRefusal.TooLarge, null);
                    hash.AppendData(buffer, 0, read);
                    await file.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                }
                sha = hash.GetHashAndReset();
                await Reached(PutStage.TempWritten).ConfigureAwait(false);
                file.Flush(flushToDisk: true);
            }
            await Reached(PutStage.TempFlushed).ConfigureAwait(false);
            if (expectedSha256 is not null && !CryptographicOperations.FixedTimeEquals(expectedSha256, sha))
            {
                return new PutResult(PutRefusal.HashMismatch, null);
            }

            // A tenant's key files go on its own key volume, created before the first one.
            if (ObjectKeys.IsKeyFile(key, out var keyTenant))
            {
                // The tenant's directory is made here, by the service, so it owns it; the key helper then adds only the
                // mount point of the key volume inside it.
                Directory.CreateDirectory(Path.Combine(_options.DataRoot, "tenants", keyTenant.ToString("D")));
                await _keyVolumes.EnsureAsync(keyTenant, cancellationToken).ConfigureAwait(false);
            }
            var directory = Path.GetDirectoryName(path)!;
            Directory.CreateDirectory(directory);
            try
            {
                // Without overwrite: when two writes race, exactly one wins and the other is told the key exists.
                File.Move(temp, path, overwrite: false);
            }
            catch (IOException) when (File.Exists(path))
            {
                return new PutResult(PutRefusal.AlreadyExists, null);
            }
            await Reached(PutStage.Renamed).ConfigureAwait(false);
            Durability.FlushDirectory(directory);
            await Reached(PutStage.DirectoryFlushed).ConfigureAwait(false);

            var stored = new VaultObject(key, size, sha, _clock.GetUtcNow(), Sealed: false);
            _metadata.AddObject(stored);
            await Reached(PutStage.Recorded).ConfigureAwait(false);
            stored = await SealAsync(stored, cancellationToken).ConfigureAwait(false);
            await Reached(PutStage.Sealed).ConfigureAwait(false);
            return new PutResult(PutRefusal.None, stored);
        }
        catch (SimulatedCrashException)
        {
            crashed = true;
            throw;
        }
        finally
        {
            // A real crash leaves the temporary file behind; RecoverAsync removes it at the next start.
            if (!crashed && File.Exists(temp)) File.Delete(temp);
        }
    }

    /// <summary>
    /// Replaces a pointer file: written to a temporary file, flushed and renamed over the old one, so a reader sees the old
    /// or the new content, never a mix. Pointers are never sealed.
    /// </summary>
    private async Task<PutResult> ReplacePointerAsync(string key, Stream content, CancellationToken cancellationToken)
    {
        if (!ObjectKeys.IsPointer(key)) return new PutResult(PutRefusal.NotReplaceable, null);
        var buffer = new MemoryStream();
        var chunk = new byte[ObjectKeys.MaxPointerBytes + 1];
        int read;
        while ((read = await content.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
        {
            buffer.Write(chunk, 0, read);
            if (buffer.Length > ObjectKeys.MaxPointerBytes) return new PutResult(PutRefusal.NotReplaceable, null);
        }
        var bytes = buffer.ToArray();
        var path = ObjectKeys.PathOf(_options.DataRoot, key);
        var temp = Path.Combine(_options.TempDirectory, $"{Guid.NewGuid():N}.part");
        try
        {
            await using (var file = new FileStream(temp, PrivateFile.CreateOptions(FileOptions.None)))
            {
                await file.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
                file.Flush(flushToDisk: true);
            }
            var directory = Path.GetDirectoryName(path)!;
            Directory.CreateDirectory(directory);
            File.Move(temp, path, overwrite: true);
            Durability.FlushDirectory(directory);
        }
        finally
        {
            if (File.Exists(temp)) File.Delete(temp);
        }
        var stored = new VaultObject(key, bytes.Length, SHA256.HashData(bytes), _clock.GetUtcNow(), Sealed: false);
        _metadata.PutPointer(stored);
        return new PutResult(PutRefusal.None, stored);
    }

    private async Task<VaultObject> SealAsync(VaultObject stored, CancellationToken cancellationToken)
    {
        if (!_sealer.Enabled || ObjectKeys.IsPointer(stored.Key)) return stored;
        try
        {
            await _sealer.SealAsync(stored.Key, cancellationToken).ConfigureAwait(false);
            _metadata.MarkSealed(stored.Key);
            return stored with { Sealed = true };
        }
        catch (IOException ex)
        {
            // The object is stored and complete; it is sealed again at the next start and counted as unsealed until then.
            _logger.LogError(ex, "Object {Key} is stored but could not be sealed", stored.Key);
            return stored;
        }
    }

    /// <summary>
    /// Deletes an object when the lock rules allow it now. The decision and marking happen in one transaction; then the
    /// flag is cleared, the file removed and the directory flushed. A crash in between is finished by <see cref="RecoverAsync"/>.
    /// </summary>
    public async Task<DeleteDecision> DeleteAsync(string key, CancellationToken cancellationToken)
    {
        if (!ObjectKeys.IsValid(key)) return new DeleteDecision(DeleteOutcome.NotFound, null);
        // While the clock is not trusted, nothing is deleted.
        if (_clock is TrustedClock { IsSuspicious: true }) return new DeleteDecision(DeleteOutcome.Locked, null);
        var decision = _metadata.BeginDelete(key, _clock.GetUtcNow(), LockRules.UnclaimedGrace);
        if (decision.Outcome != DeleteOutcome.Deletable) return decision;
        await RemoveFileAsync(key, cancellationToken).ConfigureAwait(false);
        return decision;
    }

    private async Task RemoveFileAsync(string key, CancellationToken cancellationToken)
    {
        var path = ObjectKeys.PathOf(_options.DataRoot, key);
        if (File.Exists(path))
        {
            await _sealer.UnsealAsync(key, cancellationToken).ConfigureAwait(false);
            File.Delete(path);
            Durability.FlushDirectory(Path.GetDirectoryName(path)!);
        }
        _metadata.FinishDelete(key);
        _logger.LogInformation("Deleted object {Key}", key);
    }

    public VaultObject? Head(string key) => ObjectKeys.IsValid(key) ? _metadata.FindObject(key) : null;

    /// <summary>Opens a stored object for reading, or null when it does not exist.</summary>
    public FileStream? Open(string key)
    {
        if (!ObjectKeys.IsValid(key) || _metadata.FindObject(key) is null) return null;
        var path = ObjectKeys.PathOf(_options.DataRoot, key);
        try
        {
            return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, FileOptions.Asynchronous);
        }
        catch (FileNotFoundException)
        {
            _logger.LogCritical("Object {Key} is recorded but its file is missing", key);
            return null;
        }
    }

    public IReadOnlyList<VaultObject> List(string prefix, string? after, int limit) => _metadata.ListObjects(prefix, after, limit);

    /// <summary>
    /// Run at start: removes temporary files of interrupted writes, records objects whose write was interrupted after the
    /// rename (their file is complete), and seals what is recorded but not sealed.
    /// </summary>
    public async Task<RecoveryReport> RecoverAsync(CancellationToken cancellationToken)
    {
        // Deletions the vault decided but did not finish: finish them before anything is re-recorded.
        foreach (var key in _metadata.DeletingKeys())
        {
            await RemoveFileAsync(key, cancellationToken).ConfigureAwait(false);
        }

        var removed = 0;
        foreach (var temp in Directory.EnumerateFiles(_options.TempDirectory))
        {
            File.Delete(temp);
            removed++;
        }

        var recorded = 0;
        foreach (var path in Directory.EnumerateFiles(_options.DataRoot, "*", SearchOption.AllDirectories))
        {
            var relative = Path.GetRelativePath(_options.DataRoot, path).Replace(Path.DirectorySeparatorChar, '/');
            if (relative.StartsWith(".incoming/", StringComparison.Ordinal)) continue;
            if (!ObjectKeys.IsValid(relative))
            {
                _logger.LogWarning("File {Path} in the data root is not a valid object key and is ignored", relative);
                continue;
            }
            if (_metadata.FindObject(relative) is not null) continue;
            byte[] sha;
            long size;
            await using (var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, FileOptions.Asynchronous))
            {
                size = file.Length;
                sha = await SHA256.HashDataAsync(file, cancellationToken).ConfigureAwait(false);
            }
            _metadata.AddObject(new VaultObject(relative, size, sha, new DateTimeOffset(File.GetLastWriteTimeUtc(path), TimeSpan.Zero), false));
            // A file on disk is data this vault holds: its tenant is one of this vault's tenants (unless it left; then the
            // file is a leftover the vault will not serve).
            if (ObjectKeys.TenantOf(relative) is { } tenant && tenant != MetadataStore.ProbeTenant && _metadata.FindTenant(tenant) is null)
            {
                _metadata.AdmitTenant(tenant, _clock.GetUtcNow(), "recovered from files");
            }
            recorded++;
        }

        var sealedNow = 0;
        if (_sealer.Enabled)
        {
            foreach (var key in _metadata.UnsealedKeys())
            {
                var result = await SealAsync(_metadata.FindObject(key)!, cancellationToken).ConfigureAwait(false);
                if (result.Sealed) sealedNow++;
            }
        }
        if (removed + recorded + sealedNow > 0)
        {
            _logger.LogWarning("Recovery after an interrupted run: {Removed} temporary files removed, {Recorded} objects recorded, {Sealed} sealed",
                removed, recorded, sealedNow);
        }
        return new RecoveryReport(removed, recorded, sealedNow);
    }
}

public sealed record RecoveryReport(int TemporaryFilesRemoved, int ObjectsRecorded, int ObjectsSealed);
