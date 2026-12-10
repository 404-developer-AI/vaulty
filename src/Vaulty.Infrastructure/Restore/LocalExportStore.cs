using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Vaulty.Core.Abstractions;

namespace Vaulty.Infrastructure.Restore;

/// <summary>
/// Exports in a directory on the Vaulty host, for storage without an export bucket (a vault keeps nothing that can be
/// removed again). The worker writes, the web app streams the zip once and removes it; anything older than
/// <see cref="Lifetime"/> is removed at the next export, as the bucket's lifecycle rule does on S3. Files are written to a
/// temporary name and renamed when complete, so a half-written export is never served.
/// </summary>
public sealed class LocalExportStore : IObjectStore, IObjectUploads
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromDays(1);
    private const string PartialSuffix = ".partial";
    private readonly string _root;
    private readonly TimeProvider _clock;

    public LocalExportStore(string root, TimeProvider? clock = null)
    {
        _root = Path.GetFullPath(root);
        _clock = clock ?? TimeProvider.System;
        EnsureDirectory(_root);
    }

    /// <summary>
    /// Group read, write and search on every directory the store makes: the worker writes, the web app (same group) reads
    /// and removes. Set explicitly after creating, because the services run with umask 0077; no set-group-id bit, which
    /// the services' sandbox refuses (RestrictSUIDSGID) and which is not needed, since both run with the group vaulty.
    /// </summary>
    internal static void EnsureDirectory(string path)
    {
        if (Directory.Exists(path)) return;
        if (Path.GetDirectoryName(path) is { } parent && parent != path) EnsureDirectory(parent);
        Directory.CreateDirectory(path);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                                       | UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute);
        }
    }

    public async Task<ObjectInfo> PutAsync(string key, Stream content, ObjectPutOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(content);
        ArgumentNullException.ThrowIfNull(options);
        await using var upload = await BeginUploadAsync(key, options, cancellationToken).ConfigureAwait(false);
        await content.CopyToAsync(upload.Stream, cancellationToken).ConfigureAwait(false);
        var info = await upload.CompleteAsync(cancellationToken).ConfigureAwait(false);
        if (options.ExpectedSha256 is { } expected && !upload.Sha256.AsSpan().SequenceEqual(expected))
        {
            File.Delete(PathOf(key));
            throw new ObjectIntegrityException(key, "SHA-256 of the bytes written does not match");
        }
        return info;
    }

    public Task<Stream> GetAsync(string key, ByteRange? range = null, CancellationToken cancellationToken = default)
    {
        var path = PathOf(key);
        if (!File.Exists(path)) throw new ObjectNotFoundException(key);
        Stream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete, 1 << 16, useAsync: true);
        if (range is { } r)
        {
            stream.Position = r.Offset;
            var limited = new MemoryStream();
            var buffer = new byte[r.Length];
            stream.ReadExactly(buffer);
            stream.Dispose();
            limited.Write(buffer);
            limited.Position = 0;
            stream = limited;
        }
        return Task.FromResult(stream);
    }

    public Task<ObjectInfo?> HeadAsync(string key, CancellationToken cancellationToken = default)
    {
        var file = new FileInfo(PathOf(key));
        return Task.FromResult(file.Exists ? Info(key, file) : null);
    }

    public async IAsyncEnumerable<ObjectInfo> ListAsync(string prefix, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        await Task.CompletedTask.ConfigureAwait(false);
        foreach (var path in Directory.EnumerateFiles(_root, "*", SearchOption.AllDirectories).Order(StringComparer.Ordinal))
        {
            if (path.EndsWith(PartialSuffix, StringComparison.Ordinal)) continue;
            var key = Path.GetRelativePath(_root, path).Replace('\\', '/');
            if (key.StartsWith(prefix, StringComparison.Ordinal)) yield return Info(key, new FileInfo(path));
        }
    }

    public Task DeleteAsync(string key, CancellationToken cancellationToken = default)
    {
        File.Delete(PathOf(key));
        return Task.CompletedTask;
    }

    public Task<IObjectUpload> BeginUploadAsync(string key, ObjectPutOptions options, CancellationToken cancellationToken = default)
    {
        RemoveExpired();
        var path = PathOf(key);
        if (options is { FailIfExists: true } && File.Exists(path)) throw new ObjectAlreadyExistsException(key);
        EnsureDirectory(Path.GetDirectoryName(path)!);
        return Task.FromResult<IObjectUpload>(new Upload(this, key, path));
    }

    /// <summary>Removes exports (and abandoned partial files) older than <see cref="Lifetime"/>. Best effort.</summary>
    public int RemoveExpired()
    {
        var removed = 0;
        var cutoff = (_clock.GetUtcNow() - Lifetime).UtcDateTime;
        foreach (var path in Directory.EnumerateFiles(_root, "*", SearchOption.AllDirectories))
        {
            try
            {
                if (File.GetLastWriteTimeUtc(path) < cutoff)
                {
                    File.Delete(path);
                    removed++;
                }
            }
            catch (IOException)
            {
                // Being read right now; the next export tries again.
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
        return removed;
    }

    private string PathOf(string key)
    {
        if (string.IsNullOrEmpty(key) || key.Split('/').Any(s => s is "" or "." or ".."))
        {
            throw new ArgumentException($"'{key}' is not a valid export key.", nameof(key));
        }
        var path = Path.GetFullPath(Path.Combine(_root, key));
        if (!path.StartsWith(_root + Path.DirectorySeparatorChar, StringComparison.Ordinal)) throw new ArgumentException($"'{key}' is not a valid export key.", nameof(key));
        return path;
    }

    private static ObjectInfo Info(string key, FileInfo file) =>
        new(key, file.Length, null, null, new DateTimeOffset(file.LastWriteTimeUtc, TimeSpan.Zero));

    private sealed class Upload : IObjectUpload
    {
        private readonly LocalExportStore _owner;
        private readonly string _key;
        private readonly string _path;
        private readonly string _partial;
        private readonly FileStream _file;
        private readonly HashingWriteStream _stream;
        private bool _completed;

        public Upload(LocalExportStore owner, string key, string path)
        {
            (_owner, _key, _path) = (owner, key, path);
            _partial = path + "." + Guid.NewGuid().ToString("N") + PartialSuffix;
            _file = new FileStream(_partial, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 16, useAsync: true);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(_partial, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);
            }
            _stream = new HashingWriteStream(_file);
        }

        public Stream Stream => _stream;
        public byte[] Sha256 { get; private set; } = [];

        public async Task<ObjectInfo> CompleteAsync(CancellationToken cancellationToken = default)
        {
            await _file.FlushAsync(cancellationToken).ConfigureAwait(false);
            _file.Flush(flushToDisk: true);
            Sha256 = _stream.Finish();
            await _file.DisposeAsync().ConfigureAwait(false);
            File.Move(_partial, _path, overwrite: true);
            _completed = true;
            return Info(_key, new FileInfo(_path));
        }

        public async ValueTask DisposeAsync()
        {
            await _file.DisposeAsync().ConfigureAwait(false);
            if (!_completed && File.Exists(_partial)) File.Delete(_partial);
            _ = _owner;
        }
    }

    private sealed class HashingWriteStream(Stream inner) : Stream
    {
        private readonly IncrementalHash _hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        private long _length;

        public byte[] Finish() => _hash.GetHashAndReset();

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => _length;
        public override long Position { get => _length; set => throw new NotSupportedException(); }
        public override void Flush() => inner.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            _hash.AppendData(buffer);
            _length += buffer.Length;
            inner.Write(buffer);
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            _hash.AppendData(buffer.Span);
            _length += buffer.Length;
            await inner.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        protected override void Dispose(bool disposing)
        {
            if (disposing) _hash.Dispose();
            base.Dispose(disposing);
        }
    }
}
