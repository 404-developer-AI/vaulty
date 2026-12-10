using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Vaulty.Core.Abstractions;
using Vaulty.Infrastructure.Storage;

namespace Vaulty.Recover;

/// <summary>The command line of vaulty-recover.</summary>
public static class RecoverCommand
{
    public const string SecretKeyVariable = "VAULTY_RECOVER_SECRET_ACCESS_KEY";
    public const string MasterKeyVariable = "VAULTY_RECOVER_MASTER_KEY";
    public const string CertificatePasswordVariable = "VAULTY_RECOVER_CERTIFICATE_PASSWORD";

    public const string Usage = """
        vaulty-recover: rebuild a tenant from object storage alone, without the Vaulty database.

        Usage:
          vaulty-recover --tenant <id> --out <empty directory> --master-key-file <file> (--store-dir <dir> | S3 options | vault options) [options]

        Object storage (read access is enough):
          --store-dir <dir>          a local copy of the backup bucket (for example made with a sync tool)
          --endpoint <url>           S3 endpoint, for example https://s3.eu-central-2.example.com
          --region <region>          S3 region
          --bucket <name>            the backup bucket
          --access-key-id <id>       access key id; the secret key is read from VAULTY_RECOVER_SECRET_ACCESS_KEY

        Vaulty Vaults (read only; every vault given is asked whether it holds the tenant, and the one that does is read):
          --vaults <file>            the recovery file from Settings > Storage (every paired vault); the password of its
                                     certificates is read from VAULTY_RECOVER_CERTIFICATE_PASSWORD
          --vault <address>          or one vault, for example vault.example.com:8475 (repeatable, with the two options below
          --vault-thumbprint <hex>   in the same order): the vault's certificate (SHA-256) as shown in Settings > Storage and on
          --vault-certificate <file> the vault console, and its recovery certificate (.p12, password as above)

        Keys:
          --master-key-file <file>   the recovery copy of the host master key (base64), or set VAULTY_RECOVER_MASTER_KEY
          --master-key-version <n>   the master key version (default: the newest in the tenant's key files)

        Selection:
          --object <id>              only this protected object (repeatable)
          --snapshot <id>            this snapshot instead of the newest (with one --object)
          --include-versions         also write the older file versions a snapshot keeps

        Every chunk is authenticated and every item's content hash checked. The output has one folder per protected object and
        snapshot with messages as EML, events as ICS, contacts as VCF and files as they are, a manifest.json per snapshot and
        recovery-report.json for the whole run. Exit code 0: everything written; 2: some items failed (see the report); 1: error.
        """;

    public static async Task<int> RunAsync(string[] args, TextWriter output, TextWriter error, Func<string, string?> environment,
        Func<RecoverOptions, IObjectStore>? storeFactory = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        ArgumentNullException.ThrowIfNull(environment);
        RecoverOptions options;
        try
        {
            options = RecoverOptions.Parse(args);
        }
        catch (RecoveryException ex)
        {
            await error.WriteLineAsync(ex.Message).ConfigureAwait(false);
            await error.WriteLineAsync().ConfigureAwait(false);
            await error.WriteLineAsync(Usage).ConfigureAwait(false);
            return 1;
        }
        if (options.Help)
        {
            await output.WriteLineAsync(Usage).ConfigureAwait(false);
            return 0;
        }

        byte[]? masterKey = null;
        try
        {
            masterKey = ReadMasterKey(options, environment);
            var store = storeFactory?.Invoke(options) ?? await CreateStoreAsync(options, environment, output, cancellationToken).ConfigureAwait(false);
            try
            {
                var report = await TenantRecovery.RunAsync(store, masterKey, new RecoveryRequest(options.TenantId!.Value, options.OutputDirectory!)
                {
                    Objects = options.Objects,
                    Snapshot = options.Snapshot,
                    IncludeVersions = options.IncludeVersions,
                    MasterKeyVersion = options.MasterKeyVersion,
                }, output, cancellationToken).ConfigureAwait(false);
                await output.WriteLineAsync($"Done: {report.Objects.Count} protected objects, {report.Items} items, {report.Failed} failed. "
                                            + $"Report: {Path.Combine(options.OutputDirectory!, "recovery-report.json")}").ConfigureAwait(false);
                return report.Failed > 0 ? 2 : 0;
            }
            finally
            {
                (store as IDisposable)?.Dispose();
            }
        }
        catch (RecoveryException ex)
        {
            await error.WriteLineAsync(ex.Message).ConfigureAwait(false);
            return 1;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or CryptographicException or FormatException
                                   or Amazon.S3.AmazonS3Exception or Amazon.Runtime.AmazonServiceException or HttpRequestException or ObjectStoreException)
        {
            await error.WriteLineAsync($"Recovery stopped: {ex.Message}").ConfigureAwait(false);
            return 1;
        }
        finally
        {
            if (masterKey is not null) CryptographicOperations.ZeroMemory(masterKey);
        }
    }

    private static byte[] ReadMasterKey(RecoverOptions options, Func<string, string?> environment)
    {
        var text = options.MasterKeyFile is { } file ? File.ReadAllText(file) : environment(MasterKeyVariable);
        if (string.IsNullOrWhiteSpace(text)) throw new RecoveryException($"Give the master key with --master-key-file or {MasterKeyVariable}.");
        byte[] key;
        try
        {
            key = Convert.FromBase64String(text.Trim());
        }
        catch (FormatException)
        {
            throw new RecoveryException("The master key is not valid base64. Use the recovery copy from the installation report.");
        }
        if (key.Length != 32)
        {
            CryptographicOperations.ZeroMemory(key);
            throw new RecoveryException($"The master key must be 32 bytes, this one has {key.Length}.");
        }
        return key;
    }

    private static async Task<IObjectStore> CreateStoreAsync(RecoverOptions options, Func<string, string?> environment, TextWriter output,
        CancellationToken cancellationToken)
    {
        if (options.StoreDirectory is { } directory) return new DirectoryObjectStore(directory);
        if (options.UsesVaults)
        {
            var connections = VaultConnections(options, environment);
            try
            {
                return await FindTenantVaultAsync(connections, options.TenantId!.Value, output, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                foreach (var (_, c) in connections) c.ClientCertificate.Dispose();
            }
        }
        var secret = environment(SecretKeyVariable);
        if (string.IsNullOrEmpty(secret)) throw new RecoveryException($"Set {SecretKeyVariable} to the secret access key.");
        using var secretKey = new Secret("recover.secret-access-key", 1, System.Text.Encoding.UTF8.GetBytes(secret));
        return new S3ObjectStore(new S3StoreSettings(options.Endpoint!, options.Region!, options.Bucket!, options.AccessKeyId!), secretKey);
    }

    /// <summary>The vaults to ask, as the recovery role: from the recovery file, or from the --vault options.</summary>
    private static List<(string Name, Vaulty.Vault.VaultConnection Connection)> VaultConnections(RecoverOptions options, Func<string, string?> environment)
    {
        var password = environment(CertificatePasswordVariable);
        var list = new List<(string, Vaulty.Vault.VaultConnection)>();
        if (options.VaultBundle is { } file)
        {
            var bundle = VaultRecoveryBundle.Parse(File.ReadAllBytes(file))
                         ?? throw new RecoveryException($"{file} is not a vault recovery file from Settings > Storage.");
            foreach (var entry in bundle.Vaults)
            {
                X509Certificate2 certificate;
                try
                {
                    certificate = Vaulty.Vault.VaultClientCertificates.Import(Convert.FromBase64String(entry.Certificate), password);
                }
                catch (CryptographicException)
                {
                    throw new RecoveryException($"The recovery certificate of {entry.Name} cannot be opened: check {CertificatePasswordVariable}.");
                }
                list.Add((entry.Name, new Vaulty.Vault.VaultConnection(Address(entry.Address), entry.Thumbprint, certificate)));
            }
            return list;
        }
        for (var i = 0; i < options.Vaults.Count; i++)
        {
            var certificate = Vaulty.Vault.VaultClientCertificates.Import(File.ReadAllBytes(options.VaultCertificates[i]), password);
            if (!certificate.HasPrivateKey) throw new RecoveryException($"The recovery certificate file {options.VaultCertificates[i]} has no private key.");
            list.Add((options.Vaults[i], new Vaulty.Vault.VaultConnection(Address(options.Vaults[i]), options.VaultThumbprints[i], certificate)));
        }
        return list;
    }

    private static Uri Address(string text)
    {
        try
        {
            return VaultSetup.ParseAddress(text);
        }
        catch (StorageSetupException ex)
        {
            throw new RecoveryException(ex.Message);
        }
    }

    /// <summary>
    /// Asks every vault whether it holds the tenant, and returns the store to read it from: the vault that holds all of it,
    /// together with the vaults that hold protected objects of it that moved there (a split tenant). Refuses when no vault
    /// holds it as a whole (naming the vaults that could not be asked) or when several do.
    /// </summary>
    internal static async Task<IObjectStore> FindTenantVaultAsync(IReadOnlyList<(string Name, Vaulty.Vault.VaultConnection Connection)> vaults, Guid tenantId,
        TextWriter output, CancellationToken cancellationToken)
    {
        var holders = new List<(string Name, Vaulty.Vault.VaultConnection Connection)>();
        var parts = new List<(string Name, Vaulty.Vault.VaultConnection Connection)>();
        var failed = new List<string>();
        foreach (var (name, connection) in vaults)
        {
            try
            {
                using var http = connection.CreateHttpClient(TimeSpan.FromSeconds(30));
                var tenant = await new Vaulty.Vault.VaultApi(http).TenantAsync(tenantId, cancellationToken).ConfigureAwait(false);
                await output.WriteLineAsync($"Vault {name}: {tenant switch
                {
                    null => "does not hold the tenant",
                    { State: "admitted", Partial: true } => $"holds {tenant.ProtectedObjects?.Count ?? 0} protected object(s) of the tenant that moved there ({tenant.Objects} objects)",
                    { State: "admitted" } => $"holds the tenant ({tenant.Objects} objects)",
                    { State: "moved" } => "the tenant moved to another vault",
                    { State: "receiving" } => "is receiving the tenant from another vault (not complete yet)",
                    _ => "the tenant left this vault (shredded)",
                }}").ConfigureAwait(false);
                if (tenant is { State: "admitted", Partial: false }) holders.Add((name, connection));
                else if (tenant is { State: "admitted", Partial: true }) parts.Add((name, connection));
            }
            catch (Exception ex) when (ex is HttpRequestException or ObjectStoreException or TaskCanceledException)
            {
                if (cancellationToken.IsCancellationRequested) throw;
                await output.WriteLineAsync($"Vault {name}: cannot be asked ({ex.Message})").ConfigureAwait(false);
                failed.Add(name);
            }
        }
        if (holders.Count > 1) throw new RecoveryException($"Several vaults hold tenant {tenantId} ({string.Join(", ", holders.Select(h => h.Name))}); give only one of them.");
        if (holders.Count == 0)
        {
            throw new RecoveryException(failed.Count > 0
                ? $"No vault that answered holds tenant {tenantId}; these could not be asked: {string.Join(", ", failed)}."
                : $"None of the {vaults.Count} vault(s) holds tenant {tenantId}.");
        }
        if (parts.Count > 0 && failed.Count > 0)
        {
            await output.WriteLineAsync($"Warning: vault(s) {string.Join(", ", failed)} could not be asked; protected objects that moved there are not read.")
                .ConfigureAwait(false);
        }
        var stores = new List<IObjectStore>();
        foreach (var (name, connection) in holders.Concat(parts))
        {
            await output.WriteLineAsync($"Reading tenant {tenantId} from vault {name}.").ConfigureAwait(false);
            // The store gets its own copy of the certificate: the caller disposes the ones it read.
            var copy = Vaulty.Vault.VaultClientCertificates.Import(Vaulty.Vault.VaultClientCertificates.Export(connection.ClientCertificate));
            stores.Add(new Vaulty.Vault.VaultObjectStore(connection with { ClientCertificate = copy }));
        }
        return stores.Count == 1 ? stores[0] : new ReadAcrossStore(stores);
    }
}

/// <summary>
/// Reads a tenant split over several vaults: an object comes from the first vault that holds it, listings merge every
/// vault. The recovery tool only reads; writing or removing through it is refused.
/// </summary>
public sealed class ReadAcrossStore(IReadOnlyList<IObjectStore> stores) : IObjectStore, IDisposable
{
    public Task<ObjectInfo> PutAsync(string key, Stream content, ObjectPutOptions options, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("The recovery tool does not write to the vaults.");

    public async Task<Stream> GetAsync(string key, ByteRange? range = null, CancellationToken cancellationToken = default)
    {
        foreach (var store in stores)
        {
            try
            {
                return await store.GetAsync(key, range, cancellationToken).ConfigureAwait(false);
            }
            catch (ObjectNotFoundException)
            {
            }
        }
        throw new ObjectNotFoundException(key);
    }

    public async Task<ObjectInfo?> HeadAsync(string key, CancellationToken cancellationToken = default)
    {
        foreach (var store in stores)
        {
            if (await store.HeadAsync(key, cancellationToken).ConfigureAwait(false) is { } info) return info;
        }
        return null;
    }

    public async IAsyncEnumerable<ObjectInfo> ListAsync(string prefix, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var merged = new SortedDictionary<string, ObjectInfo>(StringComparer.Ordinal);
        foreach (var store in stores)
        {
            await foreach (var info in store.ListAsync(prefix, cancellationToken).ConfigureAwait(false)) merged.TryAdd(info.Key, info);
        }
        foreach (var info in merged.Values) yield return info;
    }

    public Task DeleteAsync(string key, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("The recovery tool does not remove anything from the vaults.");

    public void Dispose()
    {
        foreach (var store in stores.OfType<IDisposable>()) store.Dispose();
    }
}

public sealed class RecoverOptions
{
    public List<string> Vaults { get; } = [];
    public List<string> VaultThumbprints { get; } = [];
    public List<string> VaultCertificates { get; } = [];
    public string? VaultBundle { get; private set; }

    public bool UsesVaults => VaultBundle is not null || Vaults.Count > 0;

    public Guid? TenantId { get; private set; }
    public string? OutputDirectory { get; private set; }
    public string? StoreDirectory { get; private set; }
    public string? Endpoint { get; private set; }
    public string? Region { get; private set; }
    public string? Bucket { get; private set; }
    public string? AccessKeyId { get; private set; }
    public string? MasterKeyFile { get; private set; }
    public int? MasterKeyVersion { get; private set; }
    public List<Guid> Objects { get; } = [];
    public Guid? Snapshot { get; private set; }
    public bool IncludeVersions { get; private set; }
    public bool Help { get; private set; }

    public static RecoverOptions Parse(IReadOnlyList<string> args)
    {
        ArgumentNullException.ThrowIfNull(args);
        var o = new RecoverOptions();
        for (var i = 0; i < args.Count; i++)
        {
            string Value() => i + 1 < args.Count ? args[++i] : throw new RecoveryException($"{args[i]} needs a value.");
            Guid Id(string what) => Guid.TryParse(Value(), out var g) ? g : throw new RecoveryException($"{what} is not a valid id.");
            switch (args[i])
            {
                case "--help" or "-h": o.Help = true; break;
                case "--tenant": o.TenantId = Id("--tenant"); break;
                case "--out": o.OutputDirectory = Value(); break;
                case "--store-dir": o.StoreDirectory = Value(); break;
                case "--endpoint": o.Endpoint = Value(); break;
                case "--region": o.Region = Value(); break;
                case "--bucket": o.Bucket = Value(); break;
                case "--access-key-id": o.AccessKeyId = Value(); break;
                case "--vaults": o.VaultBundle = Value(); break;
                case "--vault": o.Vaults.Add(Value()); break;
                case "--vault-thumbprint": o.VaultThumbprints.Add(Value().Replace(":", "", StringComparison.Ordinal).ToLowerInvariant()); break;
                case "--vault-certificate": o.VaultCertificates.Add(Value()); break;
                case "--master-key-file": o.MasterKeyFile = Value(); break;
                case "--master-key-version":
                    o.MasterKeyVersion = int.TryParse(Value(), out var v) && v > 0 ? v : throw new RecoveryException("--master-key-version must be a positive number.");
                    break;
                case "--object": o.Objects.Add(Id("--object")); break;
                case "--snapshot": o.Snapshot = Id("--snapshot"); break;
                case "--include-versions": o.IncludeVersions = true; break;
                default: throw new RecoveryException($"Unknown option {args[i]}.");
            }
        }
        if (o.Help) return o;
        if (o.TenantId is null) throw new RecoveryException("--tenant is required.");
        if (string.IsNullOrEmpty(o.OutputDirectory)) throw new RecoveryException("--out is required.");
        var s3 = o.Endpoint is not null || o.Bucket is not null || o.AccessKeyId is not null || o.Region is not null;
        var vault = o.VaultBundle is not null || o.Vaults.Count + o.VaultThumbprints.Count + o.VaultCertificates.Count > 0;
        if ((o.StoreDirectory is not null ? 1 : 0) + (s3 ? 1 : 0) + (vault ? 1 : 0) > 1)
        {
            throw new RecoveryException("Use one source: --store-dir, the S3 options or the vault options.");
        }
        if (vault)
        {
            if (o.VaultBundle is not null && o.Vaults.Count + o.VaultThumbprints.Count + o.VaultCertificates.Count > 0)
            {
                throw new RecoveryException("Use either --vaults or the --vault options.");
            }
            if (o.VaultBundle is null && (o.Vaults.Count != o.VaultThumbprints.Count || o.Vaults.Count != o.VaultCertificates.Count))
            {
                throw new RecoveryException("Every vault needs --vault, --vault-thumbprint and --vault-certificate, in the same order.");
            }
            if (o.VaultThumbprints.FirstOrDefault(t => t.Length != 64 || !t.All(Uri.IsHexDigit)) is not null)
            {
                throw new RecoveryException("--vault-thumbprint is the 64-character SHA-256 of the vault certificate.");
            }
        }
        else if (o.StoreDirectory is null && (o.Endpoint is null || o.Bucket is null || o.AccessKeyId is null || o.Region is null))
        {
            throw new RecoveryException("Give --store-dir, the vault options, or all of --endpoint, --region, --bucket and --access-key-id.");
        }
        return o;
    }
}

/// <summary>A read-only object store on a local copy of a bucket: object keys are paths below the directory.</summary>
public sealed class DirectoryObjectStore(string root) : IObjectStore
{
    private readonly string _root = Path.GetFullPath(root);

    public Task<ObjectInfo> PutAsync(string key, Stream content, ObjectPutOptions options, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("The Recover CLI never writes to object storage.");

    public Task DeleteAsync(string key, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("The Recover CLI never deletes from object storage.");

    public Task<Stream> GetAsync(string key, ByteRange? range = null, CancellationToken cancellationToken = default)
    {
        var path = PathOf(key);
        if (!File.Exists(path)) throw new ObjectNotFoundException(key);
        var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true);
        if (range is not { } r) return Task.FromResult<Stream>(stream);
        stream.Seek(r.Offset, SeekOrigin.Begin);
        return Task.FromResult<Stream>(new BoundedStream(stream, r.Length));
    }

    public Task<ObjectInfo?> HeadAsync(string key, CancellationToken cancellationToken = default)
    {
        var info = new FileInfo(PathOf(key));
        return Task.FromResult(info.Exists ? new ObjectInfo(key, info.Length, null, null, info.LastWriteTimeUtc) : null);
    }

    public async IAsyncEnumerable<ObjectInfo> ListAsync(string prefix, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(prefix);
        if (!Directory.Exists(_root)) yield break;
        var keys = Directory.EnumerateFiles(_root, "*", SearchOption.AllDirectories)
            .Select(f => Path.GetRelativePath(_root, f).Replace(Path.DirectorySeparatorChar, '/'))
            .Where(k => k.StartsWith(prefix, StringComparison.Ordinal))
            .Order(StringComparer.Ordinal);
        foreach (var key in keys)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var info = new FileInfo(PathOf(key));
            yield return new ObjectInfo(key, info.Length, null, null, info.LastWriteTimeUtc);
        }
        await Task.CompletedTask.ConfigureAwait(false);
    }

    private string PathOf(string key)
    {
        var full = Path.GetFullPath(Path.Combine(_root, key.Replace('/', Path.DirectorySeparatorChar)));
        return full.StartsWith(_root + Path.DirectorySeparatorChar, StringComparison.Ordinal) ? full : throw new ObjectNotFoundException(key);
    }

    private sealed class BoundedStream(Stream inner, long size) : Stream
    {
        private readonly long _size = size;
        private long _left = size;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => _size;
        public override long Position { get => _size - _left; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            if (_left <= 0) return 0;
            var n = inner.Read(buffer[..(int)Math.Min(buffer.Length, _left)]);
            _left -= n;
            return n;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_left <= 0) return 0;
            var n = await inner.ReadAsync(buffer[..(int)Math.Min(buffer.Length, _left)], cancellationToken).ConfigureAwait(false);
            _left -= n;
            return n;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing) inner.Dispose();
            base.Dispose(disposing);
        }
    }
}
