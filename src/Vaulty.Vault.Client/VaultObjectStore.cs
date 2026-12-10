using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Vaulty.Core.Abstractions;

namespace Vaulty.Vault;

/// <summary>
/// The object store on a vault, as one role. Objects are add-only: a key is written once and never changes, except the
/// small pointer files (<c>.../LATEST</c>). Locks are not set per write but through claims after a snapshot
/// (<see cref="IRetentionClaims"/>). Uploads carry their SHA-256 and the vault verifies it before storing. Reads are not
/// checked here: the repository engine authenticates every byte it reads (packs are named by their hash, every record is
/// sealed), and reports damage as an integrity error, the same on every store.
/// </summary>
public sealed class VaultObjectStore : IObjectStore, IRetentionClaims, IDisposable
{
    public const string Sha256Header = "X-Vaulty-Sha256";
    public const string LockedUntilHeader = "X-Vaulty-Locked-Until";
    public const string ReplaceHeader = "X-Vaulty-Replace";

    /// <summary>The most keys the vault accepts in one claim call.</summary>
    public const int MaxKeysPerCall = 100_000;

    private readonly HttpClient _http;
    private readonly bool _ownsClient;
    private readonly int _maxAttempts;
    private readonly Func<TimeSpan, CancellationToken, Task> _delay;

    public VaultObjectStore(VaultConnection connection, int maxAttempts = 6, Func<TimeSpan, CancellationToken, Task>? delay = null)
        : this((connection ?? throw new ArgumentNullException(nameof(connection))).CreateHttpClient(), ownsClient: true, maxAttempts, delay)
    {
    }

    /// <summary>On an existing client (its base address is the vault, its handler presents the certificate).</summary>
    public VaultObjectStore(HttpClient http, bool ownsClient = false, int maxAttempts = 6, Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        _http = http ?? throw new ArgumentNullException(nameof(http));
        _ownsClient = ownsClient;
        _maxAttempts = Math.Max(1, maxAttempts);
        _delay = delay ?? Task.Delay;
    }

    public async Task<ObjectInfo> PutAsync(string key, Stream content, ObjectPutOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(content);
        ArgumentNullException.ThrowIfNull(options);
        var bytes = await BufferAsync(content, cancellationToken).ConfigureAwait(false);
        var sha = SHA256.HashData(bytes);
        if (options.ExpectedSha256 is { } expected && !sha.AsSpan().SequenceEqual(expected))
        {
            throw new ObjectIntegrityException(key, "SHA-256 of the bytes to upload does not match");
        }
        var pointer = !options.FailIfExists && IsPointer(key);
        using var response = await SendAsync(() =>
        {
            var request = new HttpRequestMessage(HttpMethod.Put, ObjectPath(key)) { Content = new ByteArrayContent(bytes) };
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            request.Headers.Add(Sha256Header, Convert.ToHexStringLower(sha));
            if (pointer) request.Headers.Add(ReplaceHeader, "pointer");
            return request;
        }, key, "put", cancellationToken).ConfigureAwait(false);
        switch (response.StatusCode)
        {
            case HttpStatusCode.Created:
                var stored = await response.Content.ReadFromJsonAsync<ObjectDto>(cancellationToken).ConfigureAwait(false);
                return new ObjectInfo(key, bytes.Length, Convert.ToHexStringLower(sha), stored?.LockedUntil, stored?.CreatedAt ?? DateTimeOffset.UtcNow);
            case HttpStatusCode.Conflict:
                // Written by an earlier attempt whose answer was lost, or content-addressed and already present: the same
                // bytes are as good as a fresh write. Anything else is a real conflict.
                var existing = await HeadAsync(key, cancellationToken).ConfigureAwait(false);
                if (existing is not null && string.Equals(existing.ETag, Convert.ToHexStringLower(sha), StringComparison.Ordinal) && !options.FailIfExists)
                {
                    return existing;
                }
                throw new ObjectAlreadyExistsException(key);
            case HttpStatusCode.UnprocessableEntity:
                throw new ObjectIntegrityException(key, "the vault received other bytes than were sent");
            case HttpStatusCode.RequestEntityTooLarge:
                throw new ObjectStoreException($"Object '{key}' is larger than the vault accepts.");
            default:
                throw Unexpected(response, key, "put");
        }
    }

    public async Task<Stream> GetAsync(string key, ByteRange? range = null, CancellationToken cancellationToken = default)
    {
        var response = await SendAsync(() =>
        {
            var request = new HttpRequestMessage(HttpMethod.Get, ObjectPath(key));
            if (range is { } r) request.Headers.Range = new RangeHeaderValue(r.Offset, r.LastByte);
            return request;
        }, key, "get", cancellationToken, HttpCompletionOption.ResponseHeadersRead).ConfigureAwait(false);
        try
        {
            if (response.StatusCode == HttpStatusCode.NotFound) throw new ObjectNotFoundException(key);
            if (response.StatusCode is not (HttpStatusCode.OK or HttpStatusCode.PartialContent)) throw Unexpected(response, key, "get");
            var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            return new ResponseStream(response, stream);
        }
        catch
        {
            response.Dispose();
            throw;
        }
    }

    public async Task<ObjectInfo?> HeadAsync(string key, CancellationToken cancellationToken = default)
    {
        using var response = await SendAsync(() => new HttpRequestMessage(HttpMethod.Head, ObjectPath(key)), key, "head", cancellationToken)
            .ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound) return null;
        if (response.StatusCode != HttpStatusCode.OK) throw Unexpected(response, key, "head");
        var sha = response.Headers.TryGetValues(Sha256Header, out var s) ? s.FirstOrDefault() : null;
        DateTimeOffset? lockedUntil = response.Headers.TryGetValues(LockedUntilHeader, out var l)
                                      && DateTimeOffset.TryParse(l.FirstOrDefault(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var until)
            ? until
            : null;
        return new ObjectInfo(key, response.Content.Headers.ContentLength ?? 0, sha, lockedUntil,
            response.Content.Headers.LastModified ?? DateTimeOffset.MinValue);
    }

    public async IAsyncEnumerable<ObjectInfo> ListAsync(string prefix, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        string? after = null;
        do
        {
            var path = $"v1/list?prefix={Uri.EscapeDataString(prefix)}&limit=1000{(after is null ? "" : $"&after={Uri.EscapeDataString(after)}")}";
            using var response = await SendAsync(() => new HttpRequestMessage(HttpMethod.Get, path), prefix, "list", cancellationToken).ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK) throw Unexpected(response, prefix, "list");
            var page = await response.Content.ReadFromJsonAsync<ListDto>(cancellationToken).ConfigureAwait(false)
                       ?? throw new ObjectStoreException("The vault sent an empty listing.");
            foreach (var item in page.Items) yield return new ObjectInfo(item.Key, item.Size, item.Sha256, item.LockedUntil, item.CreatedAt);
            after = page.Next;
        }
        while (after is not null);
    }

    public async Task DeleteAsync(string key, CancellationToken cancellationToken = default)
    {
        using var response = await SendAsync(() => new HttpRequestMessage(HttpMethod.Delete, ObjectPath(key)), key, "delete", cancellationToken)
            .ConfigureAwait(false);
        switch (response.StatusCode)
        {
            case HttpStatusCode.NoContent or HttpStatusCode.NotFound:
                return;
            case HttpStatusCode.Conflict:
                var body = await response.Content.ReadFromJsonAsync<LockedBody>(cancellationToken).ConfigureAwait(false);
                throw new ObjectLockedException(key, body?.LockedUntil);
            default:
                throw Unexpected(response, key, "delete");
        }
    }

    public async Task ClaimSnapshotAsync(Guid tenantId, Guid protectedObjectId, Guid snapshotId, DateTimeOffset retainUntil,
        IReadOnlyCollection<string> keys, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(keys);
        var all = keys.Where(k => !IsPointer(k)).Distinct(StringComparer.Ordinal).ToList();
        if (all.Count == 0) throw new ArgumentException("A snapshot uses at least its own root.", nameof(keys));
        var basePath = $"v1/tenants/{tenantId:D}/protected-objects/{protectedObjectId:D}/";
        // The vault takes at most 100,000 keys per call: everything but the last part as touches, the last part (with the
        // snapshot root) as the snapshot commit. A failed call leaves earlier parts claimed, which only keeps data longer.
        for (var start = 0; start < all.Count; start += MaxKeysPerCall)
        {
            var part = all.GetRange(start, Math.Min(MaxKeysPerCall, all.Count - start));
            var last = start + MaxKeysPerCall >= all.Count;
            using var response = await SendAsync(() => new HttpRequestMessage(HttpMethod.Post, basePath + (last ? "snapshots" : "touch"))
            {
                Content = last
                    ? JsonContent.Create(new CommitSnapshotRequest(snapshotId, retainUntil, part))
                    : JsonContent.Create(new TouchRequest(retainUntil, part)),
            }, basePath, "claim", cancellationToken).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.Conflict)
            {
                var missing = await response.Content.ReadFromJsonAsync<ClaimResponse>(cancellationToken).ConfigureAwait(false);
                throw new ObjectStoreException(
                    $"The vault does not hold {missing?.Missing.Count ?? 0} object(s) this snapshot uses, for example '{missing?.Missing.FirstOrDefault()}'.");
            }
            if (response.StatusCode != HttpStatusCode.OK) throw Unexpected(response, basePath, "claim");
        }
    }

    public void Dispose()
    {
        if (_ownsClient) _http.Dispose();
    }

    /// <summary>A pointer file: the only kind of object the vault lets a writer replace.</summary>
    public static bool IsPointer(string key) => key.StartsWith("tenants/", StringComparison.Ordinal) && key.EndsWith("/LATEST", StringComparison.Ordinal);

    private static string ObjectPath(string key) => "v1/objects/" + string.Join('/', key.Split('/').Select(Uri.EscapeDataString));

    private static async Task<byte[]> BufferAsync(Stream content, CancellationToken cancellationToken)
    {
        if (content is MemoryStream ms && ms.Position == 0) return ms.ToArray();
        if (content.CanSeek) content.Position = 0;
        using var copy = new MemoryStream();
        await content.CopyToAsync(copy, cancellationToken).ConfigureAwait(false);
        return copy.ToArray();
    }

    /// <summary>
    /// Sends with retries on network errors and 5xx answers. Retrying is safe: writes are add-only (a repeated put finds
    /// the object and compares it), claims only move dates later, and a repeated delete finds nothing.
    /// </summary>
    private async Task<HttpResponseMessage> SendAsync(Func<HttpRequestMessage> create, string key, string operation, CancellationToken cancellationToken,
        HttpCompletionOption completion = HttpCompletionOption.ResponseContentRead)
    {
        for (var attempt = 1; ; attempt++)
        {
            HttpResponseMessage? response = null;
            try
            {
                using var request = create();
                response = await _http.SendAsync(request, completion, cancellationToken).ConfigureAwait(false);
                if ((int)response.StatusCode >= 500 && attempt < _maxAttempts)
                {
                    response.Dispose();
                    await _delay(Backoff(attempt), cancellationToken).ConfigureAwait(false);
                    continue;
                }
                if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized)
                {
                    response.Dispose();
                    throw new ObjectStoreAccessDeniedException(key, operation);
                }
                if (response.StatusCode == HttpStatusCode.MisdirectedRequest)
                {
                    var error = await ErrorOfAsync(response, cancellationToken).ConfigureAwait(false);
                    response.Dispose();
                    throw VaultTenantUnknownException.For(key, operation, error);
                }
                if (response.StatusCode == HttpStatusCode.Conflict && response.Headers.RetryAfter is not null
                    && await ErrorOfAsync(response, cancellationToken).ConfigureAwait(false) == VaultTenantMovingException.Error)
                {
                    response.Dispose();
                    throw new VaultTenantMovingException(VaultTenantUnknownException.TenantIn(key),
                        $"The vault cannot take {operation} on '{key}' now: a move of this tenant to another vault waits for its receipt. Try again shortly.");
                }
                return response;
            }
            catch (HttpRequestException ex) when (attempt < _maxAttempts)
            {
                response?.Dispose();
                await _delay(Backoff(attempt), cancellationToken).ConfigureAwait(false);
                _ = ex;
            }
            catch (HttpRequestException ex)
            {
                throw new ObjectStoreException($"The vault cannot be reached for {operation} on '{key}': {ex.Message}", ex);
            }
            catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                if (attempt >= _maxAttempts) throw new ObjectStoreException($"The vault did not answer {operation} on '{key}' in time.", ex);
                await _delay(Backoff(attempt), cancellationToken).ConfigureAwait(false);
            }
        }
    }

    /// <summary>The error code in a refusal's JSON body (unknown-tenant, tenant-moved, object-moved, tenant-moving), or null.</summary>
    private static async Task<string?> ErrorOfAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (response.Content.Headers.ContentType?.MediaType != "application/json") return null;
        try
        {
            await response.Content.LoadIntoBufferAsync(cancellationToken).ConfigureAwait(false);
            using var doc = await System.Text.Json.JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false),
                cancellationToken: cancellationToken).ConfigureAwait(false);
            return doc.RootElement.ValueKind == System.Text.Json.JsonValueKind.Object
                   && doc.RootElement.TryGetProperty("error", out var e) && e.ValueKind == System.Text.Json.JsonValueKind.String ? e.GetString() : null;
        }
        catch (System.Text.Json.JsonException)
        {
            return null;
        }
    }

    private static TimeSpan Backoff(int attempt) =>
        TimeSpan.FromMilliseconds(Math.Min(30_000, 200 * Math.Pow(2, attempt - 1)) * (0.5 + Random.Shared.NextDouble() / 2));

    private static ObjectStoreException Unexpected(HttpResponseMessage response, string key, string operation) =>
        new($"The vault answered {(int)response.StatusCode} to {operation} on '{key}'.");

    private sealed record LockedBody(DateTimeOffset? LockedUntil);

    /// <summary>The response body; disposes the response with it.</summary>
    private sealed class ResponseStream(HttpResponseMessage response, Stream inner) : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => response.Content.Headers.ContentLength ?? throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            inner.ReadAsync(buffer, cancellationToken);

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            inner.ReadAsync(buffer, offset, count, cancellationToken);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
                response.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}

/// <summary>
/// The vault does not hold the tenant the request was for (it answered 421) and refused it, with an alarm on its own
/// channel. Vaulty's placement list named the wrong vault: nothing was written, read or removed.
/// </summary>
public sealed class VaultTenantUnknownException(Guid? tenantId, string message, string? error = null) : ObjectStoreException(message)
{
    public Guid? TenantId { get; } = tenantId;

    /// <summary>The vault's reason: unknown-tenant, tenant-left, tenant-moved (it moved to another vault) or object-moved.</summary>
    public string Error { get; } = error ?? "unknown-tenant";

    /// <summary>The tenant, or the protected object, moved to another vault with a receipt: Vaulty follows it, nothing is wrong.</summary>
    public bool Moved => Error is "tenant-moved" or "object-moved";

    public static VaultTenantUnknownException For(string keyOrPath, string operation, string? error = null)
    {
        var tenant = TenantIn(keyOrPath);
        return new VaultTenantUnknownException(tenant, error switch
        {
            "tenant-moved" => $"The vault refused {operation}: tenant {tenant} moved to another vault.",
            "object-moved" => $"The vault refused {operation}: this protected object of tenant {tenant} moved to another vault.",
            _ => $"The vault refused {operation}: it does not hold tenant {tenant?.ToString() ?? "(unknown)"}. The placement of this tenant in Vaulty does not match the vaults.",
        }, error);
    }

    /// <summary>The tenant id in a key or API path (the segment after "tenants/").</summary>
    public static Guid? TenantIn(string? keyOrPath)
    {
        if (keyOrPath is null) return null;
        var at = keyOrPath.IndexOf("tenants/", StringComparison.Ordinal);
        if (at < 0) return null;
        var rest = keyOrPath[(at + 8)..];
        var end = rest.IndexOf('/');
        return Guid.TryParse(end < 0 ? rest : rest[..end], out var tenant) ? tenant : null;
    }
}

/// <summary>
/// A move of the tenant to another vault waits for its receipt; the vault takes no writes for it meanwhile (409 with
/// Retry-After). Transient: the same call succeeds shortly on this vault or, after the move, on the other.
/// </summary>
public sealed class VaultTenantMovingException(Guid? tenantId, string message) : ObjectStoreException(message)
{
    public const string Error = "tenant-moving";

    public Guid? TenantId { get; } = tenantId;
}
