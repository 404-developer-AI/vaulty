using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;

namespace Vaulty.Vault;

/// <summary>Thrown by the test hook to stop a move step as a crash would: nothing after it runs.</summary>
internal sealed class SimulatedMoveCrashException(string point) : Exception($"Simulated crash at {point}.")
{
    public string Point { get; } = point;
}

/// <summary>
/// Moving a tenant, or one protected object, between two vaults that confirmed each other on their consoles. The vaults
/// do it between themselves; Vaulty only starts it and follows it, and cannot make a vault let go of data:
/// <list type="number">
/// <item>The receiver fetches everything the move covers from the source, over mutual TLS with its identity certificate,
/// and stores it with the content checked against the source's SHA-256. The source keeps serving the tenant.</item>
/// <item>When a pass finds nothing new, the receiver asks the source to freeze: writes in the move's scope wait.</item>
/// <item>The receiver takes the last objects, the claims, snapshot end dates, pending releases (with their dates) and
/// legal holds, checks that it holds every object with the source's content, and signs a receipt over the digest of it all.</item>
/// <item>The source checks the receipt: signed by the confirmed peer the move goes to, for exactly this move, for exactly what
/// it holds now. Only then does it let go of its copy; garbage collection removes it later.</item>
/// <item>The receiver serves the tenant from then on.</item>
/// </list>
/// An interruption at any point leaves at least one complete copy: the source lets go only for a receipt, and the receiver
/// signs only for what it checked.
/// </summary>
public sealed class MoveService(MetadataStore metadata, FileObjectStore store, PeerIdentity identity, AlarmService alarms, TimeProvider clock,
    VaultOptions options, IKeyVolumes keyVolumes, ILogger<MoveService> logger) : BackgroundService
{
    public const int Page = 1000;
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromMinutes(10);
    private readonly SemaphoreSlim _running = new(1, 1);

    /// <summary>Test hook: called at the points of a step where a crash is simulated.</summary>
    internal Func<string, ValueTask>? CrashHook { get; set; }

    private async ValueTask Reached(string point)
    {
        if (CrashHook is { } hook) await hook(point).ConfigureAwait(false);
    }

    // ---- the source

    public (MoveRefusal? Refusal, VaultMove? Move) Start(StartMoveRequest request, string by)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (metadata.ConfirmedPeer(request.PeerThumbprint) is not { } peer)
        {
            return (new MoveRefusal("unknown-peer", "The destination is not a confirmed peer of this vault. Confirm it on this vault's console first."), null);
        }
        var (refusal, move) = metadata.StartMoveOut(request.TenantId, request.ProtectedObjectId, peer.Thumbprint, clock.GetUtcNow(), by);
        if (move is not null)
        {
            alarms.Raise(AlarmService.Warning, "move-started",
                $"A move of {Scope(move)} to vault {peer.Name} ({peer.Fingerprint}) was started by {by}. This vault lets go of its copy only for a valid receipt of {peer.Name}.");
        }
        return (refusal, move);
    }

    public async Task<(MoveRefusal? Refusal, VaultMove? Move)> ReceiveAsync(ReceiveMoveRequest request, string by, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (metadata.ConfirmedPeer(request.PeerThumbprint) is not { } peer)
        {
            return (new MoveRefusal("unknown-peer", "The source is not a confirmed peer of this vault. Confirm it on this vault's console first."), null);
        }
        if (string.IsNullOrEmpty(request.MoveId) || request.MoveId.Length != 32 || !request.MoveId.All(Uri.IsHexDigit))
        {
            return (new MoveRefusal("invalid", "Invalid move id."), null);
        }
        var before = metadata.FindTenant(request.TenantId)?.State;
        var (refusal, move) = metadata.ReceiveMove(request.MoveId, request.TenantId, request.ProtectedObjectId, peer.Thumbprint, clock.GetUtcNow(), by);
        if (move is null) return (refusal, null);
        if (before == VaultTenantState.Moved && keyVolumes.Enabled)
        {
            // The tenant moved away earlier and comes back: its key volume must not be destroyed by that earlier wait.
            try
            {
                await keyVolumes.CancelAsync(request.TenantId, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or KeyVolumeRefusedException or InvalidOperationException)
            {
                logger.LogWarning(ex, "Could not stop the key helper's wait for tenant {Tenant}", request.TenantId);
            }
        }
        alarms.Raise(AlarmService.Info, "move-receiving", $"Receiving {Scope(move)} from vault {peer.Name} ({peer.Fingerprint}), asked by {by}.", alarm: false);
        return (null, move);
    }

    /// <summary>The receiver caught up and asks the source to hold writes. Only the move's own peer may ask.</summary>
    public bool Freeze(VaultMove move)
    {
        ArgumentNullException.ThrowIfNull(move);
        if (move.Status == MoveStatus.Frozen) return true;
        var frozen = metadata.FreezeMove(move.Id, clock.GetUtcNow());
        if (frozen) logger.LogWarning("Move {Move} of {Scope} is frozen: writes wait until the receipt", move.Id, Scope(move));
        return frozen;
    }

    /// <summary>
    /// Checks a receipt and, when it is valid, completes the move. Every refusal raises a critical alarm on this vault's own
    /// channel: a receipt that does not count is either a fault or an attempt to make this vault let go of data.
    /// </summary>
    public (ReceiptProblem Problem, VaultMove? Move) AcceptReceipt(string id, MoveReceiptDto receipt, string presentedBy)
    {
        var (problem, move) = Check(id, receipt);
        if (problem != ReceiptProblem.None)
        {
            alarms.Raise(AlarmService.Critical, "receipt-refused",
                $"A receipt for move {id}, presented by {presentedBy}, was refused: {MoveReceipts.Explain(problem)} Nothing was let go.");
            return (problem, move);
        }
        alarms.Raise(AlarmService.Warning, "move-completed",
            $"Move {id} of {Scope(move!)} completed with a valid receipt of {metadata.FindPeer(move!.Peer)?.Name}: this vault no longer serves it, and garbage collection may remove its copy here.");
        if (move.ProtectedObject is null && keyVolumes.Enabled)
        {
            // The key helper's own wait starts now, so this vault's copy of the tenant's keys can be destroyed later.
            _ = Task.Run(async () =>
            {
                try
                {
                    await keyVolumes.ReleaseAsync(move.Tenant, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is IOException or KeyVolumeRefusedException or InvalidOperationException)
                {
                    logger.LogWarning(ex, "Could not start the key helper's wait for moved tenant {Tenant}", move.Tenant);
                }
            });
        }
        return (ReceiptProblem.None, metadata.FindMove(id));
    }

    private (ReceiptProblem, VaultMove?) Check(string id, MoveReceiptDto receipt)
    {
        if (metadata.FindMove(id) is not { Direction: MoveDirection.Out } move) return (ReceiptProblem.WrongMove, null);
        if (move.Status == MoveStatus.Completed) return (ReceiptProblem.AlreadyUsed, move);
        if (move.Status != MoveStatus.Frozen) return (ReceiptProblem.NotFrozen, move);
        if (metadata.ConfirmedPeer(move.Peer) is not { } peer) return (ReceiptProblem.UnknownSigner, move);
        var (problem, payload) = MoveReceipts.Open(receipt, peer.Certificate);
        if (problem != ReceiptProblem.None) return (problem, move);
        if (payload!.Move != move.Id || payload.Tenant != move.Tenant || payload.ProtectedObject != move.ProtectedObject) return (ReceiptProblem.WrongMove, move);
        if (payload.Source != identity.Thumbprint || payload.Destination != move.Peer) return (ReceiptProblem.WrongVault, move);
        var (digest, objects, bytes) = metadata.ComputeDigest(move);
        if (!CryptographicOperations.FixedTimeEquals(System.Text.Encoding.ASCII.GetBytes(digest), System.Text.Encoding.ASCII.GetBytes(payload.Digest))
            || objects != payload.Objects || bytes != payload.Bytes)
        {
            return (ReceiptProblem.DigestMismatch, move);
        }
        return metadata.CompleteMoveOut(move.Id, MoveReceipts.Serialize(receipt), digest, objects, bytes, clock.GetUtcNow())
            ? (ReceiptProblem.None, move)
            : (ReceiptProblem.AlreadyUsed, move);
    }

    /// <summary>Cancels a move on this vault: a source move until it completes, a receiving move while it copies.</summary>
    public bool Cancel(string id, string by)
    {
        var move = metadata.FindMove(id);
        if (move is null || !metadata.EndMove(id, MoveStatus.Cancelled, clock.GetUtcNow(), $"cancelled by {by}")) return false;
        alarms.Raise(AlarmService.Warning, "move-cancelled", $"Move {id} of {Scope(move)} was cancelled by {by}. Nothing was let go.");
        return true;
    }

    // ---- the receiver

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "Moving between vaults failed; it is tried again at the next interval");
            }
            await Task.Delay(options.MoveInterval, stoppingToken).ConfigureAwait(false);
        }
    }

    /// <summary>One step of every move this vault receives. Returns the moves that are still under way.</summary>
    public async Task<int> RunOnceAsync(CancellationToken cancellationToken)
    {
        await _running.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var active = 0;
            foreach (var move in metadata.ListMoves(activeOnly: true).Where(m => m.Direction == MoveDirection.In))
            {
                try
                {
                    await StepAsync(move, cancellationToken).ConfigureAwait(false);
                    if (metadata.FindMove(move.Id) is { Active: true, Error: not null } still && still.Status == move.Status) metadata.SetMoveError(move.Id, null);
                }
                catch (MoveFailedException ex)
                {
                    if (move.Status == MoveStatus.Copying) Fail(move, ex.Message);
                    else FailReceipted(move, ex.Message);
                }
                catch (Exception ex) when (ex is HttpRequestException or IOException or TaskCanceledException or MoveTransientException
                                               && !cancellationToken.IsCancellationRequested)
                {
                    // The source cannot be reached or answered something unexpected: tried again at the next round.
                    logger.LogWarning(ex, "Move {Move} could not take a step", move.Id);
                    metadata.SetMoveError(move.Id, ex.Message);
                }
                if (metadata.FindMove(move.Id) is { Active: true }) active++;
            }
            return active;
        }
        finally
        {
            _running.Release();
        }
    }

    private async Task StepAsync(VaultMove move, CancellationToken cancellationToken)
    {
        if (metadata.ConfirmedPeer(move.Peer) is not { } peer)
        {
            // Removed on the console while the move ran: this vault trusts it for nothing any more.
            if (move.Status == MoveStatus.Copying) Fail(move, "The source is no longer a confirmed peer of this vault.");
            else metadata.SetMoveError(move.Id, "The source is no longer a confirmed peer of this vault.");
            return;
        }
        using var http = new VaultConnection(new Uri(peer.Address), peer.ServerThumbprint, identity.Certificate).CreateHttpClient(RequestTimeout);
        var source = await GetAsync<MoveDto>(http, $"v1/moves/{move.Id}", cancellationToken).ConfigureAwait(false);
        if (source is null)
        {
            if (move.Status == MoveStatus.Copying) Fail(move, "The source does not know this move.");
            return;
        }
        if (source.TenantId != move.Tenant || source.ProtectedObjectId != move.ProtectedObject || source.Direction != "out")
        {
            Fail(move, "The source describes another move under this id.");
            return;
        }
        switch (move.Status)
        {
            case MoveStatus.Copying when source.Status is "cancelled":
                metadata.EndMove(move.Id, MoveStatus.Cancelled, clock.GetUtcNow(), "cancelled on the source");
                alarms.Raise(AlarmService.Info, "move-cancelled", $"Move {move.Id} of {Scope(move)} was cancelled on the source.", alarm: false);
                return;
            case MoveStatus.Copying when source.Status == "copying":
            {
                var copied = await CopyAsync(http, move, cancellationToken).ConfigureAwait(false);
                if (copied == 0)
                {
                    // Caught up: from now on the source holds writes, so the last pass sees everything.
                    using var response = await http.PostAsync($"v1/moves/{move.Id}/freeze", null, cancellationToken).ConfigureAwait(false);
                    Ensure(response, "freeze");
                    await Reached("frozen").ConfigureAwait(false);
                }
                return;
            }
            case MoveStatus.Copying when source.Status == "frozen":
                await FinishAsync(http, peer, move, cancellationToken).ConfigureAwait(false);
                await DeliverAsync(http, metadata.FindMove(move.Id)!, cancellationToken).ConfigureAwait(false);
                return;
            case MoveStatus.Copying:
                Fail(move, $"The source reports the move as {source.Status} before any receipt.");
                return;
            case MoveStatus.Receipted:
                await DeliverAsync(http, move, cancellationToken, source).ConfigureAwait(false);
                return;
        }
    }

    /// <summary>Copies what is missing here; returns how many objects it copied.</summary>
    private async Task<int> CopyAsync(HttpClient http, VaultMove move, CancellationToken cancellationToken)
    {
        var copied = 0;
        string? after = null;
        while (true)
        {
            var page = await GetAsync<MoveObjectsPage>(http, $"v1/moves/{move.Id}/objects?limit={Page}{(after is null ? "" : $"&after={Uri.EscapeDataString(after)}")}",
                cancellationToken).ConfigureAwait(false) ?? throw new MoveTransientException("The source did not list the move.");
            foreach (var o in page.Items)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (await EnsureAsync(http, move, o, cancellationToken).ConfigureAwait(false))
                {
                    copied++;
                    await Reached("copied-object").ConfigureAwait(false);
                }
            }
            if (page.Next is null) return copied;
            after = page.Next;
        }
    }

    /// <summary>
    /// Makes sure this vault holds <paramref name="o"/> with the source's content; true when it had to copy it. A stored
    /// object with other content fails the move: content-addressed data never differs, so something is wrong.
    /// </summary>
    private async Task<bool> EnsureAsync(HttpClient http, VaultMove move, MoveObjectDto o, CancellationToken cancellationToken)
    {
        if (!ObjectKeys.IsValid(o.Key) || ObjectKeys.TenantOf(o.Key) != move.Tenant || !VaultServer.TryParseSha256(o.Sha256, out var sha))
        {
            throw new MoveFailedException($"The source listed an object outside the move: {o.Key}.");
        }
        var pointer = ObjectKeys.IsPointer(o.Key);
        if (store.Head(o.Key) is { } local)
        {
            if (CryptographicOperations.FixedTimeEquals(local.Sha256, sha!)) return false;
            if (!pointer) throw new MoveFailedException($"Object {o.Key} is stored here with other content than on the source.");
        }
        using var response = await http.GetAsync($"v1/moves/{move.Id}/content/{o.Key}", HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound) return false;
        Ensure(response, "fetch");
        await using var content = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        // A pointer is replaced as a whole; it is a cache and not part of the checks.
        var result = await store.PutAsync(o.Key, content, pointer ? null : sha, cancellationToken, replacePointer: pointer).ConfigureAwait(false);
        return result.Refusal switch
        {
            PutRefusal.None => true,
            PutRefusal.AlreadyExists => false,
            PutRefusal.HashMismatch => throw new MoveTransientException($"Object {o.Key} arrived with other content than the source listed; it is fetched again."),
            var refusal => throw new MoveFailedException($"Object {o.Key} could not be stored here: {refusal}."),
        };
    }

    /// <summary>The last pass while the source holds writes: the last objects, then the metadata, then the receipt.</summary>
    private async Task FinishAsync(HttpClient http, VaultPeer peer, VaultMove move, CancellationToken cancellationToken)
    {
        using var digest = new MoveDigest(move.Id, move.Tenant, move.ProtectedObject);
        string? after = null;
        while (true)
        {
            var page = await GetAsync<MoveObjectsPage>(http, $"v1/moves/{move.Id}/objects?limit={Page}{(after is null ? "" : $"&after={Uri.EscapeDataString(after)}")}",
                cancellationToken).ConfigureAwait(false) ?? throw new MoveTransientException("The source did not list the move.");
            foreach (var o in page.Items)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (await EnsureAsync(http, move, o, cancellationToken).ConfigureAwait(false)) await Reached("copied-object").ConfigureAwait(false);
                // The check: this vault holds the object with exactly the source's content.
                var local = store.Head(o.Key);
                if (local is null || local.Size != o.Size || Convert.ToHexStringLower(local.Sha256) != o.Sha256)
                {
                    if (!ObjectKeys.IsPointer(o.Key) || local is null) throw new MoveTransientException($"Object {o.Key} is not here as the source has it.");
                }
                digest.Object(o.Key, o.Size, o.Sha256);
            }
            if (page.Next is null) break;
            after = page.Next;
        }
        after = null;
        while (true)
        {
            var page = await GetAsync<MoveClaimsPage>(http, $"v1/moves/{move.Id}/claims?limit={Page}{(after is null ? "" : $"&after={Uri.EscapeDataString(after)}")}",
                cancellationToken).ConfigureAwait(false) ?? throw new MoveTransientException("The source did not list the claims.");
            if (page.Items.Any(c => move.ProtectedObject is { } only && c.ProtectedObjectId != only))
            {
                throw new MoveFailedException("The source listed claims of other protected objects than the one that moves.");
            }
            if (metadata.ImportClaims(move.Tenant, page.Items) is { Count: > 0 } missing)
            {
                throw new MoveTransientException($"{Core.Text.Units.Count(missing.Count, "claimed object")} {(missing.Count == 1 ? "is" : "are")} not here yet, such as {missing[0]}.");
            }
            foreach (var c in page.Items) digest.Claim(c.Key, c.ProtectedObjectId, c.RetainUntilMs);
            if (page.Next is null) break;
            after = page.Next;
        }
        await Reached("claims-imported").ConfigureAwait(false);
        after = null;
        while (true)
        {
            var page = await GetAsync<MoveSnapshotsPage>(http, $"v1/moves/{move.Id}/snapshots?limit={Page}{(after is null ? "" : $"&after={Uri.EscapeDataString(after)}")}",
                cancellationToken).ConfigureAwait(false) ?? throw new MoveTransientException("The source did not list the snapshots.");
            metadata.ImportSnapshots(move.Tenant, page.Items);
            foreach (var s in page.Items) digest.Snapshot(s.SnapshotId, s.ProtectedObjectId, s.RetainUntilMs, s.CommittedMs);
            if (page.Next is null) break;
            after = page.Next;
        }
        var state = await GetAsync<MoveStateDto>(http, $"v1/moves/{move.Id}/state", cancellationToken).ConfigureAwait(false)
                    ?? throw new MoveTransientException("The source did not send the releases and legal holds.");
        metadata.ImportState(move.Tenant, state, peer.Name);
        foreach (var r in state.Releases) digest.Release(r.Kind, r.ProtectedObjectId, r.ShortenByMs, r.RequestedMs, r.EffectiveMs);
        foreach (var h in state.Holds) digest.Hold(h.ProtectedObjectId);
        var (objects, bytes) = (digest.Objects, digest.Bytes);
        var value = digest.Finish();
        await Reached("verified").ConfigureAwait(false);

        var payload = new MoveReceiptPayload(MoveReceiptPayload.ReceiptType, move.Id, move.Tenant, move.ProtectedObject, move.Peer, identity.Thumbprint,
            objects, bytes, value, clock.GetUtcNow());
        var receipt = MoveReceipts.Sign(payload, identity.Certificate);
        if (!metadata.SetReceipted(move.Id, MoveReceipts.Serialize(receipt), value, objects, bytes))
        {
            throw new MoveTransientException("The move changed while its receipt was made.");
        }
        logger.LogInformation("Move {Move}: {Objects} objects ({Bytes} bytes) checked; receipt issued", move.Id, objects, bytes);
        await Reached("receipted").ConfigureAwait(false);
    }

    /// <summary>Hands the receipt to the source, or learns that the source already took it.</summary>
    private async Task DeliverAsync(HttpClient http, VaultMove move, CancellationToken cancellationToken, MoveDto? source = null)
    {
        var receipt = MoveReceipts.Deserialize(move.Receipt) ?? throw new InvalidOperationException("A receipted move without its receipt.");
        source ??= await GetAsync<MoveDto>(http, $"v1/moves/{move.Id}", cancellationToken).ConfigureAwait(false);
        switch (source?.Status)
        {
            case "completed" when source.ReceiptSha256 == MoveReceipts.Hash(receipt):
                Complete(move);
                return;
            case "completed":
                FailReceipted(move, "The source completed the move with another receipt.");
                return;
            case "cancelled":
                // The source cancelled before it took the receipt: it keeps its copy, so this one is not the tenant's.
                metadata.EndMove(move.Id, MoveStatus.Cancelled, clock.GetUtcNow(), "cancelled on the source", sourceEnded: true);
                alarms.Raise(AlarmService.Warning, "move-cancelled", $"Move {move.Id} of {Scope(move)} was cancelled on the source after the receipt was issued; the source keeps the tenant.");
                return;
            case "frozen":
                break;
            default:
                throw new MoveTransientException($"The source reports the move as {source?.Status ?? "unknown"}.");
        }
        using var response = await http.PostAsJsonAsync($"v1/moves/{move.Id}/receipt", receipt, cancellationToken).ConfigureAwait(false);
        await Reached("delivered").ConfigureAwait(false);
        if (response.IsSuccessStatusCode)
        {
            Complete(move);
            return;
        }
        if (response.StatusCode == HttpStatusCode.Conflict)
        {
            var refusal = await response.Content.ReadFromJsonAsync<MoveRefusalDto>(cancellationToken).ConfigureAwait(false);
            if (refusal?.Error == "already-used")
            {
                // Taken at an earlier attempt whose answer was lost: the next round reads the source's status.
                throw new MoveTransientException("The source already took a receipt; its status decides at the next round.");
            }
            FailReceipted(move, $"The source refused the receipt: {refusal?.Message ?? "no reason given"}");
            return;
        }
        Ensure(response, "receipt");
    }

    private void Complete(VaultMove move)
    {
        if (!metadata.CompleteMoveIn(move.Id, clock.GetUtcNow())) return;
        alarms.Raise(AlarmService.Warning, "move-received",
            $"Move {move.Id} of {Scope(move)} completed: this vault holds it now ({move.Objects} objects, {move.Bytes} bytes, checked).");
    }

    private void Fail(VaultMove move, string reason)
    {
        if (metadata.EndMove(move.Id, MoveStatus.Failed, clock.GetUtcNow(), reason))
        {
            alarms.Raise(AlarmService.Critical, "move-failed", $"Move {move.Id} of {Scope(move)} failed: {reason} The source keeps the tenant.");
        }
    }

    /// <summary>A receipted move the source will never take: it keeps its copy, so this one is not the tenant's.</summary>
    private void FailReceipted(VaultMove move, string reason)
    {
        metadata.SetMoveError(move.Id, reason);
        alarms.RaiseThrottled(AlarmService.Critical, "move-failed", $"Move {move.Id} of {Scope(move)}: {reason} Check the move on both vaults.",
            throttleKey: $"move-failed:{move.Id}");
    }

    private static async Task<T?> GetAsync<T>(HttpClient http, string path, CancellationToken cancellationToken) where T : class
    {
        using var response = await http.GetAsync(path, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound) return null;
        Ensure(response, path);
        return await response.Content.ReadFromJsonAsync<T>(cancellationToken).ConfigureAwait(false);
    }

    private static void Ensure(HttpResponseMessage response, string operation)
    {
        if (!response.IsSuccessStatusCode) throw new MoveTransientException($"The source answered {(int)response.StatusCode} to {operation}.");
    }

    internal static string Scope(VaultMove move) =>
        move.ProtectedObject is { } o ? $"protected object {o} of tenant {move.Tenant}" : $"tenant {move.Tenant}";
}

/// <summary>A move step that may succeed when tried again (the source could not be reached, content arrived damaged).</summary>
public sealed class MoveTransientException(string message) : Exception(message);

/// <summary>A move that cannot succeed (content differs, the source listed something outside the move).</summary>
public sealed class MoveFailedException(string message) : Exception(message);
