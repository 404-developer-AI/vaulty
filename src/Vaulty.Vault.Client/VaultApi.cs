using System.Net;
using System.Net.Http.Json;
using System.Text;
using Vaulty.Core.Abstractions;

namespace Vaulty.Vault;

/// <summary>The non-object calls of a vault: status, its event log and the checks of a connection test.</summary>
public sealed class VaultApi(HttpClient http)
{
    public async Task<StatusDto> StatusAsync(CancellationToken cancellationToken = default)
    {
        using var response = await http.GetAsync("v1/status", cancellationToken).ConfigureAwait(false);
        Ensure(response, "status");
        return await response.Content.ReadFromJsonAsync<StatusDto>(cancellationToken).ConfigureAwait(false)
               ?? throw new ObjectStoreException("The vault sent an empty status.");
    }

    public async Task<IReadOnlyList<EventDto>> EventsAsync(int limit = 50, CancellationToken cancellationToken = default)
    {
        using var response = await http.GetAsync($"v1/events?limit={limit}", cancellationToken).ConfigureAwait(false);
        Ensure(response, "events");
        return await response.Content.ReadFromJsonAsync<List<EventDto>>(cancellationToken).ConfigureAwait(false) ?? [];
    }

    /// <summary>The vault's alarm channels, from its console and from the portal, with their last delivery (reader role).</summary>
    public async Task<AlarmChannelsDto> AlarmChannelsAsync(CancellationToken cancellationToken = default)
    {
        using var response = await http.GetAsync("v1/alarm-channels", cancellationToken).ConfigureAwait(false);
        Ensure(response, "alarm channels");
        return await response.Content.ReadFromJsonAsync<AlarmChannelsDto>(cancellationToken).ConfigureAwait(false) ?? new AlarmChannelsDto([], 0);
    }

    /// <summary>Adds an alarm webhook (admin role); the answer holds its signing secret, which the vault never shows again.</summary>
    public async Task<AddedAlarmChannelDto> AddAlarmChannelAsync(AddAlarmChannelRequest request, CancellationToken cancellationToken = default)
    {
        using var response = await http.PostAsJsonAsync("v1/alarm-channels", request, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Conflict)
        {
            var refusal = await response.Content.ReadFromJsonAsync<AlarmChannelRefusalDto>(cancellationToken).ConfigureAwait(false);
            throw new VaultAlarmChannelRefusedException(refusal?.Message ?? "The vault refused the alarm channel.");
        }
        Ensure(response, "add alarm channel");
        return await response.Content.ReadFromJsonAsync<AddedAlarmChannelDto>(cancellationToken).ConfigureAwait(false)
               ?? throw new ObjectStoreException("The vault sent an empty answer.");
    }

    /// <summary>
    /// Asks to remove an alarm webhook (admin role). Returns it with the date the removal takes effect, or null when it went at
    /// once (it had never delivered an alarm) or did not exist.
    /// </summary>
    public async Task<AlarmChannelDto?> RemoveAlarmChannelAsync(string id, CancellationToken cancellationToken = default)
    {
        using var response = await http.DeleteAsync($"v1/alarm-channels/{Uri.EscapeDataString(id)}", cancellationToken).ConfigureAwait(false);
        if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.NoContent) return null;
        Ensure(response, "remove alarm channel");
        return await response.Content.ReadFromJsonAsync<AlarmChannelDto>(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Withdraws the removal of an alarm webhook (admin role); null when no removal was pending.</summary>
    public async Task<AlarmChannelDto?> KeepAlarmChannelAsync(string id, CancellationToken cancellationToken = default)
    {
        using var response = await http.PostAsync($"v1/alarm-channels/{Uri.EscapeDataString(id)}/keep", null, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound) return null;
        Ensure(response, "keep alarm channel");
        return await response.Content.ReadFromJsonAsync<AlarmChannelDto>(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Sends a test alarm over every channel of the vault (admin role) and says per channel whether it arrived.</summary>
    public async Task<IReadOnlyList<AlarmTestResultDto>> TestAlarmChannelsAsync(CancellationToken cancellationToken = default)
    {
        using var response = await http.PostAsync("v1/alarm-channels/test", null, cancellationToken).ConfigureAwait(false);
        Ensure(response, "test alarm");
        return await response.Content.ReadFromJsonAsync<List<AlarmTestResultDto>>(cancellationToken).ConfigureAwait(false) ?? [];
    }

    /// <summary>Every release the vault knows, pending and closed (reader role).</summary>
    public async Task<IReadOnlyList<ReleaseDto>> ReleasesAsync(CancellationToken cancellationToken = default)
    {
        using var response = await http.GetAsync("v1/releases", cancellationToken).ConfigureAwait(false);
        Ensure(response, "releases");
        return await response.Content.ReadFromJsonAsync<List<ReleaseDto>>(cancellationToken).ConfigureAwait(false) ?? [];
    }

    /// <summary>
    /// Starts the release of a whole protected object or a whole tenant (admin role), or returns the pending one: requests
    /// never stack. Throws <see cref="VaultLegalHoldException"/> when a legal hold on the vault covers it.
    /// </summary>
    public async Task<ReleaseDto> RequestReleaseAsync(Guid tenantId, Guid? protectedObjectId, CancellationToken cancellationToken = default)
    {
        var request = new ReleaseRequest(protectedObjectId is null ? "tenant" : "protected-object", tenantId, protectedObjectId, null);
        using var response = await http.PostAsJsonAsync("v1/releases", request, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Conflict) throw new VaultLegalHoldException("A legal hold on the vault covers this release.");
        Ensure(response, "release");
        return await response.Content.ReadFromJsonAsync<ReleaseDto>(cancellationToken).ConfigureAwait(false)
               ?? throw new ObjectStoreException("The vault sent an empty release.");
    }

    /// <summary>Cancels a pending release (admin role). Null when it is not pending any more (applied, stopped or cancelled).</summary>
    public async Task<ReleaseDto?> CancelReleaseAsync(long id, CancellationToken cancellationToken = default)
    {
        using var response = await http.DeleteAsync($"v1/releases/{id}", cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound) return null;
        Ensure(response, "cancel release");
        return await response.Content.ReadFromJsonAsync<ReleaseDto>(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Places or lifts a legal hold on a tenant or one protected object (admin role). Placing stops pending releases it covers.</summary>
    public async Task SetLegalHoldAsync(Guid tenantId, Guid? protectedObjectId, bool hold, CancellationToken cancellationToken = default)
    {
        using var response = await http.PostAsJsonAsync(hold ? "v1/legal-holds" : "v1/legal-holds/lift", new LegalHoldRequest(tenantId, protectedObjectId),
            cancellationToken).ConfigureAwait(false);
        if (!hold && response.StatusCode == HttpStatusCode.NotFound) return;
        Ensure(response, "legal hold");
    }

    /// <summary>
    /// Crypto-shredding of a released tenant on the vault (gc role). Returns null when done, else the vault's reason:
    /// not-released, legal-hold or waiting.
    /// </summary>
    public async Task<ShredRefusalDto?> ShredAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        using var response = await http.PostAsync($"v1/tenants/{tenantId:D}/shred", null, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Conflict)
        {
            return await response.Content.ReadFromJsonAsync<ShredRefusalDto>(cancellationToken).ConfigureAwait(false)
                   ?? new ShredRefusalDto("unknown", "The vault refused.");
        }
        Ensure(response, "shred");
        return null;
    }

    /// <summary>The tenants the vault holds or held (reader, worker, gc and recovery roles).</summary>
    public async Task<IReadOnlyList<VaultTenantDto>> TenantsAsync(CancellationToken cancellationToken = default)
    {
        using var response = await http.GetAsync("v1/tenants", cancellationToken).ConfigureAwait(false);
        Ensure(response, "tenants");
        return await response.Content.ReadFromJsonAsync<List<VaultTenantDto>>(cancellationToken).ConfigureAwait(false) ?? [];
    }

    /// <summary>One tenant as the vault knows it; null when the vault never held it.</summary>
    public async Task<VaultTenantDto?> TenantAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        using var response = await http.GetAsync($"v1/tenants/{tenantId:D}", cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound) return null;
        Ensure(response, "tenant");
        return await response.Content.ReadFromJsonAsync<VaultTenantDto>(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Has the vault take on a tenant (admin role); admitting twice is harmless. Throws <see cref="VaultTenantLeftException"/>
    /// for a tenant that left the vault: it never comes back.
    /// </summary>
    public async Task<VaultTenantDto> AdmitTenantAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        using var response = await http.PostAsync($"v1/tenants/{tenantId:D}", null, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Conflict) throw new VaultTenantLeftException($"Tenant {tenantId} left this vault and cannot be admitted again.");
        Ensure(response, "admit tenant");
        return await response.Content.ReadFromJsonAsync<VaultTenantDto>(cancellationToken).ConfigureAwait(false)
               ?? throw new ObjectStoreException("The vault sent an empty answer.");
    }

    /// <summary>This vault's identity for other vaults: its server and peer certificates and the fingerprint (reader role).</summary>
    public async Task<VaultIdentityDto> IdentityAsync(CancellationToken cancellationToken = default)
    {
        using var response = await http.GetAsync("v1/identity", cancellationToken).ConfigureAwait(false);
        Ensure(response, "identity");
        return await response.Content.ReadFromJsonAsync<VaultIdentityDto>(cancellationToken).ConfigureAwait(false)
               ?? throw new ObjectStoreException("The vault sent an empty identity.");
    }

    /// <summary>The other vaults this vault knows as peers, proposed or confirmed (reader role).</summary>
    public async Task<IReadOnlyList<PeerDto>> PeersAsync(CancellationToken cancellationToken = default)
    {
        using var response = await http.GetAsync("v1/peers", cancellationToken).ConfigureAwait(false);
        Ensure(response, "peers");
        return await response.Content.ReadFromJsonAsync<List<PeerDto>>(cancellationToken).ConfigureAwait(false) ?? [];
    }

    /// <summary>
    /// Proposes another vault as a peer (admin role). The vault trusts it for nothing until an operator confirms the
    /// fingerprint on its console.
    /// </summary>
    public async Task<PeerDto> ProposePeerAsync(PeerProposalDto proposal, CancellationToken cancellationToken = default)
    {
        using var response = await http.PostAsJsonAsync("v1/peers", proposal, cancellationToken).ConfigureAwait(false);
        Ensure(response, "propose peer");
        return await response.Content.ReadFromJsonAsync<PeerDto>(cancellationToken).ConfigureAwait(false)
               ?? throw new ObjectStoreException("The vault sent an empty answer.");
    }

    /// <summary>Every move to or from this vault (reader role).</summary>
    public async Task<IReadOnlyList<MoveDto>> MovesAsync(CancellationToken cancellationToken = default)
    {
        using var response = await http.GetAsync("v1/moves", cancellationToken).ConfigureAwait(false);
        Ensure(response, "moves");
        return await response.Content.ReadFromJsonAsync<List<MoveDto>>(cancellationToken).ConfigureAwait(false) ?? [];
    }

    /// <summary>One move; null when this vault does not know it (reader role).</summary>
    public async Task<MoveDto?> MoveAsync(string id, CancellationToken cancellationToken = default)
    {
        using var response = await http.GetAsync($"v1/moves/{Uri.EscapeDataString(id)}", cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound) return null;
        Ensure(response, "move");
        return await response.Content.ReadFromJsonAsync<MoveDto>(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Starts a move of a tenant or one protected object away from this vault (admin role). Throws <see cref="VaultMoveRefusedException"/>.</summary>
    public Task<MoveDto> StartMoveAsync(StartMoveRequest request, CancellationToken cancellationToken = default) =>
        MoveCallAsync(() => http.PostAsJsonAsync("v1/moves", request, cancellationToken), "start move", cancellationToken);

    /// <summary>Has this vault receive a move another vault started (admin role). Throws <see cref="VaultMoveRefusedException"/>.</summary>
    public Task<MoveDto> ReceiveMoveAsync(ReceiveMoveRequest request, CancellationToken cancellationToken = default) =>
        MoveCallAsync(() => http.PostAsJsonAsync("v1/moves/incoming", request, cancellationToken), "receive move", cancellationToken);

    /// <summary>Cancels a move while that is still allowed (admin role); null when this vault does not know it.</summary>
    public async Task<MoveDto?> CancelMoveAsync(string id, CancellationToken cancellationToken = default)
    {
        using var response = await http.DeleteAsync($"v1/moves/{Uri.EscapeDataString(id)}", cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound) return null;
        if (response.StatusCode == HttpStatusCode.Conflict) throw await RefusalAsync(response, cancellationToken).ConfigureAwait(false);
        Ensure(response, "cancel move");
        return await response.Content.ReadFromJsonAsync<MoveDto>(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>After a completed move away: one page of what garbage collection may remove of it here (gc role).</summary>
    public async Task<DeletableDto> MoveDeletableAsync(string id, string? after, int limit = 1000, CancellationToken cancellationToken = default)
    {
        var path = $"v1/moves/{Uri.EscapeDataString(id)}/deletable?limit={limit}{(after is null ? "" : $"&after={Uri.EscapeDataString(after)}")}";
        using var response = await http.GetAsync(path, cancellationToken).ConfigureAwait(false);
        Ensure(response, "move deletable");
        return await response.Content.ReadFromJsonAsync<DeletableDto>(cancellationToken).ConfigureAwait(false) ?? new DeletableDto([], null);
    }

    private static async Task<MoveDto> MoveCallAsync(Func<Task<HttpResponseMessage>> send, string operation, CancellationToken cancellationToken)
    {
        using var response = await send().ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Conflict) throw await RefusalAsync(response, cancellationToken).ConfigureAwait(false);
        Ensure(response, operation);
        return await response.Content.ReadFromJsonAsync<MoveDto>(cancellationToken).ConfigureAwait(false)
               ?? throw new ObjectStoreException("The vault sent an empty move.");
    }

    private static async Task<VaultMoveRefusedException> RefusalAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        MoveRefusalDto? refusal = null;
        try
        {
            refusal = await response.Content.ReadFromJsonAsync<MoveRefusalDto>(cancellationToken).ConfigureAwait(false);
        }
        catch (System.Text.Json.JsonException)
        {
        }
        return new VaultMoveRefusedException(refusal?.Error ?? "refused", refusal?.Message ?? "The vault refused.");
    }

    /// <summary>
    /// What one role can do, without leaving anything behind on the vault: each probe either succeeds or is refused for a
    /// reason other than permission (a missing object, a missing release). Returns (check, passed, detail).
    /// </summary>
    public async Task<IReadOnlyList<(string Check, bool Passed, string Detail)>> ProbeAsync(string role, CancellationToken cancellationToken = default)
    {
        var results = new List<(string, bool, string)>();
        async Task Expect(string check, HttpMethod method, string path, HttpContent? content, params HttpStatusCode[] allowed)
        {
            try
            {
                using var request = new HttpRequestMessage(method, path) { Content = content };
                using var response = await http.SendAsync(request, cancellationToken).ConfigureAwait(false);
                var passed = allowed.Contains(response.StatusCode);
                results.Add((check, passed, passed ? "OK" : $"The vault answered {(int)response.StatusCode}."));
            }
            catch (HttpRequestException ex)
            {
                results.Add((check, false, $"Cannot reach the vault: {ex.Message}"));
            }
        }
        var nothing = $"probes/{Guid.NewGuid():N}";
        var probeTenant = Guid.Empty;
        switch (role)
        {
            case VaultRoleNames.Worker:
                // Writing is checked by replacing the probe pointer: a pointer is the one object that does not stay forever.
                var pointer = $"tenants/{probeTenant:D}/snapshots/{probeTenant:D}/LATEST";
                var body = new ByteArrayContent(Encoding.ASCII.GetBytes(Guid.NewGuid().ToString("D")));
                using (var request = new HttpRequestMessage(HttpMethod.Put, $"v1/objects/{pointer}") { Content = body })
                {
                    request.Headers.Add(VaultObjectStore.ReplaceHeader, "pointer");
                    try
                    {
                        using var response = await http.SendAsync(request, cancellationToken).ConfigureAwait(false);
                        results.Add(("Worker can write", response.StatusCode == HttpStatusCode.Created,
                            response.StatusCode == HttpStatusCode.Created ? "OK" : $"The vault answered {(int)response.StatusCode}."));
                    }
                    catch (HttpRequestException ex)
                    {
                        results.Add(("Worker can write", false, $"Cannot reach the vault: {ex.Message}"));
                    }
                }
                await Expect("Worker can read", HttpMethod.Get, $"v1/objects/{pointer}", null, HttpStatusCode.OK).ConfigureAwait(false);
                await Expect("Worker can list", HttpMethod.Get, "v1/list?prefix=tenants/&limit=1", null, HttpStatusCode.OK).ConfigureAwait(false);
                await Expect("Worker cannot delete", HttpMethod.Delete, $"v1/objects/{nothing}", null, HttpStatusCode.Forbidden).ConfigureAwait(false);
                break;
            case VaultRoleNames.Reader:
                await Expect("Restore and API can read status", HttpMethod.Get, "v1/status", null, HttpStatusCode.OK).ConfigureAwait(false);
                await Expect("Restore and API can list", HttpMethod.Get, "v1/list?prefix=tenants/&limit=1", null, HttpStatusCode.OK).ConfigureAwait(false);
                await Expect("Restore and API cannot write", HttpMethod.Put, $"v1/objects/{nothing}", new ByteArrayContent([1]), HttpStatusCode.Forbidden)
                    .ConfigureAwait(false);
                break;
            case VaultRoleNames.Gc:
                await Expect("Garbage collection can ask what may go", HttpMethod.Get, "v1/deletable?limit=1", null, HttpStatusCode.OK).ConfigureAwait(false);
                await Expect("Garbage collection can delete by the rules", HttpMethod.Delete, $"v1/objects/{nothing}", null, HttpStatusCode.NotFound)
                    .ConfigureAwait(false);
                await Expect("Garbage collection cannot read", HttpMethod.Get, $"v1/objects/{nothing}", null, HttpStatusCode.Forbidden).ConfigureAwait(false);
                break;
            case VaultRoleNames.Admin:
                await Expect("Administration can manage releases", HttpMethod.Delete, "v1/releases/0", null, HttpStatusCode.NotFound).ConfigureAwait(false);
                await Expect("Administration cannot read", HttpMethod.Get, $"v1/objects/{nothing}", null, HttpStatusCode.Forbidden).ConfigureAwait(false);
                break;
            case VaultRoleNames.Recover:
                await Expect("Recovery can list", HttpMethod.Get, "v1/list?prefix=tenants/&limit=1", null, HttpStatusCode.OK).ConfigureAwait(false);
                await Expect("Recovery cannot write", HttpMethod.Put, $"v1/objects/{nothing}", new ByteArrayContent([1]), HttpStatusCode.Forbidden)
                    .ConfigureAwait(false);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(role), role, "Unknown vault role.");
        }
        return results;
    }

    /// <summary>The error code of a refusal; the bodies of these calls are buffered already, so reading them does not block.</summary>
    private static string? ErrorOf(HttpResponseMessage response)
    {
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(response.Content.ReadAsStringAsync().GetAwaiter().GetResult());
            return doc.RootElement.ValueKind == System.Text.Json.JsonValueKind.Object && doc.RootElement.TryGetProperty("error", out var e)
                   && e.ValueKind == System.Text.Json.JsonValueKind.String ? e.GetString() : null;
        }
        catch (System.Text.Json.JsonException)
        {
            return null;
        }
    }

    internal static void Ensure(HttpResponseMessage response, string operation)
    {
        if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized) throw new ObjectStoreAccessDeniedException("", operation);
        if (response.StatusCode == HttpStatusCode.MisdirectedRequest)
        {
            throw VaultTenantUnknownException.For(response.RequestMessage?.RequestUri?.AbsolutePath ?? "", operation, ErrorOf(response));
        }
        if (response.StatusCode == HttpStatusCode.Conflict && response.Headers.RetryAfter is not null && ErrorOf(response) == VaultTenantMovingException.Error)
        {
            throw new VaultTenantMovingException(null, $"The vault cannot take {operation} now: a move of this tenant waits for its receipt. Try again shortly.");
        }
        if (!response.IsSuccessStatusCode) throw new ObjectStoreException($"The vault answered {(int)response.StatusCode} to {operation}.");
    }
}

/// <summary>The tenant left the vault (released and shredded there); the vault does not take it on again.</summary>
public sealed class VaultTenantLeftException(string message) : ObjectStoreException(message);

/// <summary>The vault refused an alarm channel (an address it may not send to, or too many channels).</summary>
public sealed class VaultAlarmChannelRefusedException(string message) : ObjectStoreException(message);

/// <summary>A legal hold on the vault covers the release that was asked for.</summary>
public sealed class VaultLegalHoldException(string message) : ObjectStoreException(message);

/// <summary>The vault refused to start, receive or cancel a move; <see cref="Error"/> is its reason code.</summary>
public sealed class VaultMoveRefusedException(string error, string message) : ObjectStoreException(message)
{
    public string Error { get; } = error;
}
