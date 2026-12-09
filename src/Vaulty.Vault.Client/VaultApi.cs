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

    internal static void Ensure(HttpResponseMessage response, string operation)
    {
        if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized) throw new ObjectStoreAccessDeniedException("", operation);
        if (response.StatusCode == HttpStatusCode.MisdirectedRequest) throw VaultTenantUnknownException.For(response.RequestMessage?.RequestUri?.AbsolutePath ?? "", operation);
        if (!response.IsSuccessStatusCode) throw new ObjectStoreException($"The vault answered {(int)response.StatusCode} to {operation}.");
    }
}

/// <summary>The tenant left the vault (released and shredded there); the vault does not take it on again.</summary>
public sealed class VaultTenantLeftException(string message) : ObjectStoreException(message);

/// <summary>A legal hold on the vault covers the release that was asked for.</summary>
public sealed class VaultLegalHoldException(string message) : ObjectStoreException(message);
