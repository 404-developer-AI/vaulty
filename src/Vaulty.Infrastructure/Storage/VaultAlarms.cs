using System.Collections.Concurrent;
using System.Text.Json.Serialization;
using Dapper;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;
using Vaulty.Core.Notifications;
using Vaulty.Core.Security;
using Vaulty.Infrastructure.Access;
using Vaulty.Infrastructure.Audit;
using Vaulty.Infrastructure.Database;
using Vaulty.Infrastructure.Notifications;
using Vaulty.Infrastructure.Retention;
using Vaulty.Vault;

namespace Vaulty.Infrastructure.Storage;

/// <summary>
/// The alarm channels of the vaults, managed from the portal. The vault keeps them and sends to them itself, so whoever
/// takes over Vaulty still cannot silence it: a new channel works at once, a removal waits as long as a release and is
/// announced over every channel. Reading uses the restore and API certificate, changing the administration certificate.
/// Every change is in the audit log.
/// </summary>
public sealed class VaultAlarmChannels(StorageClientFactory factory, NpgsqlDataSource dataSource, bool allowPrivate = false)
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    public async Task<AlarmChannelsDto> ListAsync(UserAccess access, VaultSettings vault, CancellationToken cancellationToken = default)
    {
        Require(access);
        return await WithAsync(vault, VaultRoleNames.Reader, api => api.AlarmChannelsAsync(cancellationToken), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Adds a webhook to the vault and returns its signing secret (base64), which neither the vault nor Vaulty shows again.</summary>
    public async Task<AddedAlarmChannelDto> AddAsync(UserAccess access, VaultSettings vault, string name, string url, string format,
        CancellationToken cancellationToken = default)
    {
        Require(access);
        ArgumentNullException.ThrowIfNull(vault);
        if (AlarmChannelRules.Validate(name, url, format, allowPrivate) is { } problem) throw new InvalidOperationException(problem);
        var added = await WithAsync(vault, VaultRoleNames.Admin, api => api.AddAlarmChannelAsync(new AddAlarmChannelRequest(name.Trim(), url.Trim(), format), cancellationToken),
            cancellationToken).ConfigureAwait(false);
        await AuditAsync(access, "vault.alarm_channel_added", vault,
            new { channel = added.Channel.Id, name = added.Channel.Name, format, target = added.Channel.Target }, cancellationToken).ConfigureAwait(false);
        return added;
    }

    /// <summary>Asks the vault to remove a webhook; returns it with the date it goes, or null when it went at once.</summary>
    public async Task<AlarmChannelDto?> RemoveAsync(UserAccess access, VaultSettings vault, string channelId, CancellationToken cancellationToken = default)
    {
        Require(access);
        var pending = await WithAsync(vault, VaultRoleNames.Admin, api => api.RemoveAlarmChannelAsync(channelId, cancellationToken), cancellationToken).ConfigureAwait(false);
        await AuditAsync(access, "vault.alarm_channel_removal_requested", vault, new { channel = channelId, effective = pending?.RemovalEffectiveAt }, cancellationToken)
            .ConfigureAwait(false);
        return pending;
    }

    public async Task<AlarmChannelDto?> KeepAsync(UserAccess access, VaultSettings vault, string channelId, CancellationToken cancellationToken = default)
    {
        Require(access);
        var kept = await WithAsync(vault, VaultRoleNames.Admin, api => api.KeepAlarmChannelAsync(channelId, cancellationToken), cancellationToken).ConfigureAwait(false);
        if (kept is not null) await AuditAsync(access, "vault.alarm_channel_kept", vault, new { channel = channelId }, cancellationToken).ConfigureAwait(false);
        return kept;
    }

    public async Task<IReadOnlyList<AlarmTestResultDto>> TestAsync(UserAccess access, VaultSettings vault, CancellationToken cancellationToken = default)
    {
        Require(access);
        var results = await WithAsync(vault, VaultRoleNames.Admin, api => api.TestAlarmChannelsAsync(cancellationToken), cancellationToken).ConfigureAwait(false);
        await AuditAsync(access, "vault.alarm_test", vault, new { delivered = results.Count(r => r.Delivered), failed = results.Count(r => !r.Delivered) }, cancellationToken)
            .ConfigureAwait(false);
        return results;
    }

    private async Task AuditAsync(UserAccess access, string action, VaultSettings vault, object details, CancellationToken cancellationToken)
    {
        await using var session = await OrganizationSession.BeginAsync(dataSource, access, cancellationToken).ConfigureAwait(false);
        await AuditLog.WriteAsync(session, $"user:{access.UserId}", action, $"vault:{vault.Id}", details, cancellationToken).ConfigureAwait(false);
        await session.CommitAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task<T> WithAsync<T>(VaultSettings vault, string role, Func<VaultApi, Task<T>> action, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(vault);
        var connection = await factory.VaultConnectionAsync(vault, role, cancellationToken).ConfigureAwait(false);
        using var certificate = connection.ClientCertificate;
        using var http = connection.CreateHttpClient(Timeout);
        return await action(new VaultApi(http)).ConfigureAwait(false);
    }

    private static void Require(UserAccess access)
    {
        ArgumentNullException.ThrowIfNull(access);
        if (!access.Allows(Permissions.StorageManage)) throw new AccessException("You cannot manage the alarm channels of a vault.");
    }
}

/// <summary>How far the alarms of each vault have been passed on: the id of the last event per vault.</summary>
public sealed record VaultRelayState([property: JsonPropertyName("last_event")] IReadOnlyDictionary<Guid, long> LastEvent)
{
    public const string SettingKey = "storage.vault_alarm_relay";
}

/// <summary>
/// Passes every alarm a vault raises on to the webhooks of every organization, as <c>vault.alarm</c> (and the vault's daily
/// status as <c>vault.daily</c>), with the vault's own severity. This is a second way out next to the vault's own channels,
/// not a replacement: it stops when Vaulty stops. A vault that cannot be asked for a quarter of an hour raises a critical
/// <c>vault.unreachable</c> alert, settled when it answers again. When a vault is first seen, its history is skipped.
/// </summary>
public sealed class VaultAlarmRelay(PlatformSettings settings, StorageClientFactory factory, NpgsqlDataSource dataSource, TimeProvider clock,
    ILogger<VaultAlarmRelay> logger)
{
    public static readonly TimeSpan UnreachableAfter = TimeSpan.FromMinutes(15);
    private const int Batch = 200;
    private static readonly ConcurrentDictionary<Guid, DateTimeOffset> FailingSince = new();

    /// <summary>Daily status events of a vault; every other alarm is a <c>vault.alarm</c>.</summary>
    public static string KindOf(string vaultEventKind) => vaultEventKind is "daily-all-is-well" or "daily-attention"
        ? NotificationKinds.VaultDaily
        : NotificationKinds.VaultAlarm;

    /// <summary>
    /// The alarms among <paramref name="events"/> that are news after the last event seen, and the new last event. A vault
    /// seen for the first time (<paramref name="seen"/> null) has no news: its history is on the storage page.
    /// </summary>
    public static (IReadOnlyList<EventDto> Fresh, long Newest) Fresh(long? seen, IReadOnlyList<EventDto> events)
    {
        ArgumentNullException.ThrowIfNull(events);
        var newest = Math.Max(seen ?? 0, events.Count == 0 ? 0 : events.Max(e => e.Id));
        if (seen is not { } last) return ([], newest);
        return (events.Where(e => e.Alarm && e.Id > last).OrderBy(e => e.Id).ToList(), newest);
    }

    /// <summary>Asks every vault for its new alarms and publishes them; returns how many were published.</summary>
    public async Task<int> RunAsync(CancellationToken cancellationToken = default)
    {
        var storage = await settings.GetAsync<StorageSettings>(StorageSettings.SettingKey, cancellationToken).ConfigureAwait(false);
        if (storage is not { IsVault: true }) return 0;
        var state = await settings.GetAsync<VaultRelayState>(VaultRelayState.SettingKey, cancellationToken).ConfigureAwait(false)
                    ?? new VaultRelayState(new Dictionary<Guid, long>());
        var last = new Dictionary<Guid, long>(state.LastEvent);
        var published = 0;
        foreach (var vault in storage.AllVaults)
        {
            IReadOnlyList<EventDto> events;
            try
            {
                var connection = await factory.VaultConnectionAsync(vault, VaultRoleNames.Reader, cancellationToken).ConfigureAwait(false);
                using var certificate = connection.ClientCertificate;
                using var http = connection.CreateHttpClient(TimeSpan.FromSeconds(20));
                events = await new VaultApi(http).EventsAsync(Batch, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or Core.Abstractions.ObjectStoreException
                                           or InvalidOperationException or System.Security.Cryptography.CryptographicException)
            {
                await UnreachableAsync(vault, ex, cancellationToken).ConfigureAwait(false);
                continue;
            }
            await ReachableAsync(vault, cancellationToken).ConfigureAwait(false);
            var (fresh, newest) = Fresh(last.TryGetValue(vault.Id, out var seen) ? seen : null, events);
            if (fresh.Count > 0) published += await PublishAsync(vault, fresh, cancellationToken).ConfigureAwait(false);
            last[vault.Id] = newest;
        }
        if (!last.OrderBy(p => p.Key).SequenceEqual(state.LastEvent.OrderBy(p => p.Key)))
        {
            await settings.SetAsync(VaultRelayState.SettingKey, new VaultRelayState(last), "system:vault-alarms", cancellationToken).ConfigureAwait(false);
        }
        return published;
    }

    private async Task<int> PublishAsync(VaultSettings vault, IReadOnlyList<EventDto> events, CancellationToken cancellationToken)
    {
        var count = 0;
        foreach (var organization in await OrganizationsAsync(cancellationToken).ConfigureAwait(false))
        {
            await using var session = await OrganizationSession.BeginAsync(dataSource, organization, cancellationToken).ConfigureAwait(false);
            foreach (var e in events)
            {
                var severity = NotificationSeverity.Exists(e.Severity) ? e.Severity : NotificationSeverity.Warning;
                await NotificationEvents.PublishAsync(session, KindOf(e.Kind), null, null,
                    new { severity, message = e.Message, vault = vault.ServerName, vault_id = vault.Id, vault_event = e.Kind, vault_event_id = e.Id, at = e.At },
                    cancellationToken).ConfigureAwait(false);
                count++;
            }
            await session.CommitAsync(cancellationToken).ConfigureAwait(false);
        }
        return count;
    }

    private async Task UnreachableAsync(VaultSettings vault, Exception error, CancellationToken cancellationToken)
    {
        var now = clock.GetUtcNow();
        var since = FailingSince.GetOrAdd(vault.Id, now);
        logger.LogWarning("Vault {Vault} could not be asked for its alarms: {Error}", vault.ServerName, error.Message);
        if (now - since < UnreachableAfter) return;
        foreach (var organization in await OrganizationsAsync(cancellationToken).ConfigureAwait(false))
        {
            await using var session = await OrganizationSession.BeginAsync(dataSource, organization, cancellationToken).ConfigureAwait(false);
            await Alerts.RaiseAsync(session, null, null, NotificationKinds.VaultUnreachable, "critical",
                $"Vaulty cannot reach the vault {vault.ServerName} since {since:yyyy-MM-dd HH:mm} UTC: {error.Message.Split('\n')[0].Trim()} " +
                "Backups to it stop until it answers. Check the vault's console, its network and its storage service.",
                new { vault = vault.ServerName, vault_id = vault.Id, since }, cancellationToken).ConfigureAwait(false);
            await session.CommitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task ReachableAsync(VaultSettings vault, CancellationToken cancellationToken)
    {
        if (!FailingSince.TryRemove(vault.Id, out _)) return;
        foreach (var organization in await OrganizationsAsync(cancellationToken).ConfigureAwait(false))
        {
            await using var session = await OrganizationSession.BeginAsync(dataSource, organization, cancellationToken).ConfigureAwait(false);
            await session.Connection.ExecuteAsync(new CommandDefinition(
                "UPDATE vaulty.alerts SET resolved_at = @now WHERE kind = @kind AND tenant_id IS NULL AND resolved_at IS NULL AND details->>'vault_id' = @vault",
                new { now = clock.GetUtcNow(), kind = NotificationKinds.VaultUnreachable, vault = vault.Id.ToString() }, session.Transaction,
                cancellationToken: cancellationToken)).ConfigureAwait(false);
            await session.CommitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task<List<Guid>> OrganizationsAsync(CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        return (await connection.QueryAsync<Guid>(new CommandDefinition("SELECT vaulty.active_organization_ids()", cancellationToken: cancellationToken))
            .ConfigureAwait(false)).ToList();
    }
}

/// <summary>Runs <see cref="VaultAlarmRelay"/> every minute in the portal's process, which holds the vaults' certificates.</summary>
public sealed class VaultAlarmRelayService(IServiceScopeFactory scopes, ILogger<VaultAlarmRelayService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
        {
            try
            {
                await using var scope = scopes.CreateAsyncScope();
                await scope.ServiceProvider.GetRequiredService<VaultAlarmRelay>().RunAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is NpgsqlException or TimeoutException or InvalidOperationException)
            {
                logger.LogWarning("Vault alarms could not be passed on: {Error}", ex.GetType().Name);
            }
        }
    }
}
