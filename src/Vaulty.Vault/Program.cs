using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Configuration;
using Vaulty.Core;
using Vaulty.Vault;

// Vaulty Vault storage service.
//   vaulty-vault [serve]                                                  run the service
//   vaulty-vault clients list                                             trusted client certificates
//   vaulty-vault clients add --role <role> --name <name> --certificate <file>
//   vaulty-vault clients revoke <thumbprint>
//   vaulty-vault release-wait [<days>]                                    show or change the waiting period for releases
//   vaulty-vault clock [confirm]                                          the trusted time; confirm the system clock
//   vaulty-vault releases                                                 releases and legal holds
//   vaulty-vault events [<count>]                                         the vault's own log
//   vaulty-vault identity                                                 this vault's fingerprint for other vaults
//   vaulty-vault peers [list | confirm <fingerprint> | remove <fingerprint>]   other vaults trusted for moving tenants
//   vaulty-vault moves                                                    moves of tenants between vaults
//   vaulty-vault alarm-channels                                           every alarm channel and its last delivery
//   vaulty-vault test-alarm                                               send a test message over every alarm channel
//   vaulty-vault version
// Client commands are run on the vault's console; pairing from the Vaulty portal replaces them later.

var configuration = new ConfigurationBuilder()
    .AddJsonFile(Path.Combine(AppContext.BaseDirectory, "appsettings.json"), optional: true)
    .AddJsonFile("/etc/vaulty-vault/vault.json", optional: true)
    .AddEnvironmentVariables("VAULTY_VAULT_")
    .Build();
var options = configuration.GetSection(VaultOptions.Section).Get<VaultOptions>() ?? new VaultOptions();
var command = args.FirstOrDefault() ?? "serve";

switch (command)
{
    case "serve":
    {
        var clock = TimeProvider.System;
        using var certificate = ServerCertificate.LoadOrCreate(options.ServerCertificatePath, options.ServerName, clock);
        IObjectSealer sealer = string.IsNullOrEmpty(options.SealHelper) ? new NoSealer() : new HelperSealer(options.SealHelper, options.DataRoot);
        var app = VaultServer.Build(options, certificate, sealer, clock);
        var logger = app.Services.GetRequiredService<ILogger<FileObjectStore>>();
        if (!sealer.Enabled) logger.LogWarning("Sealing is off: stored objects do not get the immutable flag. Never run a vault like this");
        await app.Services.GetRequiredService<FileObjectStore>().RecoverAsync(CancellationToken.None);
        // Recovery tries to seal every object that has no immutable flag yet; what is still unsealed now cannot be sealed.
        if (sealer.Enabled && app.Services.GetRequiredService<MetadataStore>().Totals().Unsealed is > 0 and var unsealed)
        {
            app.Services.GetRequiredService<AlarmService>().Raise(AlarmService.Critical, "seal-failed",
                $"{Vaulty.Core.Text.Units.Count(unsealed, "object")} could not get the immutable flag; the seal helper fails (see the service log and vaulty doctor).");
        }
        logger.LogInformation("Vaulty Vault {Version} listening on {Address}:{Port}, server certificate {Thumbprint}",
            ProductInfo.Version, options.ListenAddress, options.Port, CertificateThumbprint.Of(certificate));
        await app.RunAsync();
        return 0;
    }
    case "clients":
        return Clients(args.Skip(1).ToArray(), new MetadataStore(options.MetadataPath));
    case "release-wait":
        return ReleaseWait(args.Skip(1).ToArray(), new MetadataStore(options.MetadataPath));
    case "clock":
        return Clock(args.Skip(1).ToArray(), new MetadataStore(options.MetadataPath));
    case "releases":
    {
        var metadata = new MetadataStore(options.MetadataPath);
        foreach (var r in metadata.ListReleases(pendingOnly: false))
        {
            Console.WriteLine($"#{r.Id,-5} {r.Status.ToString().ToLowerInvariant(),-9} {ReleaseKinds.Name(r.Kind),-16} tenant {r.Tenant} {r.ProtectedObject} effective {r.EffectiveAt:u}  by {r.RequestedBy}");
        }
        foreach (var h in metadata.ListLegalHolds())
        {
            Console.WriteLine($"hold  tenant {h.Tenant} {h.ProtectedObject} since {h.PlacedAt:u} by {h.PlacedBy}");
        }
        return 0;
    }
    case "events":
    {
        var count = args.Length > 1 && int.TryParse(args[1], out var n) ? n : 50;
        foreach (var e in new MetadataStore(options.MetadataPath).Events(count).Reverse())
        {
            Console.WriteLine($"{e.At:u}  {e.Severity,-8} {e.Kind,-28} {(e.Alarm ? e.SentAt is null ? "unsent" : "sent  " : "log   ")}  {e.Message}");
        }
        return 0;
    }
    case "pair":
    {
        // Shown on the console only: whoever types this code into Vaulty within 15 minutes pairs Vaulty with this vault.
        var metadata = new MetadataStore(options.MetadataPath);
        using var certificate = ServerCertificate.LoadOrCreate(options.ServerCertificatePath, options.ServerName, TimeProvider.System);
        var (code, expires) = PairingService.Open(metadata, DateTimeOffset.UtcNow);
        metadata.AddEvent(DateTimeOffset.UtcNow, AlarmService.Warning, "pairing-opened", "A pairing code was shown on the console.", alarm: true);
        Console.WriteLine();
        Console.WriteLine($"  Pairing code:  {code}");
        Console.WriteLine($"  Valid until:   {expires:u} (one use, {PairingProtocol.MaxAttempts} wrong tries close it)");
        Console.WriteLine($"  Address:       https://{options.ServerName}:{options.Port}");
        Console.WriteLine($"  Certificate:   {CertificateThumbprint.Of(certificate)}");
        Console.WriteLine();
        Console.WriteLine("  In Vaulty: Settings > Storage > Pair a vault. Enter the address and this code.");
        return 0;
    }
    case "identity":
    {
        using var identity = PeerIdentity.LoadOrCreate(options.PeerCertificatePath, options.ServerName, TimeProvider.System);
        Console.WriteLine();
        Console.WriteLine($"  This vault:    {options.ServerName}");
        Console.WriteLine($"  Fingerprint:   {identity.Fingerprint}");
        Console.WriteLine();
        Console.WriteLine("  On another vault, confirm this vault as a peer only when its console shows this same fingerprint.");
        return 0;
    }
    case "peers":
        return Peers(args.Skip(1).ToArray(), new MetadataStore(options.MetadataPath));
    case "moves":
    {
        var metadata = new MetadataStore(options.MetadataPath);
        foreach (var m in metadata.ListMoves())
        {
            var peer = metadata.FindPeer(m.Peer)?.Name ?? m.Peer[..12];
            Console.WriteLine($"{m.Id}  {MetadataStore.Name(m.Direction),-3} {MetadataStore.Name(m.Status),-9} tenant {m.Tenant} {m.ProtectedObject} " +
                              $"{(m.Direction == MoveDirection.Out ? "to" : "from")} {peer}  {m.Objects} objects  {m.Error}");
        }
        return 0;
    }
    case "alarm-channels":
    {
        // The channels set in this file, then the webhooks added from the portal, each with its last delivery.
        var metadata = new MetadataStore(options.MetadataPath);
        using var http = new HttpClient();
        var any = false;
        foreach (var channel in AlarmChannels.From(options.Alarms, http))
        {
            any = true;
            Console.WriteLine($"console  {channel.Name,-32} {Delivery(metadata.AlarmChannelStatusOf(channel.Key))}");
        }
        foreach (var channel in metadata.ListAlarmChannels())
        {
            any = true;
            var removal = channel.RemovalEffectiveAt is { } at ? $"  REMOVED ON {at:u} (asked by {channel.RemovalRequestedBy})" : "";
            Console.WriteLine($"portal   {"webhook " + channel.Name,-32} {Delivery(metadata.AlarmChannelStatusOf(channel.ChannelKey))}{removal}");
        }
        if (!any) Console.WriteLine("No alarm channel: this vault cannot warn anyone. Add one in Vaulty under Settings > Storage.");
        return any ? 0 : 1;
    }
    case "test-alarm":
    {
        using var http = new HttpClient();
        using var portalHttp = AlarmHttp.Create(options.Alarms.AllowPrivateWebhooks);
        var metadata = new MetadataStore(options.MetadataPath);
        var channels = AlarmChannels.From(options.Alarms, http)
            .Concat(metadata.ListAlarmChannels().Select(c => (IAlarmChannel)new PortalWebhookAlarmChannel(portalHttp, c, TimeProvider.System))).ToList();
        if (channels.Count == 0)
        {
            Console.WriteLine("No alarm channel is configured: this vault cannot warn anyone. Add one in Vaulty under Settings > Storage.");
            return 1;
        }
        var now = DateTimeOffset.UtcNow;
        var results = await AlarmChannels.TestAsync(options.ServerName, channels, now, TimeSpan.FromSeconds(30), CancellationToken.None);
        for (var i = 0; i < channels.Count; i++)
        {
            var (channel, error) = results[i];
            Console.WriteLine(error is null ? $"  {channel}: test alarm sent" : $"  {channel}: FAILED, {error}");
            metadata.RecordAlarmDelivery(channels[i].Key, now, error);
            metadata.AddEvent(now, error is null ? AlarmService.Info : AlarmService.Warning, "test-alarm",
                error is null ? $"A test alarm was sent over {channel}." : $"A test alarm could not be sent over {channel}: {error}", alarm: false);
        }
        return results.Any(r => r.Error is null) ? 0 : 1;
    }
    case "version":
        Console.WriteLine($"Vaulty Vault {ProductInfo.Version}");
        return 0;
    default:
        Console.Error.WriteLine($"Unknown command '{command}'. Use serve, pair, clients, release-wait, clock, releases, events, identity, peers, moves, alarm-channels, test-alarm or version.");
        return 2;
}

static string Delivery(AlarmChannelStatus? status) =>
    status is null ? "nothing sent yet"
    : status.LastErrorAt is { } failed && (status.LastSentAt is not { } sent || failed > sent) ? $"FAILING since {failed:u}: {status.LastError}"
    : $"last delivered {status.LastSentAt:u}";

static int Peers(string[] args, MetadataStore metadata)
{
    var now = TimeProvider.System.GetUtcNow();
    switch (args.FirstOrDefault() ?? "list")
    {
        case "list":
            foreach (var p in metadata.ListPeers())
            {
                Console.WriteLine($"{p.Fingerprint}  {p.State.ToString().ToLowerInvariant(),-9} {p.Name,-24} {p.Address}  proposed {p.ProposedAt:u} by {p.ProposedBy}");
            }
            return 0;
        case "confirm" when args.Length == 2:
        {
            // Only proposed peers can be confirmed, and only here: Vaulty can propose, never confirm.
            var proposed = metadata.ListPeers().Where(p => p.State == PeerState.Proposed).Select(p => p.Thumbprint);
            if (PeerIdentity.Resolve(args[1], proposed) is not { } thumbprint || !metadata.ConfirmPeer(thumbprint, now))
            {
                Console.Error.WriteLine("No proposed peer has that fingerprint. Run 'vaulty-vault peers' to see them.");
                return 1;
            }
            var peer = metadata.FindPeer(thumbprint)!;
            metadata.AddEvent(now, AlarmService.Warning, "peer-confirmed", $"Vault {peer.Name} ({peer.Fingerprint}) was confirmed as a peer on the console.", alarm: true);
            Console.WriteLine($"Confirmed {peer.Name} ({peer.Fingerprint}). Tenants can move between this vault and {peer.Name} once it confirmed this vault too.");
            return 0;
        }
        case "remove" when args.Length == 2:
        {
            if (PeerIdentity.Resolve(args[1], metadata.ListPeers().Select(p => p.Thumbprint)) is not { } thumbprint || !metadata.RemovePeer(thumbprint, now))
            {
                Console.Error.WriteLine("No peer has that fingerprint.");
                return 1;
            }
            metadata.AddEvent(now, AlarmService.Warning, "peer-removed", $"Peer {PeerIdentity.FingerprintOf(thumbprint)} was removed on the console.", alarm: true);
            Console.WriteLine("Removed. Moves with it stop at their next step.");
            return 0;
        }
        default:
            Console.Error.WriteLine("Usage: peers [list] | peers confirm <fingerprint> | peers remove <fingerprint>");
            return 2;
    }
}

static int ReleaseWait(string[] args, MetadataStore metadata)
{
    if (args.Length == 0)
    {
        Console.WriteLine($"Releases wait {ReleaseService.Wait(metadata).TotalDays} days.");
        return 0;
    }
    if (!int.TryParse(args[0], out var days))
    {
        Console.Error.WriteLine("Usage: release-wait [<days>]");
        return 2;
    }
    try
    {
        ReleaseService.SetWait(metadata, days, TimeProvider.System.GetUtcNow());
    }
    catch (ArgumentOutOfRangeException ex)
    {
        Console.Error.WriteLine(ex.Message);
        return 2;
    }
    Console.WriteLine($"Releases requested from now on wait {days} days. Pending releases keep their date.");
    return 0;
}

static int Clock(string[] args, MetadataStore metadata)
{
    var (trusted, suspicion) = TrustedClock.Recorded(metadata);
    var system = TimeProvider.System.GetUtcNow();
    if (args.FirstOrDefault() == "confirm")
    {
        Console.WriteLine($"System clock: {system:u}. The running vault accepts it as the trusted time within a minute.");
        TrustedClock.RequestConfirmation(metadata, system);
        metadata.AddEvent(system, AlarmService.Warning, "clock-confirm-requested", $"The time {system:u} was confirmed on the console.", alarm: true);
        return 0;
    }
    Console.WriteLine($"System clock:  {system:u}");
    Console.WriteLine($"Trusted time:  {(trusted is { } t ? t.ToString("u", System.Globalization.CultureInfo.InvariantCulture) : "not recorded yet")} (recorded every minute)");
    Console.WriteLine(suspicion is null ? "The clock is trusted." : $"NOT TRUSTED: {suspicion}{Environment.NewLine}Check the time, then run: vaulty-vault clock confirm");
    return 0;
}

static int Clients(string[] args, MetadataStore metadata)
{
    switch (args.FirstOrDefault())
    {
        case "list":
            foreach (var c in metadata.ListClients())
            {
                Console.WriteLine($"{c.Thumbprint}  {VaultPermissions.Name(c.Role),-8} {(c.RevokedAt is null ? "active " : "revoked")}  {c.Name}");
            }
            return 0;
        case "add":
        {
            var role = Option(args, "--role");
            var name = Option(args, "--name");
            var file = Option(args, "--certificate");
            if (!VaultPermissions.TryParse(role, out var parsed) || string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(file))
            {
                Console.Error.WriteLine("Usage: clients add --role <worker|reader|gc|admin|recover> --name <name> --certificate <file>");
                return 2;
            }
            using var certificate = X509CertificateLoader.LoadCertificateFromFile(file);
            var thumbprint = CertificateThumbprint.Of(certificate);
            if (metadata.FindClient(thumbprint) is not null)
            {
                Console.Error.WriteLine($"Certificate {thumbprint} is already known; a revoked certificate cannot be added again.");
                return 1;
            }
            metadata.AddClient(new VaultClient(thumbprint, parsed, name, TimeProvider.System.GetUtcNow(), null));
            Console.WriteLine($"Added {thumbprint} as {VaultPermissions.Name(parsed)}.");
            return 0;
        }
        case "revoke" when args.Length == 2:
            if (!metadata.RevokeClient(args[1], TimeProvider.System.GetUtcNow()))
            {
                Console.Error.WriteLine("No active client with that thumbprint.");
                return 1;
            }
            Console.WriteLine($"Revoked {args[1]}.");
            return 0;
        default:
            Console.Error.WriteLine("Usage: clients list | clients add ... | clients revoke <thumbprint>");
            return 2;
    }
}

static string? Option(string[] args, string name)
{
    var i = Array.IndexOf(args, name);
    return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
}
