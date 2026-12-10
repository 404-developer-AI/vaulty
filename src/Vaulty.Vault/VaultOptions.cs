namespace Vaulty.Vault;

/// <summary>Configuration of a vault (section <c>Vault</c>). No secrets: the TLS key is a file only the service reads.</summary>
public sealed class VaultOptions
{
    public const string Section = "Vault";

    /// <summary>Where objects are stored (on a vault: the ZFS dataset for objects).</summary>
    public string DataRoot { get; set; } = "/srv/vaulty-vault/objects";

    /// <summary>The metadata database and the server certificate (on a vault: the SSD of the system disk).</summary>
    public string StateDirectory { get; set; } = "/var/lib/vaulty-vault";

    /// <summary>HTTPS port for Vaulty, with a client certificate required.</summary>
    public int Port { get; set; } = 8475;

    /// <summary>Address the HTTPS port listens on (the address on the storage network).</summary>
    public string ListenAddress { get; set; } = "0.0.0.0";

    /// <summary>Plain HTTP health check, on 127.0.0.1 only. 0 turns it off.</summary>
    public int HealthPort { get; set; } = 8476;

    /// <summary>Largest object accepted.</summary>
    public long MaxObjectBytes { get; set; } = 256L * 1024 * 1024;

    /// <summary>
    /// The seal helper that sets the immutable flag. Empty turns sealing off, which is only for development on Windows
    /// and for tests: on a vault <c>vaulty doctor</c> refuses an empty value.
    /// </summary>
    public string SealHelper { get; set; } = "";

    /// <summary>
    /// The command that runs the key helper as root (for example through sudo), which gives each tenant's key files a ZFS
    /// dataset of their own. An installed vault uses <see cref="KeyHelperUnit"/> instead. With neither, key files stay
    /// on the data volume, which is only for development and tests: shredding a tenant then cannot reach the copies in
    /// the pool's snapshots.
    /// </summary>
    public string KeyHelper { get; set; } = "";

    /// <summary>
    /// The systemd template unit that runs the key helper as root, outside this service (for example
    /// <c>vaulty-vault-keys</c>, started as <c>vaulty-vault-keys@create-{tenant}.service</c>; a polkit rule set up by the
    /// installer lets the service user start exactly those units). Takes precedence over <see cref="KeyHelper"/>.
    /// </summary>
    public string KeyHelperUnit { get; set; } = "";

    /// <summary>Host name in the generated server certificate.</summary>
    public string ServerName { get; set; } = Environment.MachineName;

    /// <summary>The ZFS pool that holds the data root; empty during development.</summary>
    public string Pool { get; set; } = "";

    /// <summary>How often the vault checks its clock, applies releases and sends alarms.</summary>
    public TimeSpan MonitorInterval { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>Independent time servers; at least three must agree to confirm the clock after a restart.</summary>
    public string[] TimeServers { get; set; } = ["time.cloudflare.com", "time.google.com", "ntp.ubuntu.com", "pool.ntp.org"];

    /// <summary>
    /// The list of ZFS snapshots the snapshot schedule made and has not pruned yet, one name per line, kept by root
    /// (written by <c>vaulty vault snapshot</c>). A listed snapshot that no longer exists was deleted by someone else: an
    /// alarm. Empty turns the check off (development).
    /// </summary>
    public string SnapshotLedger { get; set; } = "";

    /// <summary>The datasets whose snapshots the ledger check expects (the pool's own datasets, not the tenants' key volumes).</summary>
    public string[] SnapshotDatasets { get; set; } = [];

    /// <summary>
    /// Where the metadata database is copied every hour (a dataset on the pool, so the pool's snapshots hold the copies).
    /// Empty turns the copy off (development).
    /// </summary>
    public string MetadataCopyDirectory { get; set; } = "";

    /// <summary>How often the vault takes a step in the moves it receives from other vaults.</summary>
    public TimeSpan MoveInterval { get; set; } = TimeSpan.FromSeconds(15);

    /// <summary>The vault's own alarm channel, independent of Vaulty.</summary>
    public AlarmOptions Alarms { get; set; } = new();

    internal string TempDirectory => Path.Combine(DataRoot, ".incoming");

    internal string MetadataPath => Path.Combine(StateDirectory, "vault.db");

    internal string ServerCertificatePath => Path.Combine(StateDirectory, "server.pfx");

    /// <summary>The vault's identity towards other vaults (see <see cref="PeerIdentity"/>).</summary>
    internal string PeerCertificatePath => Path.Combine(StateDirectory, "peer.pfx");
}
