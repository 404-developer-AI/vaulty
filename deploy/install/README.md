# Vaulty installer

Templates and the bootstrap script used to install and update Vaulty on a single Ubuntu 24.04 LTS host.
Everything here is generic: the `vaulty` CLI (project `Vaulty.Cli`) fills the `{{PLACEHOLDER}}` values at install
time from the answers you give in the interactive wizard or in an answers file.

## Install or update

```bash
curl -fsSL https://<release-host>/get-vaulty.sh | sudo bash
```

The same command installs a fresh host and updates an existing one. Options are passed after `--`:

```bash
curl -fsSL https://<release-host>/get-vaulty.sh | sudo bash -s -- --version 1.4.2
curl -fsSL https://<release-host>/get-vaulty.sh | sudo bash -s -- --answers /root/vaulty-answers.yaml
```

The bootstrap script only verifies and unpacks the signed release, then hands over to `vaulty bootstrap`. All
installation logic lives in the signed CLI, not in the script.

## What gets installed

| Component | How | Listens on |
|---|---|---|
| PostgreSQL 17 + pgBackRest | native packages (PGDG) | Unix socket, 127.0.0.1:5432 |
| Vaulty Web, API, Workers, GC | systemd units, self-contained .NET binaries, one OS user each | 127.0.0.1 only |
| Caddy | native package | 0.0.0.0:80 / 443 |
| Temporal server + UI, Valkey | Docker Compose started by a systemd unit | 127.0.0.1 only |

## Before you install: host name and TPM

- **Host name.** Point the host name (an A or AAAA record) to the public address whose ports 80 and 443 reach this
  host, and let the change propagate before you install. Caddy requests the certificate right after the installation;
  the certificate authority checks the address it finds in public DNS, and after five failed attempts in an hour it
  waits an hour before the next. The installer says where the name points before it starts, and after the
  installation shows whether the certificate was obtained or why it was refused. Caddy keeps trying by itself; once DNS
  or the port forwarding is right, `systemctl reload caddy` tries at once.
- **TPM.** Give a virtual machine a TPM 2.0 before you install. When the TPM's software libraries are missing (a fresh
  Ubuntu), the installer installs them; without a TPM the master key and the disks are bound to the host key only.

## Disks

A new installation needs three disks, and the installer refuses to start without them:

| Disk | Size | Mounted at | Holds |
|---|---|---|---|
| System | 64 GB | `/` | Ubuntu, `/opt/vaulty`, `/etc/vaulty` |
| PostgreSQL | 256 GB, empty | `/srv/vaulty-data` | the database |
| Work space | 128 GB, empty | `/var/lib/vaulty/staging` | packs being built, restore and export buffers |

Name the two empty disks in the wizard or in the answers file (`disks.postgresql`, `disks.staging`). Both are
encrypted with LUKS2 (bound to the TPM when there is one; the recovery passphrase is in the installation report),
formatted with ext4 and mounted. The installer formats only an empty disk: a disk with partitions or a file system
is refused, so clear it first (`wipefs -a /dev/sdX`) if everything on it may be erased.

Keep the recovery passphrase of the report in your password manager before you delete the report. With a TPM the
disks open at boot by themselves. When the TPM does not open one (for example after a change to the Secure Boot keys of
a virtual machine), the host still starts: PostgreSQL and the services that need the disk wait, and `vaulty status`
and `vaulty doctor` name the locked disk with the command to unlock it with the passphrase. Ubuntu measures every
kernel module it loads into the TPM; so the probing of the disks finishes and the cipher modules are loaded before the
TPM is asked for a disk key (a drop-in next to each disk's `systemd-cryptsetup@` unit, which every update brings up
to date).

Vaulty watches the three disks every five minutes: a warning from 70 % used, a critical alert from 85 %, and a
warning when, at the growth of the last 30 days, a disk is full within 60 days. The alerts appear in the web
interface and go out by mail and webhook (event `host.disk`); `vaulty doctor` shows the same.

### Moving to three disks

A host installed before 0.2.0 keeps PostgreSQL and the work space on the system disk. Updates keep working, but
`vaulty update` and `vaulty doctor` warn about it. To move to three disks (as root, in a quiet hour; the services are
stopped for as long as the database copy takes):

1. Add a disk of 256 GB and one of 128 GB to the host and find their names with `lsblk` (here `/dev/sdb` and
   `/dev/sdc`). Make sure both are empty.
2. Stop Vaulty and PostgreSQL: `systemctl stop vaulty.target postgresql@17-main`.
3. The PostgreSQL disk: encrypt, format, copy the data and mount it in place:

   ```bash
   cryptsetup luksFormat --type luks2 --label vaulty-data /dev/sdb      # choose and keep a recovery passphrase
   cryptsetup open /dev/sdb vaulty-data
   mkfs.ext4 -q -L vaulty-data /dev/mapper/vaulty-data
   mkdir -p /mnt/vaulty-data && mount /dev/mapper/vaulty-data /mnt/vaulty-data
   rsync -aHAX /srv/vaulty-data/ /mnt/vaulty-data/
   umount /mnt/vaulty-data
   mv /srv/vaulty-data /srv/vaulty-data.old && mkdir -m 0755 /srv/vaulty-data
   echo "vaulty-data UUID=$(blkid -s UUID -o value /dev/sdb) none luks,discard,nofail" >> /etc/crypttab
   echo "/dev/mapper/vaulty-data /srv/vaulty-data ext4 defaults,noatime,nofail 0 2" >> /etc/fstab
   mount /srv/vaulty-data
   ```

4. The work space disk: its content is temporary and is not copied:

   ```bash
   cryptsetup luksFormat --type luks2 --label vaulty-staging /dev/sdc   # the same passphrase is fine
   cryptsetup open /dev/sdc vaulty-staging
   mkfs.ext4 -q -L vaulty-staging /dev/mapper/vaulty-staging
   echo "vaulty-staging UUID=$(blkid -s UUID -o value /dev/sdc) none luks,discard,nofail" >> /etc/crypttab
   echo "/dev/mapper/vaulty-staging /var/lib/vaulty/staging ext4 defaults,noatime,nofail 0 2" >> /etc/fstab
   mount /var/lib/vaulty/staging && chgrp vaulty /var/lib/vaulty/staging && chmod 0770 /var/lib/vaulty/staging
   ```

5. With a TPM, bind both disks to it so they open at boot without the passphrase:
   `systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=7 /dev/sdb` (and `/dev/sdc`), then add `,tpm2-device=auto` to
   both lines in `/etc/crypttab`.
6. Start again: `systemctl start postgresql@17-main vaulty.target`, then run `vaulty doctor`: the disk layout finding
   is gone. Reboot once to confirm both disks open and mount by themselves, then remove `/srv/vaulty-data.old`.

## Secrets

No secret is ever written to an environment file, a Compose file or `/etc/vaulty/vaulty.json`.

- One master key per host, stored as an encrypted systemd credential (`LoadCredentialEncrypted=`), bound to the
  TPM 2.0 and the host key when a TPM is present.
- All application secrets are stored encrypted (AES-256-GCM) in PostgreSQL and managed with `vaulty secrets`.
- Vaulty's database roles have no passwords: they authenticate with `peer` over the Unix socket, one OS user per
  role.

The installation report printed at the end contains the recovery copy of the master key and every other secret
you need to keep. Store it in your password manager and delete the file.

## Layout

```
get-vaulty.sh            bootstrap: verify signature and checksum, unpack, run `vaulty bootstrap`
answers.example.yaml     answers file for non-interactive installs
bin/                     helper scripts shipped in the release (pgBackRest wrapper)
systemd/                 unit templates and the PostgreSQL credentials drop-in
caddy/                   Caddyfile template
postgres/                postgresql.conf additions, pg_hba.conf, pg_ident.conf, roles.sql
compose/                 Temporal + Valkey Compose file (the only containers)
report.template.txt      installation report template
```

## A vault (own storage server)

A vault is a separate host with its own disks that only stores backup data for Vaulty. It is installed with the same
script and an answers file; there is no interactive wizard for it, because every disk it names is wiped.

```
sudo bash get-vaulty.sh --answers /root/vault-answers.yaml
```

Start from `vault-answers.example.yaml`. The disks must be whole and empty (`wipefs -a` clears old signatures), their
number a multiple of the group width (six by default: one RAID-Z2 group per six disks), and the system disk is never
one of them. `listen_address` is the vault's address on the storage network, `allow_from` the address or network of
the Vaulty host; nothing else can reach the vault. A vault needs its own alarm channel that does not depend on Vaulty.
The simplest is a webhook added in the portal after pairing (Settings > Storage > Alarm channels): JSON signed like
Vaulty's own webhooks, or a message in a Slack or Microsoft Teams channel. The vault keeps these channels and sends to
them itself, so the Vaulty host never sees or holds back an alarm. Adding one works at once and is announced over
every channel; removing one waits as long as a release (`release-wait`), is announced every day until then and can be
withdrawn, so whoever takes over the Vaulty host cannot silently cut the vault off. Mail and a webhook set in the
answers file below are kept in `vault.json` and are out of the portal's reach. `vaulty vault alarm-channels` lists
every channel with its last delivery or its error, and `vaulty doctor` reports a channel that fails.

Mail through Microsoft 365 (recommended over SMTP) uses an app registration of the vault's own, separate from the one
the Vaulty portal sends with, so whoever controls the Vaulty host cannot silence or forge the vault's alarms. The app
gets no Microsoft Graph permission in Entra; Exchange Online lets it send as one mailbox only. To set it up, on a
computer with PowerShell 7, as a Global Administrator of your own tenant:

```powershell
./vault-alarm-mail.ps1 -Sender vault1-alarms@example.com -VaultName vault1.example.com
```

The script is attached to every release (`vault-alarm-mail.ps1`, its checksum in the signed `SHA256SUMS`; the source is
`deploy/install/vault/vault-alarm-mail.ps1`). It creates the certificate in memory and prints one line that
holds it with the tenant and application IDs. On the vault's console run
`vaulty vault alarm-mail --to storage-alarms@example.com` and paste that line; it is not shown and not kept in the
shell history. SMTP then stops (a webhook stays) and a test alarm is sent; a new grant in Exchange Online can take up to
two hours. For a new vault, `alarms.microsoft365: yes` with `alarms.mail_to` in the answers file prepares this; connect
it after the installation the same way. `vaulty doctor` warns 30 days before the certificate expires.

What the installer sets up:

- the ZFS pool `vaulty` with datasets for objects, key volumes and state; compression and deduplication are off;
- the storage service `vaulty-vault` with a strict systemd sandbox, the seal helper with its one capability, the key
  helper as a unit only the storage service may start;
- snapshots of the pool every hour (kept 48 hours) and every day (kept 30 days), and a scrub every week or month; a
  snapshot that disappears, a scrub that finds damage and a sign-in on the console raise an alarm;
- a firewall that lets in only the storage port from `allow_from` (and from the vaults under `peers`), time from
  several NTP sources, SSH off.

At the end the installer sends a test alarm over every alarm channel and says whether it went out; check that it
arrived. Without a channel in the answers file the installer says so; add one in the portal right after pairing.
`vaulty vault test-alarm` (or "Send a test alarm" in the portal) sends another one, for instance after changing the
channel in `/etc/vaulty-vault/vault.json` and restarting `vaulty-vault`. Then the console shows a pairing code; enter it in the
Vaulty portal to pair the vault. A new code is made on the
console with `vaulty vault pair`. Maintenance happens on the console only: `vaulty status`, `vaulty doctor`,
`vaulty update` (with automatic rollback) and `vaulty vault events | releases | clock | release-wait | clients`.
Vaulty warns when a paired vault runs an older release than Vaulty itself; update the vault at its console with
`vaulty update --to <version>`.

### Moving tenants between vaults

With more than one vault, a tenant (or one protected object of it) can move from one vault to another (Settings >
Storage > Moves). The vaults copy between themselves, so each must be able to reach the other: name the other vaults
under `peers` in each vault's answers file (the firewall then lets each in to the other's storage port). Vaulty
proposes the vaults to each other, but a vault trusts another one only after an operator confirmed its fingerprint on
its own console:

```
vaulty vault identity                      # on vault 2: shows its fingerprint
vaulty vault peers                         # on vault 1: the proposed peers and their fingerprints
vaulty vault peers confirm <fingerprint>   # on vault 1, only when it matches what vault 2's console shows
```

Do the same the other way round. `vaulty vault moves` shows the moves of a vault; `vaulty vault peers remove
<fingerprint>` withdraws the trust (a move under way then stops without moving anything).
`vaulty uninstall --purge` removes the software and exports the pool; it never destroys backup data.

## CLI

```
vaulty install [--answers <file>] [--resume]
vaulty update [--check] [--to <version>] [--rollback] [--accept-format-change] [--force]
vaulty status [--json] | doctor | report
vaulty secrets list | set <name> | rotate <name> | prune <name> [--keep <n>] | rekey
vaulty master-key restore
vaulty db backup-now | verify | restore --target-time <ts>
vaulty logs [unit] [--since <ts>]
vaulty uninstall [--purge --confirm <hostname>]
vaulty vault pair | events [n] | releases | clock | release-wait | clients | identity | peers | moves | alarm-channels | test-alarm | alarm-mail | snapshot   (on a vault)
```

The installer puts `vaulty` on root's PATH as a link `/usr/local/bin/vaulty` to `/opt/vaulty/current/bin/vaulty`.

Every installation step is idempotent; after a failure, fix the cause and run `vaulty install --resume`. An update
stops the workers first, migrates the database with the new binaries, switches `/opt/vaulty/current` and starts the
services again; when the health check fails it switches back to the previous release by itself.

Releases can be built locally with `deploy/ci/build-release.sh <version> <directory>`; container images are pinned
by digest in the release (`compose/images.json`, from `compose/images.versions`).
