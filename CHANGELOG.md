# Changelog

All notable changes to this project are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [semantic versioning](https://semver.org/).

## [Unreleased]

### Added

- `Vaulty.Vault`, the storage service for an own storage server (`vaulty-vault`), first part: objects are only ever
  added (a write to an existing key is refused), read whole or by byte range, checked with `HEAD` and listed by prefix
  with paging. A write lands in a temporary file that is flushed, renamed to its final name without overwriting and
  followed by a flush of the directory, so an object exists completely or not at all; at start the service removes
  what an interrupted write left and records and seals objects whose write was cut off after the rename. Its own
  metadata database (SQLite) lives on a separate path, never in Vaulty's database.
- Mutual TLS for the vault: TLS 1.3, a client certificate on every request, one certificate per role (worker, reader,
  gc, admin, recover) and a fixed table of which role may do which operation. Unknown, revoked and expired
  certificates are refused and logged. Clients are added and revoked on the vault's console (`vaulty-vault clients`).
- `vaulty-vault-seal`, the only program on a vault with `CAP_LINUX_IMMUTABLE`: sets the immutable flag on each new
  object, refuses symbolic links and paths outside the data root. Health check on 127.0.0.1 and a status endpoint.
- Tests: crash injection at every step of a write, a vault process killed during writes, the permission table over
  real TLS, and on Ubuntu in CI the immutable flag for real (the service user cannot change, move or delete a sealed
  object).
- The lock model of the vault. A backup commits each snapshot with its end date (the snapshot date plus the retention)
  and the stored objects it uses; uses can also be reported in bundles of up to 100,000 objects per call. The vault
  keeps per stored object which protected objects claim it and until when: it stays locked while one claim has not
  ended, so with different retentions in one tenant the longest wins. End dates only ever move later: a longer
  retention moves every end date of a protected object at once, and a request to move one earlier is refused.
- Deleting on the vault, for the garbage collection role only and only what the rules allow: every claim has ended, or
  nothing ever claimed the object, it is backup content (packs, indexes, manifests) and it is older than a grace period
  of 30 days. Data keys and snapshot records nobody claims are never deleted this way. The decision and the claims are
  one transaction, so a new claim can never race a deletion; the seal helper clears the immutable flag only for an
  object the vault decided to delete, and an interrupted deletion is finished at the next start. A list of what may be
  deleted now helps garbage collection find it.
- Releases with a waiting period on the vault: shortening a retention, taking a whole protected object out of the
  backup and letting a tenant go only take effect after 30 days. The waiting period is a setting of the vault, changed
  only on its console (`vaulty-vault release-wait`), never a parameter of the API. Asking again keeps the first date,
  cancelling is always possible and starting again begins a new waiting period; a retention that ends earlier still
  ends at its own date.
- Legal holds on the vault, per tenant or per protected object: a hold refuses new releases, stops pending ones and
  keeps all data it covers, also after its claims end. Lifting a hold restarts nothing.
- A trusted clock: the vault counts elapsed time itself and follows the system clock only slowly. A jump of the system
  clock, forwards or backwards, makes the clock untrusted; nothing is released or deleted until the time is confirmed
  on the console (`vaulty-vault clock confirm`) or, after a restart, by at least three agreeing time servers.
- The vault's own log and alarm channel (webhook or mail), independent of Vaulty: every release request, cancellation,
  stop and application, legal holds, clock findings, refused certificates and deletions (at most one alarm per kind
  per hour), disk use at 80, 85 and 90 %, and a daily status that says all is well or what needs attention. Alarms that
  could not be sent are sent at the next attempt. Console commands `releases` and `events` show releases, holds and
  the log.
- Vaulty stores backups on a vault (Settings > Storage > Pair a vault). On the vault console, `vaulty-vault pair` shows
  a one-time code valid for 15 minutes; the administrator enters the vault's address and the code in the portal.
  Vaulty creates one client certificate per vault role, both sides prove that they know the code over the vault's
  own certificate (a vault or a party in between without the code cannot pair), and only then are the certificates
  stored in the encrypted secret store and the vault certificate pinned. A wrong or expired code stores nothing on
  either side; five wrong tries close the code. The connection test checks for every role what it may do and what it
  may not.
- `Vaulty.Vault.Client`: the vault behind Vaulty's object store abstraction. Uploads carry their SHA-256 and are
  verified by the vault, requests are retried safely, refusals map to the same errors as on S3, and only the pinned
  vault certificate is accepted. Chunking, encryption, packs, manifests and verification are unchanged; the engine's
  roundtrip, crash-injection and golden tests also run against a local vault.
- The worker reports every snapshot to the vault before the database calls it committed: its root, manifests, and for
  every item version the packs and their index files, each claimed until the end of the retention. A snapshot whose
  objects the vault does not hold is not committed.
- The snapshot pointer (`LATEST`) is the one object a writer may replace on a vault: small, never sealed, never
  claimed and never needed to restore anything.
- The portal shows the vault's capacity, pool health, immutable flag, clock, pending releases, legal holds, alarm
  channel and its recent events. The vault reports its ZFS pool and raises an alarm when the pool is not healthy.
- Exports on a vault installation go to a directory on the Vaulty host's staging disk (a vault keeps nothing that can
  be removed again); they are removed after download and after one day at the latest.
- `vaulty-recover` reads straight from a vault with the recovery certificate (`--vault`, `--vault-thumbprint`,
  `--vault-certificate`), which the portal hands out once as a password-protected file. It can only read.
- Deleting backup data on a vault: deleting the data of a whole protected object becomes a release of that object on
  the vault. The earliest date is the end of its retention or of the vault's waiting period, whatever comes first;
  "now" is not possible while data is locked, and deletable storage does not exist on a vault. Withdrawing the
  deletion, or selecting the object for backup again, cancels the release on the vault, until the vault has released
  the data. Data that another protected object also holds (an attachment in two mailboxes) stays.
- A tenant that leaves a vault: one administrator requests it, a second confirms, and the confirmation asks the vault
  to release the tenant after its own waiting period; until then it can be withdrawn. Once the vault has released it,
  garbage collection removes all of the tenant's backup data and destroys its keys (crypto-shredding): the wrapped
  data keys in the database and on the vault. A shredded tenant never gets a key again.
- Key volumes on the vault: each tenant's key files live on a ZFS dataset of their own, with their own snapshots.
  Shredding destroys that dataset with its snapshots, so no copy of the wrapped key stays on the vault, while every
  other tenant keeps its safety net. `vaulty-vault-keys`, run through a fixed sudo rule, creates and destroys these
  datasets; it takes only a tenant id and keeps its own waiting period, so even a taken-over storage service cannot
  shred a tenant before the waiting period has passed.
- On a vault a legal hold placed in Vaulty is placed on the vault too, where it stops every pending release it covers.
- Pending deletions (waiting for a second administrator or for the vault) are shown under "Needs attention" until they
  happen or are withdrawn. Requests, withdrawals, the vault's release, the deletion and the shredding are audited.
- Nothing stays behind in the database. Once a deleted tenant's keys are destroyed, garbage collection removes every
  row of it: items, chunk index, snapshots, packs, protected objects, policies, jobs, restores and exports, failures,
  alerts, notification events and webhook deliveries, verification and garbage collection runs, Graph usage, access
  group rules and the certificates of its app registration. Items and chunk index go in batches, each its own
  transaction, so an interrupted purge continues at the next run. The audit log stays whole, and so does the tenant
  row, scrubbed to a minimal record of who the tenant was and when and by whom it was deleted. The work is done by
  database functions that check the conditions themselves (deleted, keys destroyed, no legal hold, no job running);
  garbage collection gets no delete rights on these tables.
- The history of the tenant's workflow runs (discovery, backups with their child workflows, restores, requested
  deletions) is erased from Temporal before its rows go. A run that still runs is left to the namespace's retention.
- With storage other than a vault, a deleted tenant's keys are destroyed once its backup data has ended with its
  retention and lock: no stored pack and no readable snapshot left, and nothing else of it in storage but its key
  files, which stay until their own lock ends. Then its rows are purged as above.
- Once the backup data of a protected object was deleted on request and storage no longer holds any of its snapshots,
  the rows of those snapshots go as well, with their checkpoints, the restores and exports made from them, and the
  object's finished jobs, resolved alerts and sent events from before the deletion. The object itself stays.
- Giving space back: after a purge the nightly garbage collection vacuums the tables the purge touched and the
  partitions the tenant used, and rebuilds their indexes without blocking writes, only between 00:00 and 06:00 host
  time. The size before and after is measured and written to the audit log.
- An orphan check over every table with a tenant or protected object column: rows that point at a tenant that no
  longer exists or was purged, or at a protected object that no longer exists. `vaulty doctor` reports them; the
  nightly garbage collection raises a critical alert in the organization while they exist and closes it once they are
  gone.
- Three disks on every new installation: a system disk of 64 GB, an empty disk of 256 GB for PostgreSQL
  (`/srv/vaulty-data`) and an empty disk of 128 GB for the work space (`/var/lib/vaulty/staging`), both encrypted with
  LUKS2. The installer checks the layout before it changes anything and refuses, with an explanation, a host without
  the two extra disks, a disk that is too small, the system disk, a partition, and a disk with partitions, a file
  system or a mount of its own; a refused run leaves nothing behind. The answers file names the disks in a new
  `disks` block (`postgresql`, `staging`, `luks`).
- Disk monitoring on the Vaulty host every five minutes: a warning from 70 % used, a critical alert from 85 %, and a
  warning when, at the growth of the last 30 days, a disk is full within 60 days. The alerts go to every organization
  on the host, in the web interface for those who manage settings and by mail; a change of severity raises a new alert,
  an open one keeps its numbers current. Measurements are kept per hour for 90 days. New webhook event `host.disk`.
- `vaulty doctor` shows the three disks, their use and growth, and reports a disk above a threshold, one that fills
  within 60 days and a host that keeps its database or work space on the system disk.
- A migration path from one disk to three in the installation guide (`deploy/install/README.md`).
- Installer profile `vault`: `vaulty install` with an answers file (`deploy/install/vault-answers.example.yaml`) sets up
  an own storage server. It creates a ZFS pool of whole disks in RAID-Z2 groups (six disks per group by default), with
  compression and deduplication off and datasets for the objects (record size 1M), the key volumes per tenant and the
  vault's state; its metadata database stays on the system SSD and is copied to the pool every hour. Disks that are not
  empty, the system disk, partitions and an existing pool are refused before anything changes.
- Hardening of a vault: the storage service runs under systemd with a strict sandbox; the seal helper is the only
  program with `CAP_LINUX_IMMUTABLE` and gets it again on every update. The firewall lets in only the storage port,
  only from the addresses given, and lets out only DNS, time, package updates and the alarm channel. SSH is switched
  off and masked, time comes from several independent NTP sources, no time or command port listens on the network.
  The key helper runs as a root systemd unit that only the storage service may start.
- Own ZFS snapshots of a vault (hourly, kept 48 hours; daily, kept 30 days) and a scrub every week or month. The
  storage service raises an alarm over the vault's own channel (mail or webhook) when a snapshot disappears outside the
  schedule, when the schedule stops, when a scrub repairs or finds damage, when a disk reports errors and when someone
  signs in on the console.
- The pairing code of a new vault is shown on the console at the end of the installation, never written to the report.
- `vaulty doctor` on a vault checks the service and its sandbox score, the seal helper, the pool layout and its last
  scrub, the dataset properties, the snapshots, the firewall, the listening ports, SSH, time and alarms that could not be
  sent. `vaulty update` and the automatic rollback work as on the Vaulty host; `vaulty uninstall --purge` exports the
  pool and never destroys it. New command `vaulty vault` (`pair`, `events`, `releases`, `clock`, `release-wait`,
  `clients`, `snapshot`).
- CI: installer test of the profile `vault` on Ubuntu 24.04 with twelve files as disks: install, checks, alarms for a
  deleted snapshot and a damaging scrub, update, rollback and uninstall.
- Several vaults behind one Vaulty. Settings > Storage pairs another vault next to the ones already paired (the same
  vault cannot be paired twice) and shows every vault with its capacity, fill level and number of tenants. Each tenant
  lives entirely on one vault: a new tenant goes, at its first backup, to the reachable vault with the most free space
  that is less than 80 % full. From 80 % a vault takes no new tenants, from 85 % Vaulty raises a warning that tenants
  should move and from 90 % a critical alert to add a vault; when no vault has room, placing a new tenant is refused
  with an alert. The capacity is checked every five minutes.
- Each vault keeps its own list of the tenants it holds and refuses every request for another tenant (in an object
  key, a list prefix, a claim, a release, a legal hold or a shred) with status 421, changing nothing and raising an
  alarm on its own channel. A vault that is upgraded admits the tenants it already has objects of; a tenant that left
  (shredded) is never admitted again. New vault endpoints list the tenants a vault holds and admit one (admin role).
- Vaulty's placement list in PostgreSQL is only a cache of the vaults. A missing entry is taken from the vault that
  holds the tenant; an entry that names the wrong vault leads to a refusal and a critical alert, never to a write on
  another vault; a tenant with backups that no vault holds is refused instead of being placed anew; nothing is placed
  while a vault cannot be reached. Settings > Storage compares the list with the vaults and lets an administrator make
  the list follow the vaults.
- `vaulty-recover` goes through every paired vault: `--vaults <file>` reads the recovery file from Settings > Storage
  (one read-only certificate per vault), or `--vault`, `--vault-thumbprint` and `--vault-certificate` are given once
  per vault. Every vault is asked whether it holds the tenant and the one that does is read; none or several is refused.
- Moving between vaults with a receipt. A tenant, or one protected object of it, moves from one vault to another
  (Settings > Storage > Moves) while backups and restores go on. Vaulty only asks: the first vault starts the move, the
  second receives it and copies every object, checking each against the first vault's SHA-256. When it has caught up,
  the first vault holds writes for the tenant for a moment (a transient refusal, Vaulty tries again), the second copies
  the rest together with the end dates, claims, snapshots, pending releases with their original dates and legal holds,
  checks everything again and signs a receipt over all of it. Only with a valid receipt does the first vault let go:
  it serves the tenant no more (status 421 "tenant-moved"), and its copy becomes removable for garbage collection. A
  move can be cancelled until then and moves nothing.
- Vaults trust each other only for moves and only after an operator confirmed the other vault's fingerprint on each
  console (`vaulty vault identity`, `vaulty vault peers confirm <fingerprint>`); Vaulty can propose, never confirm. A
  confirmed peer can fetch what a move to it covers while that move is under way, and nothing else. Each vault has its
  own identity certificate (ECDSA P-256) for this; the receipt is signed with it.
- The first vault refuses a receipt that another key signed, that belongs to another move or tenant, that covers less
  than it holds, or that was used before, each with a critical alarm on its own channel; it removes nothing without a
  valid receipt, also not when Vaulty's garbage collection asks.
- A tenant larger than a vault can be split per protected object: the moved object backs up to its new vault with its
  own chunk index there, its tenant's other objects stay; reading, restoring, verifying and the recovery tool read from
  every vault of the tenant, key files go to all of them, and releases, legal holds and shredding of the whole tenant
  apply on every vault. Placement follows a move by itself (no alert); a split tenant does not move as a whole, and a
  moved object does not move again yet.
- Vault console commands `identity`, `peers [confirm|remove <fingerprint>]` and `moves`; the answers file of a vault
  takes `peers` (the other vaults' addresses), for which the firewall opens the storage port in both directions.
- Database migration 0026 (additions only): the moves Vaulty started, the placement of moved protected objects, the
  chunk index per other vault and the packs that left a tenant's own vault.
- Tests: crash injection at every step of a move (and at random points, many times), each time with at least one
  complete copy; forged, foreign and reused receipts; Vaulty's own certificates trying to remove data during a move;
  and against PostgreSQL two vaults behind Vaulty with real backups: a tenant and a protected object move while
  backups go on, the first vault's copy is cleaned up and the tenant verifies on the second vault.

- Vaulty warns when a paired vault runs an older release than Vaulty itself: an alert per vault, with the command
  that updates it, cleared once the vault has caught up. The storage settings show the same next to the vault's
  version.
- `vaulty vault test-alarm` sends a test message over every alarm channel of a vault and says per channel whether it
  went out or why not. The vault installer sends one before it shows the pairing code; a channel that fails is a
  warning, never a reason to stop the installation.
- Daily discovery: every connected tenant is searched for new mailboxes and OneDrives once a day, without anyone
  pressing Discover. An hourly run takes a 24th of the tenants, the longest waiting first, so the Graph load is spread
  over the day; each discovery is a job of its own and a discovery started by hand counts as that day's. New mailboxes
  and OneDrives are backed up at once when the tenant protects new objects; otherwise they wait to be selected and
  raise one alert per tenant (`tenant.new_objects`, also available to webhooks) until someone dismisses it.
- An empty answer from Microsoft 365 for a tenant that has protected objects fails the discovery instead of marking
  every mailbox and OneDrive as source deleted.
- Mail through Microsoft 365 instead of SMTP, for alerts and digests (Settings > E-mail and display). Vaulty sends with
  Microsoft Graph as an app registration in the organization's own tenant that signs in with a certificate Vaulty
  creates (no password). The app gets no Microsoft Graph permission in Entra; the set-up script grants it, in Exchange
  Online, the right to send as one sender mailbox only (RBAC for Applications) and shows the check. A test message
  warns when the app may send as every mailbox after all. SMTP stays available.
- Vault alarms by mail through Microsoft 365, with an app registration of the vault's own, separate from Vaulty's, so
  whoever controls the Vaulty host cannot silence or forge them. `vault-alarm-mail.ps1` (attached to every release,
  checksum in the signed `SHA256SUMS`) creates it and prints one line; `vaulty vault alarm-mail --to <address>` takes
  that line on the vault's console without echo, replaces SMTP (a webhook stays) and sends a test alarm. A new vault can
  choose it in its answers file (`alarms.microsoft365: yes`). `vaulty doctor` warns 30 days before its certificate
  expires.
- Every role on every vault is tested once a day by itself, as Test every vault does on the storage page, which now
  shows the outcome. A failed check (a vault out of reach, or a role that may do more than it should, such as a worker
  that can delete) raises one critical alert until a test passes; a test by hand counts too. The outcome is kept apart
  from the storage settings, so a vault that is briefly out of reach never stops backups from being planned.
- Vault alarms through webhooks set in the portal. Under Settings > Storage each vault lists its alarm channels with
  their last delivery and their last error, sends a test alarm on request, and takes new webhooks (signed JSON, Slack
  or Microsoft Teams, https only, at most five). The vault keeps and sends to them itself, so Vaulty never holds back
  an alarm: adding one works at once and is announced over every channel; removing one that has delivered waits as
  long as a release, is announced as critical and reminded daily, can be withdrawn, and never takes effect on a
  suspicious clock. Channels in `vault.json` are out of the portal's reach. `vaulty vault alarm-channels` lists them on
  the vault, and `vaulty doctor` reports a vault without a channel and each channel that fails.
- Vault events in Vaulty's own webhooks: every vault alarm (`vault.alarm`), the vault's daily status (`vault.daily`), a
  vault Vaulty has not reached for 15 minutes (`vault.unreachable`, also an alert) and a failed daily vault test
  (`storage.vault_test`).
- Webhooks choose their format (signed JSON, Slack or Microsoft Teams with a readable message and a link to the page in
  Vaulty), the least severity they receive (everything, warnings and critical, or critical only) and their customers
  (every customer, or chosen ones; events about the platform and the vaults go to webhooks for every customer). An
  existing webhook can be changed without a new secret. Every event now carries a severity; a restore or export says
  what it restored and is critical when it failed.

### Changed

- The version is now 0.2.0 in development.
- The answers file's `data_disk` block is replaced by `disks`; an answers file with `data_disk` is refused with a
  pointer to the new block. Existing installations with one disk keep working; `vaulty update` warns and points to
  the migration path.
- `vaulty uninstall --purge` also closes and removes the work space disk; `vaulty status` shows the work space disk.
- The web service may now read and remove exports on the staging disk.
- Garbage collection on a vault reads with the reader certificate (the garbage-collection certificate may only list,
  delete and shred) and lets the vault decide, from its own claims, which stored objects may go.

- The vault recovery download in Settings > Storage is now a recovery file with the read-only certificate of every
  paired vault, instead of one certificate.
- A backup job shows, next to what its snapshot holds, how many items the run found new or changed and how many were
  removed at the source since the previous snapshot. The counts of the snapshot itself stay what it holds.
- The Verified column of a protected object's snapshots no longer says "Not yet" for snapshots that will never be opened
  on their own: the latest one shows "Next verification", older ones "Not opened", with an explanation. The restore
  wizard says the same.
- Sizes are written in binary units on every page (KiB, MiB, GiB, TiB): backup data, jobs, items and the vaults agree.
- The backup data pages speak of the retention lock of the data, which is Object Lock in a bucket and the retention
  claims on a vault, instead of Object Lock alone.
- The storage page shows its times, the vault events included, in the display time zone like every other page.
- Where the address of a mailbox or OneDrive has a line of its own (the protected objects of a tenant, the page of a
  protected object), its name is shown without the address in brackets.
- Counts read in the singular when there is one ("1 customer", "1 tenant"); the tenant tile "Oldest latest snapshot" is
  now "Least recent backup".

- A vault no longer needs an alarm channel in its answers file; the installer and `vaulty doctor` point to the portal
  when it has none. The storage page says "Not delivered yet" instead of "Not sent yet" and names failing channels.

### Fixed

- The vault row on the storage page shows the newest vault test, the daily one included, instead of the last test by
  hand.
- An alarm channel that fails on a secure connection says why: the server's certificate is self-signed, expired or not
  for that host, or the server does not speak TLS on that port; a refused user name or password is named as well.
- One way of writing sizes, percentages and counts, in the portal and in the vault's own alarms: binary units, "12 %",
  and "1 object" or "36 objects" instead of "object(s)".
- A vault seals its objects again. The storage service's system call filter blocked `capset` and the setuid family,
  which makes systemd force no-new-privileges on the service; the kernel then withholds the seal helper's file
  capability, so no object got the immutable flag although the helper held its capability. The filter now blocks the
  rest of the privileged group only (the service holds no capability, so those calls fail for it anyway). After the
  update the vault seals every object still waiting at its next start. `vaulty doctor` reports a storage service that
  runs with no-new-privileges, and the vault raises a critical alarm at start when objects remain unsealed.
- A host with encrypted disks no longer stops at boot to ask for the recovery passphrase when the TPM refuses the disk
  key. With Secure Boot, Ubuntu measures every kernel module it loads into the TPM; a module loading while the disk key
  was unsealed (dm-crypt and the cipher during the unlock itself, md modules while udev probed the disks) made the TPM
  refuse it. The unlock now waits for the probing and loads the cipher modules first (a drop-in next to each disk's
  `systemd-cryptsetup@` unit). A disk the TPM still does not open no longer holds up the boot (`nofail` in
  `/etc/crypttab`): PostgreSQL and the services that need the disk wait for its mount instead of writing to the system
  disk, and `vaulty status` (`LOCKED`, `locked_disks` in `--json`) and `vaulty doctor` name the disk with the command to
  unlock it. Every update brings existing hosts to these rules.
- The vault could let a second write of one key replace the first when both arrived at the same moment: on Linux, .NET
  moves a file "without overwrite" by checking first and renaming after. The final move of an object is now one
  atomic step in the kernel (renameat2 with RENAME_NOREPLACE, or link where a file system lacks it), so exactly one
  write wins and every other one is told the key exists.
- The vault's storage service now tells systemd it is ready under its hardened unit; before, the stock detection could
  not see that systemd started it and the start ran into the timeout. When the service does not start, the installer
  now shows the last lines of its log.
- On a fresh Ubuntu with a TPM 2.0, the installer saw no TPM: systemd needs TPM libraries that are not installed by
  default. When a TPM device is present, the installer now installs them and probes again, so the master key and the
  disks are bound to the TPM.
- `vaulty` is now on the PATH of both installation profiles (a link in `/usr/local/bin` to the current release, so it
  follows updates and rollbacks); before, it only ran with its full path. Hosts installed earlier get the link at their
  next `vaulty status`, `vaulty doctor` or `vaulty update`; uninstalling removes it, and a file of the administrator's
  own at that path is left alone.
- The storage settings named the pairing command on a vault's console wrongly; it is `vaulty vault pair`.
- Exports with a vault as storage never finished: the worker's sandbox refuses a directory with the set-group-id bit,
  which the export directory asked for, and the services' umask would have kept the web app from the zip. The export
  directories now get group access explicitly, without that bit. A place the worker may not write now fails the export
  at once with the reason in its report, instead of retrying for hours as "running", and a failed restore or export
  shows the cause instead of "activity task failed".
- A tenant whose first backups started at the same moment in several workers got a data key per worker; a worker that
  knew only the older keys failed a commit until its cache refreshed. The first data key is now decided under the
  tenant's lock, so there is one. Data written with the extra keys stays readable: every key is kept.
- The installation wizard no longer lists the system disk among the empty disks; a disk with a partition table is not
  offered.
- The installer now says where the host name points before it starts (an address of this host, another address that
  must forward ports 80 and 443, or nothing yet), and after the installation waits for the first certificate and shows
  the certificate authority's reason when it is refused. Before, a stale DNS record showed up only as a TLS error in
  the browser.
- The vault's webhook alarms are sent with a known length instead of in chunks, so simple receivers read the body
  (before, they could receive an empty alarm).
- Test dependencies `System.Formats.Cbor` and `Microsoft.Extensions.Validation` are raised above versions with a known
  vulnerability.
- Disk use on a vault is measured on the file system that holds the data root, also when that directory is not a mount
  point itself (on Linux the measurement failed).
- The installer no longer formats a disk that holds data: a disk it did not format itself (recognized by its label) is
  refused instead of being overwritten.
- Garbage collection of a tenant that never had a snapshot no longer tries to create a data key, which its role may
  not do; it now has nothing to read and ends at once.
- The garbage collection activity reports its progress to Temporal, so a long run is no longer stopped after 30
  seconds without a heartbeat.
- A snapshot that is partial because Microsoft 365 reports a different item count for a folder than the snapshot holds
  counts that difference as an exception: its job no longer reads "0 exceptions".
- The result of a job reads as words ("10 messages, 14 folders", "2 mailboxes, 2 OneDrives", "1 of 1 item exported")
  instead of the raw counts ("4 file", "1 folders", and "restored" for an export).
- Report on a restore or export in the jobs list opens the report of that restore or export instead of the protected
  object.

## [0.1.0] - 2026-12-08

The first release: Exchange Online and OneDrive backup, browse, restore and export, verification, retention and
garbage collection, dashboard and alerts, the recovery CLI, the installer and the release pipeline.

### Added

- The version of Vaulty that runs on the server, at the bottom of the navigation, for signed-in users only.
- Deletable storage as a choice next to immutable storage (Settings > Storage), for the whole organization and made when
  the buckets are created: the setup assistant then creates the backup bucket without Object Lock and without
  versioning, and the connection test checks that the bucket matches the choice. Immutable storage stays the default and
  the recommendation; settings saved before the choice existed are immutable.
- Backup data (in the menu): per tenant what is stored, and per protected object whether its backups still run, a
  backup is running, its snapshots, items, Object Lock and what happens to its data.
- Deleting backup data with the new permission "Delete backup data" (`backupdata.delete`, held by Organization admin),
  a second factor and "Confirm it's you": for protected objects whose backups are stopped, at once, after a number of
  days or from a date, per object or for a whole tenant ("Stop all backups and delete"). Excluding objects from backup
  asks whether to keep their data or delete it. With immutable storage nothing can be deleted before the Object Lock of
  the object's snapshots ends; the earliest date is shown and can be chosen. A deletion that has not happened yet can be
  withdrawn, selecting the object for backup again withdraws it as well, and a legal hold refuses it or, placed later,
  stops it. Requests and withdrawals are in the audit log, and so is every object whose data was deleted.
- Garbage collection deletes requested backup data under its own identity: from the chosen date every snapshot of the
  object ends whatever its retention, what no other snapshot needs is removed, the object's item rows and failure
  records go, and a later backup starts from scratch. Deleting now starts it at once and retries while a backup of the
  tenant is still finishing. A run with requested deletions is not held back by the kill switch. With deletable storage
  the recorded lock dates are not binding.
- A tenant whose backup data was all deleted holds no backups any more and can be removed at once.

- Dashboards per role (Settings > Dashboards). A user sees the first published dashboard in the order that is linked to
  one of their roles, or the default; "Needs attention" always stands above it and is never a tile. Tiles: protection
  summary, open alerts, customers and tenants, recent jobs and a note, each needing its own permission and each
  optionally narrowed to some customers or a tag; the data is the viewer's own, read in the viewer's session. The
  designer places tiles on a 12-column grid by dragging, resizing or with the keyboard, with undo; changes stay a draft
  until published, the last 20 published versions are kept and can come back as the draft, and a dashboard can be
  previewed as a role, exported and imported (JSON, at most 256 KB). A change made meanwhile by someone else is refused.
- Column layouts per role (Settings > Column layouts) for the lists of customers, tenants, protected objects, snapshots
  and jobs: which columns show and in which order. The name and status of a row always show, and a column that needs a
  permission shows only to viewers who hold it.
- New permissions "Manage dashboards" (`dashboards.manage`) and "Manage column layouts" (`columns.manage`), held by the
  built-in Organization admin role. Every change of a dashboard or column layout is in the audit log.
- Only a user who sees every customer can add a customer; a new customer is in no group yet.

- Roles decide what a user may do, groups decide where. A group is every customer (minus what it excludes) or the
  customers, single tenants and customer tags it includes; excludes win within a group, a user sees the union of their
  groups, and a user without a group sees no customer. A tag rule follows the tag, also for customers added later. The
  default group "All customers" is the one new users join; it cannot be deleted. Settings > Groups.
- Custom roles: create, change, copy and delete, under Settings > Roles. Built-in roles stay as they are and can be
  copied. The server checks every permission against the catalog and its dependencies; a role cannot be deleted while
  users hold it, and a permission that needs a second factor is not added while a holder has none.
- No escalation: nobody gives a role, or changes a role, group or user, with permissions or customers they do not hold
  or see themselves. Organization-wide permissions count only for users who see every customer, and the last
  Organization admin with every customer is kept; such changes run one at a time per organization.
- Row-level security on the scope: a user's session in the web limits every row of a customer or tenant, in every
  table, to the user's groups, on top of the checks in the pages and services. Workers and other system tasks are not
  limited beyond their organization. The policy reads the scope once per query and costs no measurable time on items.
- Pages that work on one tenant check the tenant, not only its customer; a user who sees part of a customer cannot act
  on the customer as a whole (its details, its deletion, connecting a tenant to it).
- Changes of roles and groups take effect at once. A restore or export whose starter can no longer run it is paused,
  and the audit log says why; someone who may run it resumes or cancels it.
- Entra group mappings (Settings > Sign-in): members of an Entra security group get roles and groups at each Microsoft
  sign-in and lose them when they leave the group. Vaulty reads the groups through Microsoft Graph at sign-in
  (`GroupMember.Read.All`); when it cannot, the mapped access is taken away. Mapped roles and groups are marked and
  are not removed by hand. Optionally, a member of a mapped group without a Vaulty user gets one at the first sign-in,
  in the mapped groups only.
- Settings > Users and roles shows each user's groups, and "Access" shows what a user may do and see in plain words; a
  customer page shows who has access to it. New permissions "Manage groups" (`groups.manage`) and "View access"
  (`access.view`), held by the built-in Organization admin role.
- Alert mail and the daily digest follow the groups: a user receives mail about a customer only when their groups
  include it, and the digest shows only those customers.
- Existing roles limited to customers become a group of exactly those customers per user, so nobody sees more or less
  than before; the old column is kept for a rollback to the previous version.

- Sign-in with Microsoft for the people of an organization, through its own "Vaulty sign-in" app registration in its
  own Microsoft tenant (single tenant, certificate only, asking for `openid profile email` and nothing else). Settings >
  Sign-in guides the set-up: Vaulty creates the certificate, shows each value for the Entra admin center, checks that
  the certificate signs in, reads which optional permissions the app holds, and checks with a test sign-in. With
  `Policy.Read.All` it also reports whether the tenant requires multi-factor authentication; with `User.Read.All` users
  are picked from the tenant, otherwise entered by object ID. Vaulty renews the certificate itself when it knows the
  app's object ID.
- A sign-in is the authorization code flow with PKCE, a one-time state and nonce, and a cookie that binds it to the
  browser that started it; the code is redeemed with the app's certificate and no token is kept. The id token must come
  from the organization's tenant, for the sign-in app, be current and name a member (guests are refused). Accounts are
  matched on tenant and object ID only, never on an e-mail address.
- Users are added from Microsoft or linked to their Microsoft account, by an administrator under Settings > Users and
  roles or by the users themselves (Account > Microsoft account). A linked user signs in with Microsoft only, so the
  tenant's Conditional Access and off-boarding apply to Vaulty too; linking, unlinking or switching sign-in off ends the
  user's sessions at once. The last local Organization admin cannot be linked.
- "Microsoft handles the second factor" (on by default, with a warning): the organization's tenant asks linked users
  for their second factor and Vaulty asks none of its own; switched off, they also need a passkey or authenticator app
  in Vaulty. A token that proves a second factor is recorded as such. "Confirm it's you" for a linked user is a new
  Microsoft sign-in of the same account no older than five minutes.
- "Microsoft sign-in only": local passwords and passkeys stop working except for local Organization admins kept for
  emergencies (at least one with a passkey is required); every emergency sign-in raises a critical alert.
- New permission "Manage sign-in" (`signin.manage`), held by the built-in Organization admin role.
- The audit log records how each sign-in came in (password, passkey or Microsoft, with the second-factor source and the
  short authentication method names Microsoft reports), refused sign-ins, links and every change of the sign-in settings.

- Connect a tenant from the browser: a Global Administrator of the customer signs in with Microsoft, and Vaulty
  creates the app registration "Vaulty" in the tenant with its own certificate, grants admin consent for its
  application permissions, saves the tenant and application IDs itself, checks the permissions and removes the
  setup app from the tenant again. The result is the same dedicated app per tenant as the script makes; the script
  stays available. The sign-in uses the authorization code flow with PKCE, a one-time state bound to the Vaulty user,
  a nonce, and no refresh token; the token is held in memory for the set-up only and never stored or logged. Each
  step is recorded, so signing in again after an interruption continues where it stopped and never creates a second
  app. A tenant already connected, or an account that cannot grant application permissions, is refused before
  anything is created; an app made by an account whose grant Microsoft refuses is removed again. Entra's replication
  delay after a create is retried. Technicians who work through GDAP enter the customer's tenant domain.
- Settings > Microsoft 365: a guided set-up of the "Vaulty setup" app (multi-tenant, delegated permissions only) in
  your own tenant. Vaulty creates its certificate, shows each value to enter in the Entra admin center with a copy
  button, checks that the certificate signs in, and reads the registration with a test sign-in to report every
  setting (account types, redirect URI, permissions, certificate, no client secret) in plain words.
- Repair a tenant's connection with a Microsoft sign-in: Vaulty puts back a removed app registration, its certificate
  and missing permissions, optionally with the restore permissions.
- Vaulty renews certificates itself 60 days before they expire, for tenants whose app it knows and for the setup app:
  it adds the new certificate with a proof signed by the current one, switches only once the new one signs in, and
  then removes the old key. "Rotate certificate" does the same; when Microsoft refuses, the script is shown.

- A redesigned web interface built on one set of shared components (page header with breadcrumbs, sections, status
  chips that say what happened, data tables with search, filters, sorting and loading, empty and error states,
  confirmation dialogs that announce "Confirm it's you", wizard steps). Text is 14px, every chip meets WCAG AA
  contrast, focus is always visible and the menu folds away on smaller screens.
- A search field in the top bar of every page (press `/` or Ctrl+K) that finds customers, tenants and mailboxes or
  OneDrives at once and searches messages and files on Enter. The search page groups names and items.
- The dashboard starts with what needs attention: exact counts, one row per problem (a tenant that lost consent, a
  failed or partial protected object) with what happened, what to do and a direct action, open alerts with a link to
  the affected tenant or object, then the customer, tenant and object rollup with only what needs attention open.
- Restore and export as a four-step wizard (what, snapshot, where to, confirm) with a restore folder as the default, a
  summary before anything starts and the limits where they apply. After "Confirm it's you" the restore starts without
  choosing again. The restore page states the outcome in one sentence and can show only failed or skipped items.
- A protected object lists the items its latest partial snapshot misses, grouped by reason, with what to do.
- Connecting a tenant is a guided page with steps; what was entered survives "Confirm it's you", and the tenant page
  shows a set-up checklist afterwards. The tenant page has tabs for protected objects, policy, connection, and legal
  hold and deletion; policy frequency and retention are chosen in plain words.
- A printable protection report per customer (print or save as PDF) to send to the customer.
- Confirmation before excluding objects, releasing a legal hold, shortening retention, deleting a tenant (type its
  name), deleting a webhook, removing a role and cancelling a job or restore.

- A job reconciler in the worker compares open backup and discovery jobs with the workflow engine every two minutes. A
  job whose workflow ended without recording it (terminated, timed out, removed) is closed with its staged snapshot,
  and raises a backup alert when it failed. A workflow whose task keeps failing is marked stuck on the jobs page and
  raises an alert instead of showing "Running" for good; when someone asked to cancel it, the reconciler stops it,
  because a stuck workflow cannot process that request itself. A cancellation that went to a run that no longer exists
  (older versions could record the run of a child step) is sent to the job's real run.
- Workflow changes are versioned: a change to the commands a workflow issues sits behind a marker, so a run that was
  going during an update replays its old path. A replay test checks recorded histories of earlier versions against the
  current code. The first marker covers the change that stopped child steps writing their parent's job, which left
  OneDrive backups that were running during that update stuck; after this update they continue (and stop, when asked).
- Excluding objects asks for confirmation, stops their running backups and settles their open failed, partial and
  missed backup alerts; the minute sweep settles them too for objects excluded earlier. The excluded status says its
  snapshots end with their retention and the data is then removed.
- Search and filter: on the tenant page by name or e-mail address, type and status, and the selection buttons act on
  the objects shown; on the jobs page by object, tenant or request ID, and by tenant, next to status and type.
- Running backups and discoveries can be cancelled from the jobs page, by anyone who may run backups; audited. A
  cancelled backup closes its snapshot (it never stays staged), raises no alert, and the next planned run starts as
  usual; a job that had not started yet is cancelled at once.
- A running first backup shows a progress bar with the share done and an estimate of the time left, from its own pace
  so far (which already reflects bandwidth, host load and other running backups); mailboxes count items, OneDrives
  bytes. The bar carries its percentage, the line below it what is done of the total ("4,431 / 10,547 items
  processed") and the time left with the expected finish ("about 1 h 20 min left · done around 14:35"). A run without a
  known total (an incremental run) shows the items processed so far. The jobs page refreshes running jobs every 15 seconds.
- Choose which mailboxes and OneDrives are backed up: a switch per protected object, "back up all" (all, mailboxes,
  OneDrives) and "exclude all" on the tenant page, and per tenant whether newly found ones are backed up at once or wait
  to be selected (the default; migration `0015`). An excluded object gets no new backups; all its snapshots, the newest too,
  end with their retention, and garbage collection removes the data once its Object Lock has ended (the tenant page
  shows from when); selecting it again before then keeps everything; excluding, or no longer backing up new ones automatically, needs a fresh confirmation and is
  audited. Excluded objects show as "Excluded", never as protected, and do not decide a tenant's status.
- Solution `Vaulty.slnx` with every service, connector, test and tool project; central build settings and package
  management; SDK pinned in `global.json`.
- Business Source License 1.1, security policy, contribution guide and issue templates.
- Continuous integration: build and tests against PostgreSQL 17, confidentiality scan, branding check, CodeQL,
  vulnerable-package check, Renovate configuration.
- Domain model: organizations, users, roles and the permission catalog with built-in roles, customers, tenants,
  policies, protected objects, snapshots, items, packs, chunk index, jobs, audit events, tenant keys, usage; state
  machines for snapshots, protected objects and jobs; interfaces for object storage, secrets and key wrapping.
- PostgreSQL schema `vaulty` (forward-only SQL migrations applied by `vaulty-migrate`): row-level security on every
  organization table, items and chunk index hash-partitioned on the tenant (64 partitions), per-role grants without
  DDL or `BYPASSRLS`, an append-only audit log with a per-organization SHA-256 hash chain and an independent verifier.
- Key hierarchy: host master key from a systemd credential (development key outside the repository), HKDF derivations
  for secrets, session key ring, export and KEK, per-tenant subkeys (protected object, chunk ids, metadata,
  repository); software key wrapper with a versioned, authenticated header; specification and test vectors in
  `docs/format/keys-v1.md`.
- Secrets store in PostgreSQL bound to name, version and host, with versions, pruning and a short cache; master key
  rekey that re-encrypts secrets, the session key ring and wrapped tenant keys in one transaction; session key ring
  stored sealed in the database; secrets are redacted in logs and JSON.
- Repository engine (format v1, `docs/format/repository-v1.md`): FastCDC chunking, keyed BLAKE3 chunk ids, zstd,
  AES-256-GCM per chunk with deterministic nonces, content-addressed packs with index files, sealed manifests and
  snapshot roots with a Merkle root, an index rebuildable from object storage alone; golden files of format v1.
- Object storage: S3 adapter with Object Lock (compliance mode), Content-MD5 and ETag verification, its own retries
  that honour Retry-After, version-aware deletes; in-memory store with simulated Object Lock for tests.
- Tenant data keys stored wrapped in the database and as immutable key files; daily audit chain anchors in object
  storage.
- Tests: property-based tests of chunker, codec and parsers, a 10,000-item roundtrip, 50 crash-injection runs, S3
  contract tests against WireMock; nightly fuzzing of the parsers with libFuzzer.
- Workflow foundation on Temporal: worker host under systemd with task queues `backup`, `restore`, `verify` and `gc`,
  OpenTelemetry tracing, shared activity policies where Retry-After takes precedence over backoff, page checkpoints in
  PostgreSQL, and a job mirror that records start, end and exact counts of every job workflow. Tests kill the worker
  process 20 times during a backup and require the same result as an undisturbed run.
- Microsoft Graph client core: certificate authentication per tenant (MSAL), a handler pipeline for telemetry,
  throttling (four requests per mailbox, an adaptive rate per tenant, a global cap, Retry-After honoured exactly),
  decoration and authentication; paging, delta with a resync route on 410, `$batch` that resends only throttled
  sub-requests, mailbox item export, and a separate download client that never sends a token.
- Tenant onboarding building blocks: a certificate per tenant, a PowerShell script and manual steps that create the app
  registration with its application permissions, and a permission probe with a readable report.
- Web app (Blazor, MudBlazor, Steaan design tokens) and API (`/api/v1/healthz`, `/api/v1/healthz/ready`,
  `/api/v1/openapi.json`): sign-in with passkeys or password plus authenticator app (no SMS or e-mail codes), a second
  factor required before anything else, first-administrator setup with a one-time token, "Confirm it's you" for
  sensitive actions, sessions of 8 hours with a 30-minute idle timeout, permission-based authorization on every page and
  endpoint, roles that allow restores or administration only for users with a second factor, users and roles page,
  audit log page, security headers with a strict Content Security Policy, systemd notification.
- Settings → Storage: a setup assistant that creates the backup bucket (Object Lock and versioning), the export bucket
  (one-day lifecycle) and three least-privilege identities with their keys, or entry of existing buckets and keys; key
  rotation; a connection test with six separate checks that must all pass before backups can be planned.
- Settings: SMTP with a test message, display time zone and webhook defaults. Settings never contain secrets; keys and
  passwords are in the encrypted secrets store.
- Customers (code, name, tags) and tenants: a two-step "connect a tenant" flow with a certificate per tenant (private key
  only in the secrets store), the PowerShell script and manual steps, entry of tenant and client id, a permission check,
  certificate rotation that switches only after the new certificate works, and refusal of a tenant that is connected
  elsewhere. An hourly health check marks a tenant "consent lost" when its app is disabled, removed, loses permissions or
  its certificate expires. Discovery finds mailboxes (user, shared, resource), OneDrives and archive mailboxes (shown as
  not protected yet), is idempotent and marks objects that left Microsoft 365 as source deleted.
- Exchange Online backup: folders and item delta from the mailbox import/export API, full-fidelity export in batches of
  at most 20 items and 32 MB, searchable metadata read separately and stored encrypted, a MIME fallback marked limited
  fidelity, one child workflow per folder with page checkpoints, removals and new versions applied only at the atomic
  commit, delta links stored only after the commit, post-write verification of new packs, per-folder count checks,
  partial snapshots that list every missing item with its reason, retries of earlier failures, poison items after three
  identical errors (retried once a day), resync after an expired delta token.
- Backup planning: a scheduler that starts due backups per tenant within budgets (20 mailboxes, 10 drives), only once the
  storage connection test passed and consent is granted; a default policy per tenant (every 6 hours, 90 days) that can be
  changed, with folder exclusions; "Back up now".
- OneDrive backup: drive delta of the whole drive with paging and page checkpoints, streaming downloads through the
  pre-authenticated download URL (never with a token) that resume with a Range request after a broken connection,
  QuickXorHash or SHA-256 checked for every file (a mismatch is recorded as an exception), up to three older versions of
  a changed file, sharing permissions and links as metadata, OneNote notebooks as packages, renamed or moved files kept
  without downloading them again, files under a deleted folder removed with it, long paths and refused characters
  flagged, files over 250 GB reported as exceptions; the same atomic commit and partial rules as mailboxes.
- Snapshot browser: the snapshots of every protected object with exact counts and verification time, the folder tree and
  items of any snapshot (point in time), newest first with paging that stays fast deep into large folders, item detail
  with metadata and older file versions, and search on subject, sender, file name and path across everything the user
  may browse, limited to the user's customers. Search tokens are kept per item; the fields themselves stay encrypted.
- Previews: the body of a message is stored as a separate preview at backup time and shown sanitized (no scripts, forms,
  frames or event handlers, links reduced to text, external images blocked) in a sandboxed iframe with its own
  Content Security Policy; images, PDF and text files under 20 MB are previewed as they are. Every preview is written to
  the audit log.
- Restores: select items, a folder or a single file version in the snapshot browser and restore them to a restore folder
  (`Vaulty Restore/<date time>/<original path>`, the default), to their original location, or to another mailbox or
  OneDrive of the same tenant. Mail, calendar items and contacts go through the mailbox import API, so calendar items are
  restored as they were and no invitation or update is ever sent; files go up in upload sessions with their original
  times, and an existing file is never replaced unless that was chosen (the default keeps both, the restored copy named
  "(restored date)"). Restores run in small batches that can be paused, resumed and cancelled; items restored so far stay
  restored. Every restore keeps a report per item for one year.
- Exports: a zip in store mode (messages as EML, events as ICS, contacts as VCF, files as they are, and a manifest with
  every item's metadata and result) written straight to the export bucket in parts, without temporary files. The
  download link is created after "Confirm it's you", works once, within 24 hours, only for the user who asked for the
  export; the zip is removed after the download.
- Restoring elsewhere and exporting need their own permissions and "Confirm it's you"; every request, link and download
  is written to the audit log.
- Verification (daily, in the gc service): a scrub re-reads whole packs, oldest scrub first and at least 1% of a
  tenant's packs per week; a restore drill rebuilds 10 random items in memory and checks their hash; the latest snapshot
  of every protected object is opened. A snapshot is marked verified only when all of that passed and the tenant had a
  scrub in the last 7 days. Anything that does not match raises a critical alert.
- Drift detection: a snapshot with more than 30% fewer items than the previous one raises an alert.
- Retention and garbage collection (daily, own database role and storage identity, the only ones that may delete):
  snapshots outside their policy's retention expire, except under legal hold and except the newest snapshot of an
  object that still exists; packs, index files, manifests and snapshot roots that no remaining snapshot needs are
  removed once their Object Lock has expired. Every run starts as a dry run with a report. A run is refused when the
  host clock differs more than 5 minutes from the database, while a backup of the tenant runs, or when it would remove
  more than 25% of a tenant's data.
- Legal hold per protected object or per tenant, set on the tenant page and written to the audit log.
- Deleting a tenant: one administrator requests it after "Confirm it's you" and its backups stop at once; a reminder is
  raised every day; a second administrator can confirm after 30 days; until then the request can be withdrawn. A tenant
  on legal hold cannot be deleted.
- Dashboard: every customer, tenant and protected object, worst status first, with exact counts and no percentages; a
  tenant takes the worst state of its objects and a customer the worst of its tenants. Partial is amber everywhere and
  never counts as protected; red is kept for genuine failure (no snapshot committed, a latest snapshot older than twice
  the interval, consent lost, verification failed). Open alerts are listed on top and can be resolved.
- Jobs page on the job mirror, filtered by status and type, with the request ID to quote to support.
- Tenant health on the tenant page: status, counts, the oldest latest snapshot, the last verification and its result, and
  Microsoft Graph requests and throttled responses of the last 24 hours.
- Alerts by e-mail to the users who may see reports for the customer (per-user opt-out), plain text with an HTML card,
  once per alert. A scheduled backup that has not started 10 minutes after its planned time raises a "missed run"
  alert; partial and failed backups raise alerts that a later clean snapshot resolves; lost consent raises an alert.
- Webhooks (Settings → Webhooks): events `backup.failed`, `backup.partial`, `backup.missed`, `backup.drift`,
  `tenant.consent_lost`, `verification.failed`, `restore.completed` and `tenant.deletion_pending`, JSON bodies signed
  with HMAC-SHA256 over timestamp and body (`Vaulty-Signature: t=...,v1=...`) with a delivery ID for replay protection,
  retries with backoff over about 15 hours, a delivery log and a test button. Webhooks go to https only and never to
  private, loopback or link-local addresses, checked again at connect time.
- A daily digest by e-mail at 07:00 in the display time zone with exact counts and every protected object that needs
  attention.
- Metrics: OpenTelemetry metrics in the workers (exported when an OTLP endpoint is set) and `/metrics` in Prometheus
  format on the API, reachable from the host only, aggregated without customer, tenant or object names.
- Recover CLI (`vaulty-recover`): rebuilds a tenant from object storage alone, without the database. With read access to
  the backup bucket (or a local copy) and the master key's recovery copy it unwraps the data keys from their key files,
  rebuilds the chunk index from the index files, takes the newest snapshot of every protected object (or a chosen one)
  and writes every item exactly as an export through the platform does: messages as EML, events as ICS, contacts as VCF,
  files as they are, a manifest per snapshot and a report per item. Every chunk is authenticated and every content hash
  checked; an item that fails is reported and never written half.
- Installer and updater (`vaulty`, run as root on Ubuntu 24.04): a wizard or an answers file (mode 0600, removed after
  success); idempotent steps with `--resume` for OS hardening and firewall, service users, an optional LUKS2 data disk
  enrolled to TPM 2.0, the master key and container passwords as encrypted systemd credentials (TPM-bound when
  present, host key with a warning otherwise), PostgreSQL 17 from PGDG with checksums and tuning from RAM and vCPU,
  optional pgBackRest, Docker for Temporal and Valkey with pinned image digests, schema setup with the Temporal SQL
  tool, systemd units with memory limits, migrations, Caddy with ACME, the first-administrator link, a health check and
  the installation report (0600, shown once). Secrets never appear on a command line or in a file.
- `vaulty update` stops workers first, migrates with the new binaries, switches the release link, starts in order and
  rolls back automatically when the health check fails; it refuses a repository format change without
  `--accept-format-change` and waits for running restores. Also `status`, `doctor` (secrets in files, hardening score per
  unit, database access, firewall), `report` without secrets, `secrets`, `master-key restore`, `db`, `logs` and
  `uninstall [--purge]`.
- A CI job installs, checks, updates, rolls back and purges a locally built release on an Ubuntu 24.04 runner.
- Release pipeline on `v*` tags: a self-contained linux-x64 tarball (`bin/`, `compose/`, `templates/`) with container
  images pinned by digest, a CycloneDX SBOM, `SHA256SUMS` signed keyless with cosign, size and start-up time in the
  release notes, a repository format-change flag, and a pre-release for versions with a suffix. A follow-up job
  installs the published release with `get-vaulty.sh` and its signature check, and proves that a manipulated
  `SHA256SUMS` is refused. `get-vaulty.sh` installs cosign with a pinned checksum. Renovate follows the image tags.

### Changed

- "Confirm it's you" asks less often: a confirmation now covers sensitive actions for 30 minutes instead of 5, and a
  sign-in that proved the user at that moment counts as one (an authenticator code, a passkey, or a sign-in at
  Microsoft that was not an older Microsoft session). A password alone, a recovery code or a reused Microsoft session
  does not count.
- The repository engine reuses one pack buffer per writer and pooled chunk buffers, so streaming a 2 GB file adds less
  than 30 MB of memory. The stored format is unchanged.
- Each item's sealed metadata now also holds the reference to its stored preview, its limited-fidelity flag and its
  modification time (reserved key `_vaulty`, see `docs/format/repository-v1.md`), so object storage alone holds what a
  restore needs. The binary format is unchanged.
- Exported messages are deterministic: the original Message-Id (or one derived from the item) and the item's own date,
  so the same snapshot always exports to the same bytes.
- Services read the host configuration from `$VAULTY_CONFIG_DIR/vaulty.json`; `vaulty-migrate` is the name of the
  migration binary, as in its unit.
- The verifier and garbage collector run in the worker host with `--role gc` under the gc database role and storage
  identity; the worker processes serve only the backup and restore queues.

### Fixed

- Nightly fuzzing never ran: the harness created its keys before libFuzzer started, so code of the instrumented
  repository assembly ran without the coverage memory and every target crashed at startup. The keys are now created on
  the first input.
- Three findings of the first real fuzzing run. A chunk or sealed blob whose header names a data key version the
  tenant does not have now fails as an integrity error, so verification and restore report that one object as
  unreadable instead of stopping with an unexpected error. A pack whose trailer counts more records than can fit is now
  rejected as a format error instead of failing with a negative list capacity. Each input is a regression test.
- Installing the portal as an app from Edge or Chrome showed a generic letter tile instead of the Vaulty logo: the
  portal had no web app manifest and only an SVG favicon. It now serves `manifest.webmanifest` with 192 and 512 pixel
  PNG icons (also maskable), an Apple touch icon and a theme colour, all reachable without signing in.
- A backup cancelled before its first step had created the snapshot, or while that step was still running, left no
  failed snapshot behind, and the step could then create the snapshot as staged after the cancellation was handled, so
  it stayed staged for good. A cancelled backup now always records its snapshot as failed with the reason, and a
  snapshot created afterwards stays failed. The same holds for a backup that failed before its snapshot existed: it
  now records a failed snapshot with the reason (and still raises its alert) instead of leaving nothing behind.
- A host installed without pgBackRest filled its disk: the PostgreSQL configuration switched WAL archiving on with an
  archive command that could only fail, so PostgreSQL kept every WAL segment until the disk was full and then stopped.
  Archiving is now off unless pgBackRest is configured. With pgBackRest, the installer wrote its credentials under
  names that the PostgreSQL unit and the archive wrapper do not load, ran `stanza-create` without those credentials,
  and left the archive configuration unreadable for PostgreSQL; each credential now has the name the unit loads,
  `stanza-create` runs as `postgres` with them before archiving is switched on, and the file belongs to `postgres`.
  An existing host keeps its configuration on update: set `archive_mode = off` in its `conf.d/50-vaulty.conf` and
  restart PostgreSQL.
- Signing in with Microsoft did nothing in a browser: the content security policy allowed forms to post only to
  Vaulty itself, and browsers apply that rule to the redirect to Microsoft that follows. The Microsoft sign-in host is
  now allowed as a form target. The page also carried an inline import map without the script nonce, which the
  browser refused; it is gone, because no script depends on it.
- Refreshing a session after the periodic security check kept the user's claims but restarted the session's own: the
  8-hour session limit counted from the last check instead of from the sign-in. The sign-in time, sign-in method and
  step-up time now carry over.
- Opening the second-factor set-up page created the authenticator key in a way that changed the account's security
  stamp, which ended the session at its next check while the user was still scanning the code.
- A second certificate rotation of a tenant wrote the new certificate over the one in use, before the new one was
  proven to work: after a rotation the current certificate had the name the next one was given. Every certificate now
  has its own name.
- The memory limits of the Vaulty services take effect: the installer wrote them as "680MB", which systemd does not
  parse and ignored. Units now get "680M" or "2G"; an update rewrites them, and the installer test checks that every
  service has a limit.
- The installer tries the package mirror again (up to three more times) when it cannot be reached, so a passing DNS or
  mirror failure on a fresh host no longer stops an installation; any other package failure still stops at once.
- Two test dependencies with a known denial-of-service issue are on fixed versions (`System.Formats.Cbor` 10.0.15, and
  `Microsoft.AspNetCore.WebUtilities` 2.3.14 pinned above what the HTTP mock brings in); the dependency check is green.
- Switches show their state at a glance: on is a solid track in the switch colour, off a grey one.
- The jobs page no longer lists records of runs that never began because one of the same object or tenant was already
  running (the records stay in the database).
- "Cancel" says when the request did not reach the job's run, instead of reporting a cancellation that never happened;
  the request is kept with the job for the reconciler. "About less than a minute left" reads "Less than a minute left".
- The web app and API take the scheme and client address from the reverse proxy on the same host: redirects stay on
  https and the secure-only cookies work behind Caddy (sign-in no longer loops).
- Stylesheets, scripts and images are served to visitors who are not signed in, so the sign-in and set-up pages are
  styled; `/error` is a real page that needs no sign-in.
- A staging host gets a certificate from the trusted Let's Encrypt CA; only development hosts use the staging CA.
- The Caddy access log no longer records query strings, nor the Referer and Location headers that repeat them.
- `curl ... | sudo bash` starts the interactive wizard: the bootstrap script hands the terminal to the installer.
- The services run in the directory that holds their binaries, so the web app finds its `wwwroot` and serves its
  stylesheets, scripts and images on an installed host.
- An update also renders the Caddyfile of the new release, so a fixed template reaches hosts installed earlier.
- The customer list opens: a text array column is mapped by hand, as Npgsql reports it as `System.Array`.
- The audit log shows the user's name instead of the user id (the id stays in the tooltip); the role picker no longer
  shows an empty id; page headings no longer get a focus ring after navigation.
- A tenant that holds no backups (no snapshot, no stored data, no backup running) can be removed at once by one
  administrator with a fresh confirmation, also while a deletion request waits; a tenant with backups still needs the
  request, 30 days and a second administrator. Audited as `tenant.removed_without_backups`.
- The tenant ID and application ID of a connected tenant can be corrected; the tenant ID only while it holds no backups.
- A deleted tenant no longer blocks connecting the same Microsoft 365 tenant again (migration `0013`).
- Tenant certificates are valid to the whole second, and the onboarding and rotation scripts read the key end date
  from the certificate itself: Microsoft refused the key when the end date carried a fraction of a second. The
  onboarding script checks for the Microsoft Graph PowerShell SDK first and refuses to create a second app
  registration with the same name.
- Workers and garbage collection sign in to PostgreSQL with their own roles again: the shared `appsettings.json` no
  longer names a database user, which since the services run in `bin` made them all sign in as the API role and stopped
  every job. The installer test fails when a service cannot sign in.
- Empty storage keys are refused with a message by the storage page and the setup service, instead of ending the page;
  the connection test reports a stored key it cannot use.
- The snapshot browser shows the folder tree again: the tree view had no item template, and MudBlazor renders no items
  without one. A test requires an item template for every tree view of the web app.
- A OneDrive backup's job shows the outcome of the whole backup: its sync step, a child workflow with the same input,
  marked the job as succeeded without counts before the backup had committed, so a partial or failed drive backup
  could show as succeeded. Only the workflow that owns a job writes it now.
- A protected object without any snapshot is "awaiting first backup" for at most twice its backup interval (at least a
  day); after that it is failed, so a first backup that never runs is no longer a quiet wait. A tenant that waits for
  first backups says how many of its protected objects already have a snapshot.
- The menu and the users page no longer empty themselves for a moment when a page becomes interactive: what the
  prerendered page loaded is carried over to the circuit.
- The installation wizard asks for the host's time zone (default: the current one) and repeats the chosen environment
  on screen; a time zone in the answers file must exist in the host's zone database.
- Layout: body text at 15px, wider content (up to 1600px, 1800px on large screens), more room in panels and table rows,
  quieter table headers and one corner radius for tables, buttons and inputs, after the sibling product's style; simple
  key/value tables inside a panel stay flat.
- Detail pages (customer, tenant, protected object, snapshot, restore) show a loading bar while they load, instead of
  saying for a moment that the item does not exist.
- Status chips, table buttons and backup times stay on one line in tables; names keep whole words and get room, and a
  table wider than its frame scrolls sideways instead of cutting off its last column.
- A protected object waiting for a free place within its tenant's budget of concurrent backups (20 mailboxes, 10
  drives) is queued, not a missed run; a missed-run alert is settled as soon as the backup starts, and its text names
  the worker service and object storage as the causes to check.
- The jobs page shows for a running backup how many items it has stored so far, so a long first backup is visibly
  moving.
- Every backup after an object's first one starts again: the jobs table required a unique workflow id, while every
  run of an object uses the same one, so recording the start of a second run failed and was retried forever. Jobs are
  unique on their workflow run instead (migration `0014`). The test harness now uses the production workflow id.
- Committing a mailbox or drive snapshot heartbeats while it runs: a commit longer than the heartbeat timeout was
  declared dead and started again while still running, and failed the backup after its retries.
- The scheduler records no job for an object whose backup is still running, instead of a job cancelled at once.
- The installer prints `[ ok ]` when a step finishes.
- The installer test opens the sign-in page through Caddy and checks the https redirect, every linked stylesheet and
  that a query string never reaches the access log.
