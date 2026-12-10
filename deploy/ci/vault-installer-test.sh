#!/usr/bin/env bash
# The installer test of the profile vault on an ubuntu-24.04 runner. Twelve files stand in for the disks of the pool
# (two RAID-Z2 groups of six). Install with an answers file; check the pool, its datasets, the storage service, the
# firewall, the listening ports, SSH, time and vaulty doctor; the key helper through its polkit rule; a deleted ZFS
# snapshot and a scrub that finds damage each raise an alarm over the vault's own channel (a webhook on loopback);
# update, update to a broken build with automatic rollback, uninstall --purge (the pool is exported, never destroyed).
# Runs as a user with passwordless sudo. Builds local releases; signatures are skipped (local tarballs).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REL="$(mktemp -d)"
DISKS=/var/tmp/vaulty-ci-vault
ALARMS="$REL/alarms.jsonl"
fail() { echo "VAULT INSTALLER TEST FAILED: $*" >&2; exit 1; }
step() { echo; echo "=== $*"; }

# Waits up to $1 seconds for the alarm kind $2 to arrive over the webhook.
wait_for_alarm() {
  for _ in $(seq 1 "$1"); do
    grep -q "\"$2\"" "$ALARMS" 2>/dev/null && return 0
    sleep 1
  done
  sudo /opt/vaulty/current/bin/vaulty vault events 30 || true
  fail "no '$2' alarm arrived over the alarm channel within $1 seconds"
}

step "build releases"
for v in 0.0.0-ci.1 0.0.0-ci.2; do
  mkdir -p "$REL/v$v"
  "$ROOT/deploy/ci/build-release.sh" "$v" "$REL/v$v"
done
# A release whose storage service cannot start: same content, vaulty-vault replaced by a program that exits at once.
mkdir -p "$REL/v0.0.0-ci.3" "$REL/broken"
tar -xzf "$REL/v0.0.0-ci.2/vaulty-0.0.0-ci.2-linux-x64.tar.gz" -C "$REL/broken"
mv "$REL/broken/vaulty-0.0.0-ci.2" "$REL/broken/vaulty-0.0.0-ci.3"
printf '#!/bin/sh\necho "deliberately broken build" >&2\nexit 1\n' > "$REL/broken/vaulty-0.0.0-ci.3/bin/vaulty-vault"
chmod 0755 "$REL/broken/vaulty-0.0.0-ci.3/bin/vaulty-vault"
tar -C "$REL/broken" -czf "$REL/v0.0.0-ci.3/vaulty-0.0.0-ci.3-linux-x64.tar.gz" vaulty-0.0.0-ci.3
(cd "$REL/v0.0.0-ci.3" && sha256sum vaulty-0.0.0-ci.3-linux-x64.tar.gz > SHA256SUMS)

export VAULTY_RELEASE_BASE_URL="file://$REL"
export VAULTY_SKIP_SIGNATURE_CHECK=1
export VAULTY_INSTALL_VERBOSE=1

step "the vault's own alarm channel: a webhook on loopback that writes what it receives"
cat > "$REL/receiver.py" <<'PY'
import http.server
import sys

LOG = sys.argv[1]


class Receiver(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        with open(LOG, "ab") as log:
            log.write(body + b"\n")
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass


http.server.HTTPServer(("127.0.0.1", 9099), Receiver).serve_forever()
PY
touch "$ALARMS"
python3 "$REL/receiver.py" "$ALARMS" &
receiver=$!
trap 'kill "$receiver" 2>/dev/null || true; sudo ufw --force reset >/dev/null 2>&1 || true' EXIT

step "twelve files as the disks of the pool"
sudo mkdir -p "$DISKS"
for i in $(seq -w 1 12); do sudo truncate -s 2G "$DISKS/disk$i.img"; done
disks=$(printf '%s ' "$DISKS"/disk*.img)
address=$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
[ -n "$address" ] || fail "no address for the storage port"
echo "pool disks: ${disks}; storage address ${address}"

step "install with an answers file"
answers=$(mktemp)
cat > "$answers" <<EOF
profile: vault
environment: development
fqdn: vault-ci.example.com
vault:
  disks: ${disks}
  group_width: 6
  listen_address: ${address}
  allow_from: ${address}
  scrub: monthly
alarms:
  webhook: http://127.0.0.1:9099/alarms
EOF
sudo install -m 0600 -o root -g root "$answers" /root/vault-answers.yaml
sudo -E bash "$ROOT/deploy/install/get-vaulty.sh" --version 0.0.0-ci.1 --answers /root/vault-answers.yaml | tee "$REL/install.log" || {
  sudo systemctl status vaulty-vault --no-pager || true
  sudo journalctl -u vaulty-vault -n 150 --no-pager || true
  fail "the vault installation failed"
}
sudo test ! -e /root/vault-answers.yaml || fail "the answers file was not removed"
grep -q "Pairing code:" "$REL/install.log" || fail "the installation did not show a pairing code on the console"
report=$(sudo sh -c 'ls /root/vaulty-vault-install-report-*.txt' | head -1)
[ "$(sudo stat -c '%a %U' "$report")" = "600 root" ] || fail "the report is not 0600 root"
sudo grep -q "Pairing code" "$report" && fail "the pairing code was written to the report"

step "the pool: two RAID-Z2 groups of six; the objects dataset without compression or deduplication"
sudo zpool status vaulty
[ "$(sudo zpool list -H -o health vaulty)" = "ONLINE" ] || fail "the pool is not ONLINE"
[ "$(sudo zpool status vaulty | grep -c 'raidz2-')" = "2" ] || fail "the pool is not two RAID-Z2 groups"
[ "$(sudo zfs get -H -p -o value recordsize vaulty/objects)" = "1048576" ] || fail "recordsize is not 1M"
[ "$(sudo zfs get -H -o value compression vaulty/objects)" = "off" ] || fail "compression is not off"
[ "$(sudo zfs get -H -o value dedup vaulty/objects)" = "off" ] || fail "deduplication is not off"
[ "$(findmnt -n -o SOURCE /srv/vaulty-vault/objects)" = "vaulty/objects" ] || fail "the objects are not on their dataset"
[ "$(sudo stat -c '%U %a' /srv/vaulty-vault/objects)" = "vaulty-vault 750" ] || fail "the objects directory is not the service's own"
sudo zfs list -H -t snapshot -o name -d 1 vaulty/objects | grep -q '@hourly-' || fail "no snapshot of the vault's own"

step "the storage service: running, healthy, its seal helper holds its one capability"
[ "$(systemctl is-active vaulty-vault)" = "active" ] || { sudo journalctl -u vaulty-vault -n 80 --no-pager; fail "vaulty-vault is not active"; }
curl -fsS http://127.0.0.1:8476/healthz | grep -q ok || fail "the health check does not answer"
sudo getcap "$(readlink -f /opt/vaulty/current)/bin/vaulty-vault-seal" | grep -q cap_linux_immutable || fail "the seal helper has no CAP_LINUX_IMMUTABLE"
systemd-analyze security --no-pager vaulty-vault.service | tail -1

step "only the storage port listens on the network, SSH is off, the firewall refuses the rest"
sudo ss -H -lntu
unexpected=$(sudo ss -H -lntu | awk '{print $1, $5}' | grep -vE ' (127\.[0-9.]+(%[a-z0-9]+)?|\[::1\]|\[::ffff:127\.0\.0\.1\]):[0-9]+$' \
  | grep -vE "^tcp ${address//./\\.}:8475$" | grep -vE '^udp .*:(68|546)$' || true)
[ -z "$unexpected" ] || fail "more than the storage port listens: ${unexpected}"
for unit in ssh.socket ssh.service; do
  [ "$(systemctl is-active "$unit" || true)" != "active" ] || fail "$unit is running"
  [ "$(systemctl is-enabled "$unit" 2>/dev/null || true)" = "masked" ] || fail "$unit is not masked"
done
sudo ufw status verbose
sudo ufw status verbose | grep -q 'Default: deny (incoming), deny (outgoing)' || fail "the firewall does not refuse by default"
[ "$(systemctl is-active chrony)" = "active" ] || fail "chrony is not running"

step "vaulty doctor: no findings"
sudo /opt/vaulty/current/bin/vaulty doctor || fail "vaulty doctor has findings"
sudo /opt/vaulty/current/bin/vaulty status || fail "vaulty status reports a unit that is not active"

step "the key helper: a root unit only the storage service may start; the service sees the volume it mounts"
tenant=$(cat /proc/sys/kernel/random/uuid)
sudo -u vaulty-vault mkdir -p "/srv/vaulty-vault/objects/tenants/${tenant}"
sudo -u vaulty-vault systemctl start "vaulty-vault-keys@create-${tenant}.service" || { sudo journalctl -u "vaulty-vault-keys@create-${tenant}" --no-pager; fail "the service user cannot start its key helper"; }
keys="/srv/vaulty-vault/objects/tenants/${tenant}/keys"
[ "$(findmnt -n -o SOURCE "$keys")" = "vaulty/keys/${tenant}" ] || fail "the key volume is not mounted on the host"
pid=$(systemctl show -p MainPID --value vaulty-vault)
[ "$(sudo nsenter -t "$pid" -m findmnt -n -o SOURCE "$keys")" = "vaulty/keys/${tenant}" ] || fail "the storage service does not see the key volume"
sudo -u vaulty-vault touch "$keys/probe" || fail "the storage service cannot write on the key volume"
if sudo -u vaulty-vault systemctl start "vaulty-vault-keys@destroy-${tenant}.service" 2>/dev/null; then fail "the key volume was destroyed without a release"; fi
[ "$(systemctl show -p ExecMainStatus --value "vaulty-vault-keys@destroy-${tenant}.service")" = "3" ] || fail "destroying an unreleased key volume was not refused"
if sudo -u vaulty-vault systemctl start vaulty-vault-snapshot.service 2>/dev/null; then fail "the service user may start other units"; fi

step "a ZFS snapshot deleted outside the schedule raises an alarm over the vault's own channel"
wait_for_alarm 120 pairing-opened
snapshot=$(sudo zfs list -H -t snapshot -o name -d 1 vaulty/objects | head -1)
sudo zfs destroy "$snapshot"
wait_for_alarm 180 zfs-snapshot-deleted
grep "zfs-snapshot-deleted" "$ALARMS" | head -1

step "a scrub that finds damage raises an alarm over the vault's own channel"
sudo zfs create -o mountpoint=/srv/vaulty-ci-scrub vaulty/ci-scrub
sudo dd if=/dev/urandom of=/srv/vaulty-ci-scrub/noise bs=1M count=768 status=none
sudo zpool sync vaulty
sync
# Damage the middle of one disk, away from its labels; RAID-Z2 repairs it from parity during the scrub.
sudo dd if=/dev/urandom of="$DISKS/disk03.img" bs=1M seek=64 count=1024 conv=notrunc status=none
sudo zpool scrub -w vaulty
sudo zpool status vaulty
wait_for_alarm 180 scrub-errors
grep "scrub-errors" "$ALARMS" | head -1
sudo zpool clear vaulty
sudo zfs destroy -r vaulty/ci-scrub

step "update to a second build"
sudo -E /opt/vaulty/current/bin/vaulty update --to 0.0.0-ci.2 || fail "the update failed"
[ "$(readlink /opt/vaulty/current)" = "/opt/vaulty/releases/0.0.0-ci.2" ] || fail "current does not point to 0.0.0-ci.2"
[ "$(readlink /opt/vaulty/previous)" = "/opt/vaulty/releases/0.0.0-ci.1" ] || fail "previous does not point to 0.0.0-ci.1"
sudo getcap /opt/vaulty/releases/0.0.0-ci.2/bin/vaulty-vault-seal | grep -q cap_linux_immutable || fail "the new seal helper has no capability"
curl -fsS http://127.0.0.1:8476/healthz | grep -q ok || fail "not healthy after the update"

step "update to a build that does not start rolls back"
set +e
sudo -E /opt/vaulty/current/bin/vaulty update --to 0.0.0-ci.3
code=$?
set -e
[ "$code" = "2" ] || fail "the failing update returned $code, expected 2"
[ "$(readlink /opt/vaulty/current)" = "/opt/vaulty/releases/0.0.0-ci.2" ] || fail "no rollback to 0.0.0-ci.2"
curl -fsS http://127.0.0.1:8476/healthz | grep -q ok || fail "not healthy after the rollback"

step "uninstall --purge removes the vault but only exports the pool"
sudo /opt/vaulty/current/bin/vaulty uninstall --purge --confirm "$(hostname -f)"
getent passwd vaulty-vault >/dev/null && fail "user vaulty-vault still exists"
ls /etc/systemd/system/vaulty* >/dev/null 2>&1 && fail "vault units remain"
for path in /opt/vaulty /etc/vaulty /etc/vaulty-vault /var/lib/vaulty-vault /var/lib/vaulty-vault-snapshots; do
  [ -e "$path" ] && fail "$path remains"
done
sudo zpool list vaulty >/dev/null 2>&1 && fail "the pool is still imported"
sudo zpool import -d "$DISKS" | grep -q "pool: vaulty" || fail "the exported pool is gone from its disks"
sudo zpool import -d "$DISKS" vaulty
sudo zpool destroy vaulty
sudo rm -rf "$DISKS"
echo; echo "VAULT INSTALLER TEST PASSED"
