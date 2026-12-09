#!/usr/bin/env bash
# The installer test of CI on an ubuntu-24.04 runner (no TPM): refusal of a host with one disk, install with an answers
# file on three disks (two loop devices on sparse files stand in for the PostgreSQL and work space disks), doctor, disk
# measurements by the worker, update, update to a release whose health check fails (automatic rollback), secret scan,
# uninstall --purge.
# Runs as a user with passwordless sudo. Builds three local releases; signatures are skipped (local tarballs).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REL="$(mktemp -d)"
fail() { echo "INSTALLER TEST FAILED: $*" >&2; exit 1; }
step() { echo; echo "=== $*"; }

step "build releases"
for v in 0.0.0-ci.1 0.0.0-ci.2; do
  mkdir -p "$REL/v$v"
  "$ROOT/deploy/ci/build-release.sh" "$v" "$REL/v$v"
done
# A release whose web service cannot start: same content, Vaulty.Web replaced by a program that exits at once.
mkdir -p "$REL/v0.0.0-ci.3" "$REL/broken"
tar -xzf "$REL/v0.0.0-ci.2/vaulty-0.0.0-ci.2-linux-x64.tar.gz" -C "$REL/broken"
mv "$REL/broken/vaulty-0.0.0-ci.2" "$REL/broken/vaulty-0.0.0-ci.3"
printf '#!/bin/sh\necho "deliberately broken build" >&2\nexit 1\n' > "$REL/broken/vaulty-0.0.0-ci.3/bin/Vaulty.Web"
chmod 0755 "$REL/broken/vaulty-0.0.0-ci.3/bin/Vaulty.Web"
tar -C "$REL/broken" -czf "$REL/v0.0.0-ci.3/vaulty-0.0.0-ci.3-linux-x64.tar.gz" vaulty-0.0.0-ci.3
(cd "$REL/v0.0.0-ci.3" && sha256sum vaulty-0.0.0-ci.3-linux-x64.tar.gz > SHA256SUMS)

export VAULTY_RELEASE_BASE_URL="file://$REL"
export VAULTY_SKIP_SIGNATURE_CHECK=1
export VAULTY_INSTALL_VERBOSE=1

answers=$(mktemp)
write_answers() {
  cat > "$answers" <<EOF
profile: all-in-one
environment: development
fqdn: localhost
admin_email: admin@example.com
workers:
  instances: 1
$1
EOF
  sudo install -m 0600 -o root -g root "$answers" /root/vaulty-answers.yaml
}

step "a host with only its system disk is refused, and nothing is changed"
write_answers ""
set +e
refusal=$(sudo -E bash "$ROOT/deploy/install/get-vaulty.sh" --version 0.0.0-ci.1 --answers /root/vaulty-answers.yaml 2>&1)
code=$?
set -e
printf '%s\n' "$refusal" | tail -8
[ "$code" != "0" ] || fail "the installer accepted a host without three disks"
printf '%s' "$refusal" | grep -q "needs three disks" || fail "the refusal does not explain the three disks"
sudo test ! -e /etc/vaulty/vaulty.json || fail "the refused installation wrote a configuration"
sudo test ! -e /var/lib/vaulty/state/install.json || fail "the refused installation left a run to resume"
getent passwd vaulty-web >/dev/null && fail "the refused installation created users"
ls /etc/systemd/system/vaulty* >/dev/null 2>&1 && fail "the refused installation installed units"

step "three disks: loop devices on sparse files of 256 and 128 GB"
sudo mkdir -p /mnt/vaulty-ci-disks
sudo truncate -s 256G /mnt/vaulty-ci-disks/postgresql.img
sudo truncate -s 128G /mnt/vaulty-ci-disks/staging.img
pg_disk=$(sudo losetup --find --show /mnt/vaulty-ci-disks/postgresql.img)
staging_disk=$(sudo losetup --find --show /mnt/vaulty-ci-disks/staging.img)
echo "PostgreSQL disk ${pg_disk}, work space disk ${staging_disk}"

step "install with an answers file"
write_answers "disks:
  postgresql: ${pg_disk}
  staging: ${staging_disk}"
sudo -E bash "$ROOT/deploy/install/get-vaulty.sh" --version 0.0.0-ci.1 --answers /root/vaulty-answers.yaml
sudo test ! -e /root/vaulty-answers.yaml || fail "the answers file was not removed"

step "the database and the work space are on their own encrypted disks"
[ "$(findmnt -n -o SOURCE /srv/vaulty-data)" = "/dev/mapper/vaulty-data" ] || fail "/srv/vaulty-data is not the encrypted PostgreSQL disk"
[ "$(findmnt -n -o SOURCE /var/lib/vaulty/staging)" = "/dev/mapper/vaulty-staging" ] || fail "/var/lib/vaulty/staging is not the encrypted work space disk"
[ "$(sudo blkid -p -o value -s TYPE "$pg_disk")" = "crypto_LUKS" ] || fail "the PostgreSQL disk is not LUKS"
[ "$(sudo blkid -p -o value -s TYPE "$staging_disk")" = "crypto_LUKS" ] || fail "the work space disk is not LUKS"
[ "$(sudo stat -c '%a %G' /var/lib/vaulty/staging)" = "770 vaulty" ] || fail "the work space is not 0770 group vaulty"
sudo test -d /srv/vaulty-data/postgresql/17/main/base || fail "the PostgreSQL cluster is not on its disk"

step "all units active, health endpoints answer"
for unit in vaulty-web vaulty-api vaulty-worker@1 vaulty-gc vaulty-temporal postgresql@17-main caddy; do
  state=$(systemctl is-active "$unit" || true)
  [ "$state" = "active" ] || { sudo journalctl -u "$unit" -n 80 --no-pager; fail "$unit is $state"; }
done
# systemd ignores a memory limit it cannot parse, so a unit without one is a broken template, not a choice.
for unit in vaulty-web vaulty-api vaulty-worker@1 vaulty-gc; do
  limit=$(systemctl show -p MemoryMax --value "$unit")
  case "$limit" in ''|infinity) fail "$unit has no memory limit (MemoryMax=${limit})" ;; esac
done
curl -fsS http://127.0.0.1:5001/api/v1/healthz/ready | grep -q ready || fail "/api/v1/healthz/ready is not ready"
curl -fsS http://127.0.0.1:5000/healthz >/dev/null || fail "web /healthz does not answer"
curl -ksS -o /dev/null -w '%{http_code}' https://localhost/ | grep -qE '^(200|302)$' || fail "Caddy does not serve the web app"

step "sign-in page through Caddy: https redirects, styled, no tokens in the access log"
# The start page sends an anonymous visitor to the sign-in page, over https (the app sees the proxy's scheme).
location=$(curl -ksS -o /dev/null -w '%{redirect_url}' https://localhost/)
case "$location" in https://localhost/account/login*) ;; *) fail "the start page redirects to '${location}', not to the https sign-in page" ;; esac
login=$(curl -ksS -w '\n%{http_code}' https://localhost/account/login)
[ "$(printf '%s' "$login" | tail -1)" = "200" ] || fail "the sign-in page does not answer 200"
# Every stylesheet the sign-in page links is served to an anonymous visitor.
css=$(printf '%s' "$login" | grep -o 'href="[^"]*\.css"' | sed 's/^href="//; s/"$//' | sort -u)
[ -n "$css" ] || fail "the sign-in page links no stylesheet"
for href in $css; do
  case "$href" in /*) url="https://localhost${href}" ;; *) url="https://localhost/${href}" ;; esac
  code=$(curl -ks -o /dev/null -w '%{http_code} %{content_type}' "$url")
  case "$code" in "200 text/css"*) ;; *) fail "stylesheet ${href} answers '${code}'" ;; esac
done
curl -ks -o /dev/null "https://localhost/setup?token=ci-canary-token-in-query"
sleep 1
if sudo journalctl -u caddy --since "-2min" --no-pager | grep -q "ci-canary-token-in-query"; then fail "a query string reached the Caddy access log"; fi
# From outside (the host's own network address, not loopback) health and metrics endpoints answer 404.
outside=$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
for path in /metrics /healthz/ready; do
  code=$(curl -ks -o /dev/null -w '%{http_code}' --resolve "localhost:443:${outside}" "https://localhost${path}")
  [ "$code" = "404" ] || fail "${path} answers ${code} from outside the host"
done

step "every service signs in to PostgreSQL with its own role"
sleep 5
if sudo journalctl -u 'vaulty-worker@*' -u vaulty-gc -u vaulty-web -u vaulty-api --since "-15min" --no-pager | grep -q "authentication failed"; then
  sudo journalctl -u 'vaulty-worker@*' -u vaulty-gc --since "-15min" --no-pager | grep "authentication failed" | head -3
  fail "a service could not sign in to PostgreSQL"
fi

step "report present with mode 0600"
report=$(sudo sh -c 'ls /root/vaulty-install-report-*.txt' | head -1)
[ -n "$report" ] || fail "no installation report"
[ "$(sudo stat -c '%a %U' "$report")" = "600 root" ] || fail "the report is not 0600 root"

step "no secret in configuration, Compose file or unit environment"
temporal_pw=$(sudo sed -n 's/.*PostgreSQL role "temporal" \.* \([0-9a-f]\{48\}\).*/\1/p' "$report")
valkey_pw=$(sudo sed -n 's/.*Valkey \.* \([0-9a-f]\{48\}\).*/\1/p' "$report")
master=$(sudo sed -n 's/^ *base64 \.* \([A-Za-z0-9+/=]\{44\}\).*/\1/p' "$report")
[ -n "$temporal_pw" ] && [ -n "$valkey_pw" ] && [ -n "$master" ] || fail "the report does not list the secrets"
for secret in "$temporal_pw" "$valkey_pw" "$master"; do
  for file in /etc/vaulty/vaulty.json /opt/vaulty/current/compose/temporal.compose.yml /etc/caddy/Caddyfile; do
    sudo grep -qF "$secret" "$file" && fail "a secret is in $file"
  done
  for unit in vaulty-web vaulty-api vaulty-worker@1 vaulty-gc vaulty-temporal; do
    systemctl show -p Environment "$unit" | grep -qF "$secret" && fail "a secret is in the environment of $unit"
  done
  sudo docker inspect vaulty-temporal --format '{{json .Config.Env}}' | grep -qF "$valkey_pw" && fail "the Valkey password reached the Temporal container"
done
true

step "vaulty doctor: no findings, every unit 2.0 or better"
sudo /opt/vaulty/current/bin/vaulty doctor || fail "vaulty doctor has findings"

step "the worker measures the three disks (every five minutes)"
samples=0
for _ in $(seq 1 84); do
  samples=$(sudo runuser -u postgres -- psql -d vaulty -tAc "SELECT count(DISTINCT disk) FROM vaulty.host_disk_samples" 2>/dev/null || echo 0)
  [ "$samples" = "3" ] && break
  sleep 5
done
[ "$samples" = "3" ] || { sudo journalctl -u 'vaulty-worker@*' --since "-10min" --no-pager | grep -i disk | tail -20; fail "the worker measured ${samples} of the three disks"; }
sudo /opt/vaulty/current/bin/vaulty doctor | grep "disk: " || fail "vaulty doctor does not show the disks"

step "update to a second build"
sudo -E /opt/vaulty/current/bin/vaulty update --to 0.0.0-ci.2 || fail "the update failed"
[ "$(readlink /opt/vaulty/current)" = "/opt/vaulty/releases/0.0.0-ci.2" ] || fail "current does not point to 0.0.0-ci.2"
[ "$(readlink /opt/vaulty/previous)" = "/opt/vaulty/releases/0.0.0-ci.1" ] || fail "previous does not point to 0.0.0-ci.1"

step "update to a build with a failing health check rolls back"
set +e
sudo -E /opt/vaulty/current/bin/vaulty update --to 0.0.0-ci.3
code=$?
set -e
[ "$code" = "2" ] || fail "the failing update returned $code, expected 2"
[ "$(readlink /opt/vaulty/current)" = "/opt/vaulty/releases/0.0.0-ci.2" ] || fail "no rollback to 0.0.0-ci.2"
curl -fsS http://127.0.0.1:5001/api/v1/healthz/ready | grep -q ready || fail "not healthy after the rollback"

step "uninstall --purge leaves no users, units or data"
sudo /opt/vaulty/current/bin/vaulty uninstall --purge --confirm "$(hostname -f)"
for user in vaulty-web vaulty-api vaulty-worker vaulty-gc vaulty-migrator; do
  getent passwd "$user" >/dev/null && fail "user $user still exists"
done
getent group vaulty >/dev/null && fail "group vaulty still exists"
ls /etc/systemd/system/vaulty* >/dev/null 2>&1 && fail "Vaulty units remain"
for path in /opt/vaulty /etc/vaulty /var/lib/vaulty /srv/vaulty-data /dev/mapper/vaulty-data /dev/mapper/vaulty-staging; do
  [ -e "$path" ] && fail "$path remains"
done
grep -q vaulty /etc/fstab /etc/crypttab 2>/dev/null && fail "Vaulty lines remain in fstab or crypttab"
sudo losetup -d "$pg_disk" "$staging_disk"
sudo rm -rf /mnt/vaulty-ci-disks
sudo docker ps -a --format '{{.Names}}' | grep -q vaulty && fail "Vaulty containers remain"
echo; echo "INSTALLER TEST PASSED"
