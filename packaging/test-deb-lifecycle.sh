#!/usr/bin/env bash
# Destructive package testing: disposable Docker/Podman containers only.
set -Eeuo pipefail

if [[ "${SECUREWATCH_DISPOSABLE_TEST:-}" != 1 ]]; then
  echo "Requires SECUREWATCH_DISPOSABLE_TEST=1 in a disposable container." >&2
  exit 2
fi
if [[ "$EUID" -ne 0 || ( ! -f /.dockerenv && ! -f /run/.containerenv ) ]]; then
  echo "Lifecycle testing requires root in a disposable Docker/Podman container." >&2
  exit 2
fi
if [[ $# -ne 1 ]]; then
  echo "Usage: $0 BASE_DEB (already installed and smoke-tested)" >&2
  exit 2
fi

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
base_deb="$(realpath -- "$1")"
test "$(dpkg-deb -f "$base_deb" Package)" = securewatch
base_version="$(dpkg-deb -f "$base_deb" Version)"
test "$(dpkg-query -W -f='${Status}' securewatch)" = "install ok installed"
test "$(dpkg-query -W -f='${Version}' securewatch)" = "$base_version"
test -s /var/lib/securewatch/state/integrity-baseline.json
command -v setfacl >/dev/null || { echo 'Recovery qualification requires acl (setfacl).' >&2; exit 2; }
command -v tar >/dev/null
events="$(find /var/lib/securewatch/logs -maxdepth 1 -type f -name 'events_*.json' -print -quit)"
test -n "$events"
test -n "$(find /var/lib/securewatch/reports -maxdepth 1 -type f -name 'report_*.html' -print -quit)"

work_dir="$(mktemp -d /tmp/securewatch-lifecycle.XXXXXX)"
trap 'sw_lifecycle_exit=$?; printf "Debian lifecycle failed (exit %s, line %s); diagnostics retained in %s\n" "$sw_lifecycle_exit" "$LINENO" "$work_dir" >&2; exit "$sw_lifecycle_exit"' ERR
state_tool="$root/packaging/lifecycle_state.py"
upgrade_version="$(python3 "$state_tool" upgrade-version "$base_version")"
bash "$root/packaging/build-deb.sh" "$upgrade_version" "$work_dir/packages"
upgrade_deb="$(find "$work_dir/packages" -maxdepth 1 -name 'securewatch_*.deb' -print -quit)"
test -n "$upgrade_deb"
target_version="$(dpkg-deb -f "$upgrade_deb" Version)"
dpkg --compare-versions "$target_version" gt "$base_version"

umask 077
printf '\n# SecureWatch disposable lifecycle validation\n' >> /etc/securewatch/securewatch.conf
chmod 0600 /etc/securewatch/securewatch.conf
printf 'Keep unmanaged lifecycle data\n' > /var/lib/securewatch/state/lifecycle-fixture.txt
chmod 0640 /var/lib/securewatch/state/lifecycle-fixture.txt
chown 65534:65534 /var/lib/securewatch/state/lifecycle-fixture.txt
python3 "$state_tool" snapshot "$work_dir/before-upgrade.json" /etc/securewatch /var/lib/securewatch

assert_installed() {
  test "$(dpkg-query -W -f='${Status}' securewatch)" = "install ok installed"
  test "$(dpkg-query -W -f='${Version}' securewatch)" = "$target_version"
  /usr/bin/securewatch --version | grep -Fx "securewatch $upgrade_version"
  test -x /usr/bin/securewatch
  test -r /usr/lib/systemd/system/securewatch.service
  test -r /usr/lib/systemd/system/securewatch.timer
  /usr/bin/securewatch integrity verify --strict
}

apt-get install -y --no-install-recommends -o Dpkg::Options::=--force-confold "$upgrade_deb"
assert_installed
python3 "$state_tool" verify "$work_dir/before-upgrade.json"
# Exercise the upgraded renderer and preserve its new artifact through removal.
/usr/bin/securewatch report --input "$events" --output /var/lib/securewatch/reports/lifecycle-upgrade.html
test -s /var/lib/securewatch/reports/lifecycle-upgrade.html
python3 "$state_tool" snapshot "$work_dir/before-removal.json" /etc/securewatch /var/lib/securewatch

apt-get remove -y securewatch
test "$(dpkg-query -W -f='${Status}' securewatch)" = "deinstall ok config-files"
test ! -e /usr/bin/securewatch
test ! -L /usr/bin/securewatch
test ! -e /usr/lib/systemd/system/securewatch.service
test ! -e /usr/lib/systemd/system/securewatch.timer
python3 "$state_tool" verify "$work_dir/before-removal.json"

apt-get install -y --no-install-recommends -o Dpkg::Options::=--force-confold "$upgrade_deb"
assert_installed
python3 "$state_tool" verify "$work_dir/before-removal.json"
printf 'Debian upgrade, removal and reinstallation preservation: PASS\n'

# Same-host recovery qualification. No host service or external delivery is used.
ln -s lifecycle-fixture.txt /var/lib/securewatch/state/recovery-link
ln /var/lib/securewatch/state/lifecycle-fixture.txt /var/lib/securewatch/state/recovery-hardlink
setfacl -m u:65533:r-- /var/lib/securewatch/state/lifecycle-fixture.txt
python3 - <<'PY'
import os
os.setxattr(
    "/var/lib/securewatch/state/lifecycle-fixture.txt",
    "user.securewatch-recovery",
    b"preserve-recovery-metadata",
)
PY
exec 9>>/var/lib/securewatch/state/scan.lock
flock -n 9
python3 "$state_tool" snapshot "$work_dir/before-recovery.json" /etc/securewatch /var/lib/securewatch
tar --acls --xattrs --numeric-owner -C / -cpf "$work_dir/native-state.tar" \
  etc/securewatch var/lib/securewatch
(
  cd "$work_dir"
  sha256sum native-state.tar > native-state.sha256
  sha256sum --check --quiet native-state.sha256
)
test "$(stat -c '%a' "$work_dir/native-state.tar")" = 600
test "$(stat -c '%a' "$work_dir/native-state.sha256")" = 600

recovery_stage="$(mktemp -d /var/lib/securewatch-restore.XXXXXX)"
old_config="$(mktemp -d /etc/securewatch-before-restore.XXXXXX)"
old_data="$(mktemp -d /var/lib/securewatch-before-restore.XXXXXX)"
printf '%s\n' "$recovery_stage" "$old_config" "$old_data" > "$work_dir/recovery-paths.txt"
tar --acls --xattrs --numeric-owner --same-owner --same-permissions \
  -xpf "$work_dir/native-state.tar" -C "$recovery_stage"
# Keep the restored lock held before publishing the replacement state directory.
exec 8>>"$recovery_stage/var/lib/securewatch/state/scan.lock"
flock -n 8
printf 'Post-backup data retained in quarantine\n' > /var/lib/securewatch/state/recovery-stale-only.txt
printf 'Simulated damaged live data\n' > /var/lib/securewatch/state/lifecycle-fixture.txt
mv -T /etc/securewatch "$old_config/config"
mv -T /var/lib/securewatch "$old_data/data"
mv -T "$recovery_stage/etc/securewatch" /etc/securewatch
mv -T "$recovery_stage/var/lib/securewatch" /var/lib/securewatch
tar --acls --xattrs --numeric-owner --compare -f "$work_dir/native-state.tar" -C /
python3 "$state_tool" verify "$work_dir/before-recovery.json"
test /var/lib/securewatch/state/lifecycle-fixture.txt -ef /var/lib/securewatch/state/recovery-hardlink
test ! -e /var/lib/securewatch/state/recovery-stale-only.txt
test -s "$old_data/data/state/recovery-stale-only.txt"
assert_installed
/usr/bin/securewatch report --input "$events" --output /var/lib/securewatch/reports/recovery-verified.html
if /usr/bin/securewatch scan --no-delivery > "$work_dir/locked-scan.log" 2>&1; then
  echo 'Restored scan lock did not block a concurrent scan.' >&2
  exit 1
else
  test "$?" -eq 75
fi
flock -u 8
exec 8>&-
flock -u 9
exec 9>&-
/usr/bin/securewatch scan --no-delivery
latest_events="$(python3 - <<'PY'
from pathlib import Path
print(max(Path('/var/lib/securewatch/logs').glob('events_*.json'), key=lambda p: p.stat().st_mtime_ns))
PY
)"
python3 "$root/packaging/validate_scan_report.py" "$latest_events"
python3 "$state_tool" verify "$work_dir/before-recovery.json"
printf 'Debian backup/restore, metadata, lock handoff and post-restore scan: PASS\n'
rm -rf -- "$recovery_stage" "$old_config" "$old_data"
rm -rf -- "$work_dir"
