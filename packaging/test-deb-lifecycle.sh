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
rm -rf -- "$work_dir"
