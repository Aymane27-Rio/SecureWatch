#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 EXPECTED_VERSION" >&2
  exit 2
fi

expected_version="$1"
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
scan_validator="${SECUREWATCH_SCAN_VALIDATOR:-$script_dir/validate_scan_report.py}"
securewatch --version | grep -Fx "securewatch $expected_version"
securewatch --help >/dev/null
doctor_output="$(securewatch doctor --json)"
python3 -c 'import json,sys; result=json.load(sys.stdin); assert result.get("ready") is True; assert "optional_checks" in result' \
  <<< "$doctor_output"
test -x /usr/bin/securewatch
test -r /etc/securewatch/securewatch.conf
test -r /usr/lib/systemd/system/securewatch.service
test -r /usr/lib/systemd/system/securewatch.timer
test "$(stat -c '%a' /var/lib/securewatch)" = 700
test "$(stat -c '%a' /var/lib/securewatch/logs)" = 700
test "$(stat -c '%a' /var/lib/securewatch/state)" = 700

# CI images may include sshd without starting it or creating its runtime files.
# Prepare those files so the audit can inspect the effective SSH configuration.
if command -v sshd >/dev/null 2>&1; then
  install -d -m 0755 /run/sshd
  ssh-keygen -A
fi

securewatch integrity init --path /etc/hostname
securewatch integrity verify --strict

securewatch scan --no-delivery
latest_events="$(python3 - <<'PY'
from pathlib import Path

reports = list(Path("/var/lib/securewatch/logs").glob("events_*.json"))
if reports:
    print(max(reports, key=lambda path: path.stat().st_mtime_ns))
PY
)"
test -n "$latest_events"
python3 "$scan_validator" "$latest_events"
python3 - "$latest_events" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as report:
    events = json.load(report)
assert any(
    event.get("category") == "integrity" and event.get("severity") == 0
    for event in events
), "scan did not verify the initialized integrity baseline"
assert any(
    event.get("category") == "accounts"
    and event.get("severity") == 0
    and event.get("summary") == "Only the root account uses UID 0"
    for event in events
), "scan did not run the account audit cleanly"
assert any(event.get("category") == "ssh" for event in events), (
    "scan did not run the SSH audit"
)
PY
securewatch report --input "$latest_events"
test -s "/var/lib/securewatch/reports/report_$(basename "$latest_events" .json).html"
