#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# -gt 1 || ( $# -eq 1 && "$1" != "--no-delivery" ) ]]; then
  echo "Usage: securewatch.sh [--no-delivery]" >&2
  exit 2
fi
no_delivery=false
if [[ "${1:-}" == "--no-delivery" ]]; then
  no_delivery=true
fi
if [[ "$no_delivery" == true ]]; then
  export SECUREWATCH_NO_DELIVERY=1
else
  export SECUREWATCH_NO_DELIVERY=0
fi

HERE="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
ROOT="$( dirname "$HERE" )"
cd "$ROOT"

# Load config
CONFIG_FILE="${SECUREWATCH_CONFIG:-$ROOT/config/securewatch.conf}"
if [[ ! -r "$CONFIG_FILE" ]]; then
  echo "SecureWatch configuration is not readable: $CONFIG_FILE" >&2
  exit 1
fi
source "$CONFIG_FILE"
if [[ -z "${INTEGRITY_BASELINE:-}" ]]; then
  if [[ "$EUID" -eq 0 ]]; then
    INTEGRITY_BASELINE="/var/lib/securewatch/state/integrity-baseline.json"
  else
    INTEGRITY_BASELINE="$STATE_DIR/integrity-baseline.json"
  fi
fi
export INTEGRITY_BASELINE

if [[ "$EUID" -eq 0 ]]; then
  # The scan runs external checks as root. Do not create reports or work files
  # beneath a path another account can replace while the scan is running.
  python3 "$ROOT/python/scan_storage.py" "$LOG_DIR" "$REPORT_DIR" "$STATE_DIR"
else
  mkdir -p "$LOG_DIR" "$REPORT_DIR" "$STATE_DIR"
  if ! ( set -C; : > "$STATE_DIR/scan.lock" ) 2>/dev/null; then
    if [[ -L "$STATE_DIR/scan.lock" || ! -f "$STATE_DIR/scan.lock" ]]; then
      echo "SecureWatch scan lock is not a regular file." >&2
      exit 1
    fi
  fi
fi

if ! command -v flock >/dev/null 2>&1; then
  echo "flock is required for scan locking; install util-linux." >&2
  exit 1
fi
# Read-only opening cannot truncate a pre-existing lock or its target. The
# privileged path was created and checked without following symlinks above.
exec 9<"$STATE_DIR/scan.lock"
if ! flock -n 9; then
  echo "A SecureWatch scan is already running." >&2
  exit 75
fi

timestamp="$(date +%Y%m%d_%H%M%S)"
run_dir="$(mktemp -d "$STATE_DIR/run_${timestamp}.XXXXXX")"
run_id="${run_dir##*/run_}"

out_json="$LOG_DIR/events_${run_id}.json"
echo "[*] Running modules..."
python3 "$ROOT/python/scan_runner.py" \
  --root "$ROOT" \
  --work-dir "$run_dir" \
  --output "$out_json" \
  --ssh-threshold "$SSH_FAILED_THRESHOLD" \
  --check-timeout "${SCAN_CHECK_TIMEOUT_SECONDS:-900}" \
  --max-output-bytes "${SCAN_CHECK_MAX_OUTPUT_BYTES:-4194304}"
echo "[*] Wrote events: $out_json"

# Render HTML while retaining JSON and alert delivery if rendering fails.
report_failed=false
report_file="$REPORT_DIR/report_${run_id}.html"
if python3 "$ROOT/python/report_generator.py" --input "$out_json" --out "$report_file"; then
  :
else
  report_failed=true
  echo "[!] HTML report generation failed; JSON scan retained at $out_json" >&2
fi

# Report incomplete checks to the interactive operator as well as in the report.
python3 "$ROOT/python/audit_coverage.py" "$out_json"

# Alert on critical findings (severity >= 3)
delivery_failed=false
critical_count=$(python3 - "$out_json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as report:
    events = json.load(report)
print(
    sum(
        1
        for event in events
        if isinstance(event, dict)
        and isinstance(event.get("severity"), int)
        and event["severity"] >= 3
    )
)
PY
)
if [ "$critical_count" -gt 0 ]; then
  echo "[!] Critical findings: $critical_count"
  if [[ "$no_delivery" == false ]]; then
    if SLACK_WEBHOOK_URL="${SLACK_WEBHOOK_URL:-}" \
      MAIL_TIMEOUT_SECONDS="${MAIL_TIMEOUT_SECONDS:-15}" \
      bash "$ROOT/scripts/notify.sh" "$out_json" "$critical_count"; then
      :
    else
      delivery_failed=true
      echo "[!] Alert delivery failed; JSON scan retained at $out_json" >&2
    fi
  fi
fi
# Notifying the webapi

if [[ "$no_delivery" == false ]] && [[ -n "${WEBAPI_INGEST_URL:-}" || -n "${WEBAPI_API_KEY:-}" ]]; then
  if [[ -z "${WEBAPI_INGEST_URL:-}" || -z "${WEBAPI_API_KEY:-}" ]]; then
    delivery_failed=true
    echo "[!] API ingestion requires both WEBAPI_INGEST_URL and WEBAPI_API_KEY." >&2
  elif [[ "$WEBAPI_API_KEY" == *$'\r'* || "$WEBAPI_API_KEY" == *$'\n'* ]]; then
    delivery_failed=true
    echo "[!] API ingestion key contains an invalid header character." >&2
  elif (
    api_key="$WEBAPI_API_KEY"
    unset WEBAPI_API_KEY
    printf 'X-API-Key: %s\n' "$api_key" |
      curl --fail --silent --connect-timeout 5 --max-time 15 \
        -X POST --header @- "$WEBAPI_INGEST_URL" >/dev/null 2>&1
  ); then
    :
  else
    status=$?
    delivery_failed=true
    echo "[!] API ingestion request failed (exit $status); JSON scan retained at $out_json" >&2
  fi
fi

if [[ "$no_delivery" == true ]]; then
  echo "[*] Mail, webhook, and API delivery skipped."
fi

if [[ "$report_failed" == true ]]; then
  echo "[!] SecureWatch run finished with HTML report errors; retry with 'securewatch report --input PATH'." >&2
fi
if [[ "$delivery_failed" == true ]]; then
  echo "[!] SecureWatch run finished with delivery errors; review delivery configuration and connectivity before retrying." >&2
fi
if [[ "$report_failed" == true || "$delivery_failed" == true ]]; then
  exit 1
fi
echo "[*] SecureWatch run complete."
