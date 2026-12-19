#!/usr/bin/env bash
set -euo pipefail
HOST=$(hostname)
TS=$(date -Iseconds)
if command -v aide >/dev/null 2>&1; then
  tmp_dir="$(mktemp -d /tmp/securewatch-aide.XXXXXX)"
  trap 'rm -rf -- "$tmp_dir"' EXIT
  aide_output="$tmp_dir/output"
  aide_config="${AIDE_CONFIG:-}"
  if [ -z "$aide_config" ]; then
    for candidate in /etc/aide/aide.conf /etc/aide.conf; do
      if [ -f "$candidate" ]; then
        aide_config="$candidate"
        break
      fi
    done
  fi
  if [ "$EUID" -eq 0 ]; then
    aide_command=(aide --check)
  else
    aide_command=(sudo aide --check)
  fi
  if [ -n "$aide_config" ]; then
    aide_command+=(--config "$aide_config")
  fi
  if "${aide_command[@]}" >"$aide_output" 2>&1; then
    check_status=0
  else
    check_status=$?
  fi

  # AIDE uses bits 1, 2, and 4 for new, removed, and changed files.
  # Recognize only an explicit missing input-database error; other errors fail.
  if [ "$check_status" -ge 1 ] && [ "$check_status" -le 7 ]; then
    echo "{\"ts\":\"$TS\",\"host\":\"$HOST\",\"category\":\"integrity\",\"severity\":3,\"summary\":\"AIDE found differences\",\"data\":{\"exit_code\":$check_status}}"
  elif [ "$check_status" -ne 0 ] && grep -Eq '^[[:space:]]*ERROR: .*No such file or directory.*database_in=' "$aide_output"; then
    echo "{\"ts\":\"$TS\",\"host\":\"$HOST\",\"category\":\"integrity\",\"severity\":1,\"summary\":\"AIDE input database missing\",\"data\":{\"reason\":\"missing_input_database\",\"exit_code\":$check_status}}"
  elif [ "$check_status" -ne 0 ]; then
    echo "{\"ts\":\"$TS\",\"host\":\"$HOST\",\"category\":\"integrity\",\"severity\":2,\"summary\":\"AIDE check failed\",\"data\":{\"exit_code\":$check_status}}"
  else
    echo "{\"ts\":\"$TS\",\"host\":\"$HOST\",\"category\":\"integrity\",\"severity\":0,\"summary\":\"AIDE no differences\",\"data\":{}}"
  fi
else
  echo "{\"ts\":\"$TS\",\"host\":\"$HOST\",\"category\":\"integrity\",\"severity\":1,\"summary\":\"AIDE not installed\",\"data\":{}}"
fi
