#!/usr/bin/env bash
set -euo pipefail
HOST=$(hostname)
TS=$(date -Iseconds)
if command -v rkhunter >/dev/null 2>&1; then
  if [ "$EUID" -eq 0 ]; then
    rkhunter_command=(rkhunter --check --sk --nocolors --rwo)
  else
    rkhunter_command=(sudo rkhunter --check --sk --nocolors --rwo)
  fi
  if [[ "${SECUREWATCH_NO_DELIVERY:-0}" == 1 ]]; then
    rkhunter_command+=(--nomow)
  fi
  if out="$("${rkhunter_command[@]}" 2>&1)"; then
    check_status=0
  else
    check_status=$?
  fi
  warnings="$(printf '%s\n' "$out" | grep -c "Warning:" || true)"

  if [ "$warnings" -gt 0 ]; then
    echo "{\"ts\":\"$TS\",\"host\":\"$HOST\",\"category\":\"malware\",\"severity\":2,\"summary\":\"rkhunter warnings: $warnings\",\"data\":{\"warnings\":$warnings}}"
  elif [ "$check_status" -ne 0 ]; then
    echo "{\"ts\":\"$TS\",\"host\":\"$HOST\",\"category\":\"malware\",\"severity\":2,\"summary\":\"rkhunter check failed\",\"data\":{\"exit_code\":$check_status}}"
  else
    echo "{\"ts\":\"$TS\",\"host\":\"$HOST\",\"category\":\"malware\",\"severity\":0,\"summary\":\"rkhunter warnings: 0\",\"data\":{\"warnings\":0}}"
  fi
else
  echo "{\"ts\":\"$TS\",\"host\":\"$HOST\",\"category\":\"malware\",\"severity\":1,\"summary\":\"rkhunter not installed\",\"data\":{}}"
fi
