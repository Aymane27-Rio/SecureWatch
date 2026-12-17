#!/usr/bin/env bash
set -euo pipefail
JSON_PATH="${1:-}"
COUNT="${2:-0}"

SUBJECT="[SecureWatch] Critical findings: ${COUNT}"
printf -v BODY 'SecureWatch detected %s critical finding(s).\nSee JSON: %s' "$COUNT" "$JSON_PATH"
delivery_failed=0

find_gnu_timeout() {
  local candidate version
  for candidate in gnutimeout timeout; do
    if command -v "$candidate" >/dev/null 2>&1 && \
      version="$("$candidate" --version 2>/dev/null)"; then
      if [[ "${version%%$'\n'*}" == *"(GNU coreutils)"* ]]; then
        printf '%s\n' "$candidate"
        return 0
      fi
    fi
  done
  return 1
}

# Try local mail if available
if command -v mail >/dev/null 2>&1; then
  mail_timeout="${MAIL_TIMEOUT_SECONDS:-15}"
  if [[ ! "$mail_timeout" =~ ^[1-9][0-9]{0,2}$ ]] || (( mail_timeout > 300 )); then
    echo "[!] Local mail delivery requires MAIL_TIMEOUT_SECONDS from 1 to 300." >&2
    delivery_failed=1
  elif ! mail_timeout_command="$(find_gnu_timeout)"; then
    echo "[!] Local mail delivery requires GNU timeout (gnutimeout or timeout)." >&2
    delivery_failed=1
  elif { "$mail_timeout_command" --signal=TERM --kill-after=1s "${mail_timeout}s" \
    mail -s "$SUBJECT" root@localhost <<< "$BODY"; } >/dev/null 2>&1; then
    :
  else
    status=$?
    if [[ "$status" -eq 124 ]]; then
      echo "[!] Local mail delivery timed out after ${mail_timeout}s (exit $status)." >&2
    else
      echo "[!] Local mail delivery failed (exit $status)." >&2
    fi
    delivery_failed=1
  fi
fi

# Slack webhook (optional)
if [ -n "${SLACK_WEBHOOK_URL:-}" ]; then
  if payload=$(jq -n --arg t "$SUBJECT" --arg b "$BODY" '{text: ($t + "\n" + $b)}' 2>/dev/null); then
    if curl --fail --silent --connect-timeout 5 --max-time 15 \
      -X POST -H 'Content-type: application/json' --data "$payload" \
      "$SLACK_WEBHOOK_URL" >/dev/null 2>&1; then
      :
    else
      status=$?
      echo "[!] Slack webhook delivery failed (exit $status)." >&2
      delivery_failed=1
    fi
  else
    echo "[!] Slack webhook payload generation failed." >&2
    delivery_failed=1
  fi
fi

exit "$delivery_failed"
