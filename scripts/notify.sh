#!/usr/bin/env bash
set -euo pipefail
JSON_PATH="${1:-}"
COUNT="${2:-0}"

SUBJECT="[SecureWatch] Critical findings: ${COUNT}"
printf -v BODY 'SecureWatch detected %s critical finding(s).\nSee JSON: %s' "$COUNT" "$JSON_PATH"
delivery_failed=0

# Try local mail if available
if command -v mail >/dev/null 2>&1; then
  if printf '%s\n' "$BODY" | mail -s "$SUBJECT" root@localhost >/dev/null 2>&1; then
    :
  else
    status=$?
    echo "[!] Local mail delivery failed (exit $status)." >&2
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
