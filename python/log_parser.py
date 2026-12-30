#!/usr/bin/env python3
"""Report SSH and sudo authentication anomalies from a local log source."""

import argparse
import datetime
import json
import os
import re
import shutil
import socket
import tempfile
from pathlib import Path

from scan_runner import _capture_check

AUTH_LOGS = ["/var/log/auth.log", "/var/log/secure"]  # Debian and RHEL families
JOURNAL_IDENTIFIERS = ("sshd", "sshd-session", "sudo")
JOURNAL_LOOKBACK_HOURS = 24
JOURNAL_ENTRY_LIMIT = 2000
JOURNAL_TIMEOUT = 15
JOURNAL_MAX_BYTES = 4 * 1024 * 1024
FAILED_SSH = re.compile(r"Failed password .* from ([0-9]{1,3}(?:\.[0-9]{1,3}){3})")
FAILED_SUDO = re.compile(r"sudo: .*authentication failure")


def find_auth_log():
    for path in AUTH_LOGS:
        try:
            os.stat(path)
        except FileNotFoundError:
            continue
        return path
    return None


def coverage_event(severity, summary, data):
    return {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "host": socket.gethostname(),
        "category": "auth",
        "severity": severity,
        "summary": summary,
        "data": data,
    }


def findings_from_lines(lines, threshold):
    ip_counts = {}
    sudo_count = 0
    for line in lines:
        match = FAILED_SSH.search(line)
        if match:
            ip = match.group(1)
            ip_counts[ip] = ip_counts.get(ip, 0) + 1
        if FAILED_SUDO.search(line):
            sudo_count += 1

    events = []
    ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
    host = socket.gethostname()
    for ip, count in ip_counts.items():
        if count >= threshold:
            events.append(
                {
                    "ts": ts,
                    "host": host,
                    "category": "auth",
                    "severity": 2,
                    "summary": f"SSH failed logins from {ip}: {count}",
                    "data": {"ip": ip, "count": count},
                }
            )
    if sudo_count:
        events.append(
            {
                "ts": ts,
                "host": host,
                "category": "auth",
                "severity": 2 if sudo_count >= 3 else 1,
                "summary": f"Sudo authentication failures: {sudo_count}",
                "data": {"count": sudo_count},
            }
        )
    return events


def parse_failed_ssh(log_path, threshold):
    with open(log_path, "r", errors="ignore") as source:
        return [
            event
            for event in findings_from_lines(source, threshold)
            if event["summary"].startswith("SSH failed logins from ")
        ]


def parse_sudo_anomalies(log_path):
    with open(log_path, "r", errors="ignore") as source:
        return [
            event
            for event in findings_from_lines(source, 1)
            if event["summary"].startswith("Sudo authentication failures: ")
        ]


def journal_query(extra_options):
    command = [
        "journalctl",
        "--system",
        "--no-pager",
        "--quiet",
        "--output=json",
        "--output-fields=SYSLOG_IDENTIFIER,MESSAGE",
        *extra_options,
    ]
    output, _stderr, exit_code, reason = _capture_check(
        command, Path("/"), None, JOURNAL_TIMEOUT, JOURNAL_MAX_BYTES
    )
    if reason or exit_code != 0:
        # Journal messages and diagnostics may contain private host data.
        raise RuntimeError(f"Authentication journal query failed: {reason or 'exit'}")
    return output


def journal_lines():
    # A filtered empty result is only a completed check when the system journal
    # itself contains entries. Otherwise there was no usable source to inspect.
    if not journal_query(["--lines=1"]):
        return None, False
    output = journal_query(
        [
            f"--since=-{JOURNAL_LOOKBACK_HOURS}h",
            f"--lines={JOURNAL_ENTRY_LIMIT + 1}",
            "--reverse",
            *(f"--identifier={name}" for name in JOURNAL_IDENTIFIERS),
        ]
    )
    entries = output.splitlines()
    limited = len(entries) > JOURNAL_ENTRY_LIMIT
    lines = []
    for raw_entry in entries[:JOURNAL_ENTRY_LIMIT]:
        try:
            entry = json.loads(raw_entry)
        except (ValueError, RecursionError) as error:
            raise RuntimeError(
                "Authentication journal returned invalid JSON"
            ) from error
        if not isinstance(entry, dict):
            raise RuntimeError("Authentication journal returned an invalid entry")
        identifier = entry.get("SYSLOG_IDENTIFIER")
        message = entry.get("MESSAGE")
        if identifier not in JOURNAL_IDENTIFIERS or not isinstance(message, str):
            raise RuntimeError("Authentication journal returned an invalid auth entry")
        lines.append(f"sudo: {message}" if identifier == "sudo" else message)
    return lines, limited


def collect_auth_events(threshold):
    log_path = find_auth_log()
    if log_path:
        with open(log_path, "r", errors="ignore") as source:
            events = findings_from_lines(source, threshold)
        events.append(
            coverage_event(
                0,
                "Authentication log audit completed",
                {"log_path": log_path, "ssh_failed_threshold": threshold},
            )
        )
        return events

    unavailable_reason = "no_supported_auth_log"
    if shutil.which("journalctl"):
        lines, limited = journal_lines()
        if lines is not None:
            events = findings_from_lines(lines, threshold)
            if limited:
                events.append(
                    coverage_event(
                        1,
                        "Authentication journal audit partial",
                        {
                            "reason": "entry_limit",
                            "entries_checked": JOURNAL_ENTRY_LIMIT,
                            "lookback_hours": JOURNAL_LOOKBACK_HOURS,
                            "ssh_failed_threshold": threshold,
                        },
                    )
                )
            else:
                events.append(
                    coverage_event(
                        0,
                        "Authentication journal audit completed",
                        {
                            "entries_checked": len(lines),
                            "lookback_hours": JOURNAL_LOOKBACK_HOURS,
                            "ssh_failed_threshold": threshold,
                        },
                    )
                )
            return events
        unavailable_reason = "no_journal_entries"

    return [
        coverage_event(
            1,
            "Authentication log audit unavailable",
            {"reason": unavailable_reason, "paths_checked": AUTH_LOGS},
        )
    ]


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--threshold", type=int, default=5, help="SSH failed login threshold"
    )
    parser.add_argument("--out", required=True, help="Output NDJSON path")
    args = parser.parse_args(argv)
    if args.threshold < 1:
        parser.error("--threshold must be at least 1")

    events = collect_auth_events(args.threshold)
    destination = Path(args.out)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=destination.parent,
            prefix=f".{destination.name}.",
            delete=False,
        ) as output:
            temporary_path = Path(output.name)
            os.fchmod(output.fileno(), 0o600)
            for event in events:
                output.write(json.dumps(event) + "\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary_path, destination)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
