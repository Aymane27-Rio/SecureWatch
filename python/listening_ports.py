#!/usr/bin/env python3
"""Report local TCP and UDP listeners from ss or netstat without probing the network."""

import datetime
import ipaddress
import json
import shutil
import socket
import subprocess
import sys

PROTOCOLS = frozenset(("tcp", "tcp6", "udp", "udp6"))
COMMANDS = (
    ("ss", ("ss", "-H", "-tuln"), 4),
    ("netstat", ("netstat", "-tuln"), 3),
)
COMMAND_TIMEOUT_SECONDS = 10


def classify_bind_scope(address):
    """Classify a local bind address without inferring remote reachability."""
    if address == "*":
        return "wildcard"
    try:
        parsed = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return "unknown"
    if parsed.is_unspecified:
        return "wildcard"
    if parsed.is_loopback or (
        isinstance(parsed, ipaddress.IPv6Address)
        and parsed.ipv4_mapped is not None
        and parsed.ipv4_mapped.is_loopback
    ):
        return "loopback"
    return "specific"


def parse_listeners(output, local_column):
    """Return (protocol, bind address, port) records from one command's output."""
    listeners = []
    for line in output.splitlines():
        fields = line.split()
        if len(fields) <= local_column or fields[0].lower() not in PROTOCOLS:
            continue
        protocol = fields[0].lower()
        address, separator, port_text = fields[local_column].rpartition(":")
        if (
            not separator
            or len(port_text) > 5
            or not port_text.isascii()
            or not port_text.isdecimal()
        ):
            continue
        port = int(port_text)
        if not 1 <= port <= 65535:
            continue
        if address.startswith("[") and address.endswith("]"):
            address = address[1:-1]
        if not address:
            continue
        if ":" in address and protocol in ("tcp", "udp"):
            protocol += "6"
        listeners.append((protocol, address, port))
    return listeners


def read_listeners():
    """Prefer ss, then fall back to netstat if ss is unavailable or fails."""
    errors = []
    found_tool = False
    for name, command, local_column in COMMANDS:
        if not shutil.which(name):
            continue
        found_tool = True
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=COMMAND_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            errors.append(f"{name}: {error.__class__.__name__}")
            continue
        if result.returncode == 0:
            return parse_listeners(result.stdout, local_column)
        errors.append(f"{name}: exit {result.returncode}")
    if found_tool:
        raise RuntimeError("listener inspection failed (" + ", ".join(errors) + ")")
    return None


def main():
    host = socket.gethostname()
    timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
    try:
        listeners = read_listeners()
    except RuntimeError as error:
        print(error, file=sys.stderr)
        return 1

    if listeners is None:
        print(
            json.dumps(
                {
                    "ts": timestamp,
                    "host": host,
                    "category": "network",
                    "severity": 1,
                    "summary": "Listening port audit unavailable",
                    "data": {"reason": "ss and netstat are not installed"},
                },
                separators=(",", ":"),
            )
        )
        return 0

    for protocol, address, port in listeners:
        scope = classify_bind_scope(address)
        print(
            json.dumps(
                {
                    "ts": timestamp,
                    "host": host,
                    "category": "network",
                    "severity": 0 if scope == "loopback" else 1,
                    "summary": "Listening port",
                    "data": {
                        "proto": protocol,
                        "port": port,
                        "bind_address": address,
                        "bind_scope": scope,
                    },
                },
                separators=(",", ":"),
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
