#!/usr/bin/env python3
"""Validate event coverage from an installed-package smoke scan."""

import json
import sys
from pathlib import Path

# The port audit may emit no event when a host has no listening sockets.
REQUIRED_CATEGORIES = frozenset(
    {"accounts", "auth", "firewall", "integrity", "malware", "packages", "ssh"}
)
# Keep these failure labels aligned with the dashboard's coverage classification.
FAILED_CHECK_SUMMARIES = {
    "firewall": frozenset({"nftables ruleset check failed", "UFW status check failed"}),
    "integrity": frozenset(
        {"AIDE check failed", "File integrity baseline cannot be trusted"}
    ),
    "malware": frozenset({"rkhunter check failed"}),
    "packages": frozenset({"Package update check failed"}),
    "ssh": frozenset(
        {"OpenSSH settings inspection failed", "OpenSSH context inspection timed out"}
    ),
}


def validate_events(events):
    """Reject malformed reports, missing core checks, and failed audits."""
    if not isinstance(events, list):
        raise ValueError("scan report must be a JSON array")

    categories = set()
    failures = []
    for index, event in enumerate(events):
        if not isinstance(event, dict):
            raise ValueError(f"scan event {index} must be an object")

        category = event.get("category")
        if not isinstance(category, str) or not category:
            raise ValueError(f"scan event {index} has no valid category")

        severity = event.get("severity")
        if type(severity) is not int or not 0 <= severity <= 4:
            raise ValueError(f"scan event {index} has an invalid severity")

        summary = event.get("summary")
        if not isinstance(summary, str):
            raise ValueError(f"scan event {index} has no valid summary")

        categories.add(category)
        runner_failure = category == "audit" and summary.startswith(
            "Audit check failed:"
        )
        category_failure = summary in FAILED_CHECK_SUMMARIES.get(category, ())
        if runner_failure or category_failure:
            failure = f"{category}: {summary}"
            data = event.get("data")
            reason = data.get("reason") if isinstance(data, dict) else None
            if isinstance(reason, str) and reason:
                failure = f"{failure} ({reason})"
            failures.append(failure)

    missing = sorted(REQUIRED_CATEGORIES - categories)
    if missing:
        missing_text = ", ".join(missing)
        raise ValueError(f"scan omitted required audit categories: {missing_text}")
    if failures:
        raise ValueError(f"scan reported failed checks: {'; '.join(failures)}")

    return {"event_count": len(events), "categories": categories}


def main(argv=None):
    arguments = sys.argv[1:] if argv is None else argv
    if len(arguments) != 1:
        print(f"Usage: {Path(sys.argv[0]).name} EVENTS_JSON", file=sys.stderr)
        return 2

    report_path = Path(arguments[0])
    try:
        with report_path.open(encoding="utf-8") as report:
            events = json.load(report)
        result = validate_events(events)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"Installed scan validation failed: {error}", file=sys.stderr)
        return 1

    category_count = len(result["categories"])
    print(
        "Installed scan validated: "
        f"{result['event_count']} events across {category_count} categories; "
        "no failed checks."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
