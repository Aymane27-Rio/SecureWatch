"""Classify explicit audit gaps consistently with the dashboard and package checks."""

import argparse
import json
import sys
from pathlib import Path

STATUSES = ("failed", "partial", "unavailable")
# Native packages carry the same registry beside this module. Source builds read
# the canonical file inside the frontend build context, without requiring Node.
RULES_PATH = Path(__file__).with_name("coverage-rules.json")
if not RULES_PATH.is_file():
    RULES_PATH = (
        Path(__file__).resolve().parents[1] / "frontend/src/coverage-rules.json"
    )
with RULES_PATH.open(encoding="utf-8") as source:
    COVERAGE_RULES = json.load(source)


def coverage_status(event):
    category = event.get("category")
    summary = event.get("summary", "")
    if category == "audit" and str(summary).startswith("Audit check failed:"):
        return "failed"
    rules = COVERAGE_RULES.get(category, {})
    return next(
        (status for status in STATUSES if summary in rules.get(status, ())), None
    )


def summarize_coverage(events):
    if not isinstance(events, list):
        raise ValueError("coverage report must be an array of event objects")
    counts = dict.fromkeys(STATUSES, 0)
    for event in events:
        if not isinstance(event, dict) or any(
            not isinstance(event.get(field), str) for field in ("category", "summary")
        ):
            raise ValueError(
                "coverage events require string category and summary fields"
            )
        status = coverage_status(event)
        if status:
            counts[status] += 1
    return counts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    args = parser.parse_args(argv)
    try:
        with args.report.open(encoding="utf-8") as source:
            counts = summarize_coverage(json.load(source))
    except (OSError, ValueError, TypeError, AttributeError) as error:
        print(f"securewatch coverage: {error}", file=sys.stderr)
        return 1
    labels = {
        "failed": "Audit checks failed",
        "partial": "Partial audit coverage",
        "unavailable": "Unavailable audit checks",
    }
    for status in STATUSES:
        if counts[status]:
            print(f"[!] {labels[status]}: {counts[status]}; review {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
