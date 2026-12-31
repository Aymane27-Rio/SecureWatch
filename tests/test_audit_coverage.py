"""Coverage classification and operator diagnostics use the shared registry."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

import audit_coverage  # noqa: E402


class AuditCoverageTests(unittest.TestCase):
    def test_malformed_reports_are_not_treated_as_no_gaps(self):
        for report in ({}, None, [None], [{}], [{"category": [], "summary": "x"}]):
            with self.subTest(report=report):
                with self.assertRaises(ValueError):
                    audit_coverage.summarize_coverage(report)

    def test_registry_is_unambiguous_and_contains_known_statuses(self):
        for category, rules in audit_coverage.COVERAGE_RULES.items():
            seen = set()
            for status, summaries in rules.items():
                self.assertIn(status, audit_coverage.STATUSES)
                self.assertIsInstance(summaries, list)
                for summary in summaries:
                    self.assertIsInstance(summary, str)
                    self.assertTrue(summary)
                    self.assertNotIn(summary, seen)
                    seen.add(summary)
                    self.assertEqual(
                        audit_coverage.coverage_status(
                            {"category": category, "summary": summary}
                        ),
                        status,
                    )

    def test_findings_and_clean_results_do_not_imply_missing_coverage(self):
        for category, summary in (
            ("accounts", "Only the root account uses UID 0"),
            ("accounts", "Unexpected UID 0 account detected"),
            ("firewall", "UFW inactive"),
            ("integrity", "Tracked file is missing"),
            ("integrity", "AIDE found differences"),
            ("auth", "Authentication log audit completed"),
            ("auth", "Authentication journal audit completed"),
            ("auth", "Sudo authentication failures: 2"),
            ("network", "Listening port"),
        ):
            with self.subTest(summary=summary):
                self.assertIsNone(
                    audit_coverage.coverage_status(
                        {"category": category, "summary": summary}
                    )
                )

    def test_runner_failures_still_classify_without_a_registry_entry(self):
        self.assertEqual(
            audit_coverage.coverage_status(
                {"category": "audit", "summary": "Audit check failed: custom.sh"}
            ),
            "failed",
        )

    def test_cli_reports_all_gap_types_without_echoing_event_payloads(self):
        events = [
            {
                "category": "accounts",
                "summary": "Account database could not be read",
                "data": {"reason": "secret"},
            },
            {
                "category": "ssh",
                "summary": "OpenSSH context inspection exceeded its time budget",
            },
            {
                "category": "accounts",
                "summary": "Account database contains invalid entries",
            },
            {"category": "auth", "summary": "Authentication log audit unavailable"},
        ]
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "report.json"
            path.write_text(json.dumps(events), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(ROOT / "python/audit_coverage.py"), str(path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Audit checks failed: 2", result.stdout)
            self.assertIn("Partial audit coverage: 1", result.stdout)
            self.assertIn("Unavailable audit checks: 1", result.stdout)
            self.assertIn(str(path), result.stdout)
            self.assertNotIn("secret", result.stdout + result.stderr)

    def test_cli_is_quiet_for_no_reported_gaps_and_fails_on_unreadable_report(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "report.json"
            path.write_text("[]", encoding="utf-8")
            command = [
                sys.executable,
                str(ROOT / "python/audit_coverage.py"),
                str(path),
            ]
            result = subprocess.run(
                command, capture_output=True, text=True, check=False
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "")
            path.unlink()
            result = subprocess.run(
                command, capture_output=True, text=True, check=False
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("securewatch coverage:", result.stderr)


if __name__ == "__main__":
    unittest.main()
