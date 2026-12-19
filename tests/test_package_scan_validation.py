"""Validate acceptance checks used by installed-package scan smoke tests."""

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VALIDATOR_PATH = ROOT / "packaging" / "validate_scan_report.py"
SPEC = importlib.util.spec_from_file_location(
    "securewatch_package_scan_validation", VALIDATOR_PATH
)
validator = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(validator)


def valid_scan_events():
    return [
        {"category": category, "severity": 0, "summary": "check completed"}
        for category in validator.REQUIRED_CATEGORIES
    ]


class InstalledPackageScanValidationTests(unittest.TestCase):
    def test_rejects_account_read_and_ssh_budget_failures(self):
        for category, summary in (
            ("accounts", "Account database could not be read"),
            ("ssh", "OpenSSH context inspection exceeded its time budget"),
        ):
            with self.subTest(category=category):
                events = valid_scan_events() + [
                    {"category": category, "severity": 2, "summary": summary}
                ]
                with self.assertRaisesRegex(ValueError, summary):
                    validator.validate_events(events)

    def test_partial_account_checks_do_not_change_package_acceptance_policy(self):
        events = valid_scan_events() + [
            {
                "category": "accounts",
                "severity": 2,
                "summary": "Account database contains invalid entries",
            }
        ]
        validator.validate_events(events)

    def test_requires_auth_outcome_but_allows_explicit_unavailable_source(self):
        events = [e for e in valid_scan_events() if e["category"] != "auth"]
        with self.assertRaisesRegex(ValueError, "auth"):
            validator.validate_events(events)
        events.append(
            {
                "category": "auth",
                "severity": 1,
                "summary": "Authentication log audit unavailable",
                "data": {"reason": "no_supported_auth_log"},
            }
        )
        self.assertIn("auth", validator.validate_events(events)["categories"])

    def test_missing_aide_database_is_unavailable_but_other_errors_fail(self):
        events = valid_scan_events()
        events.append(
            {
                "category": "integrity",
                "severity": 1,
                "summary": "AIDE input database missing",
                "data": {"reason": "missing_input_database", "exit_code": 18},
            }
        )
        validator.validate_events(events)
        events[-1]["summary"] = "AIDE check failed"
        with self.assertRaisesRegex(ValueError, "AIDE check failed"):
            validator.validate_events(events)

    def test_accepts_findings_and_optional_unavailable_checks(self):
        events = valid_scan_events()
        events.append(
            {
                "category": "network",
                "severity": 1,
                "summary": "Listening port audit unavailable",
            }
        )
        events.extend(
            [
                {
                    "category": "ssh",
                    "severity": 1,
                    "summary": (
                        "OpenSSH server is not installed; "
                        "SSH settings were not audited"
                    ),
                },
                {
                    "category": "malware",
                    "severity": 1,
                    "summary": "rkhunter not installed",
                },
                {
                    "category": "packages",
                    "severity": 1,
                    "summary": "Upgradable packages: 3",
                },
            ]
        )

        result = validator.validate_events(events)

        self.assertEqual(result["event_count"], len(events))
        self.assertIn("packages", result["categories"])

    def test_rejects_missing_core_check_categories(self):
        events = [
            event for event in valid_scan_events() if event["category"] != "malware"
        ]

        with self.assertRaisesRegex(ValueError, "malware"):
            validator.validate_events(events)

    def test_rejects_scan_runner_failures(self):
        events = valid_scan_events()
        events.append(
            {
                "category": "audit",
                "severity": 2,
                "summary": "Audit check failed: check_ports.sh",
            }
        )

        with self.assertRaisesRegex(ValueError, "check_ports.sh"):
            validator.validate_events(events)

    def test_rejects_check_failures_but_allows_findings(self):
        events = valid_scan_events()
        events.append(
            {
                "category": "packages",
                "severity": 2,
                "summary": "Package update check failed",
            }
        )

        with self.assertRaisesRegex(ValueError, "Package update check failed"):
            validator.validate_events(events)

        events[-1] = {
            "category": "packages",
            "severity": 1,
            "summary": "Upgradable packages: 3",
        }
        self.assertEqual(validator.validate_events(events)["event_count"], len(events))

    def test_includes_failure_reason_in_validation_error(self):
        events = valid_scan_events()
        events.append(
            {
                "category": "ssh",
                "severity": 2,
                "summary": "OpenSSH settings inspection failed",
                "data": {"reason": "no hostkeys available"},
            }
        )

        with self.assertRaisesRegex(ValueError, "no hostkeys available"):
            validator.validate_events(events)

    def test_rejects_malformed_events_and_severities(self):
        events = valid_scan_events()
        events.append({"category": "network", "severity": True, "summary": "bad"})

        with self.assertRaisesRegex(ValueError, "invalid severity"):
            validator.validate_events(events)


if __name__ == "__main__":
    unittest.main()
