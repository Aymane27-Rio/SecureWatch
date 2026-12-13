import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))
SCAN_RUNNER_PATH = ROOT / "python" / "scan_runner.py"
SPEC = importlib.util.spec_from_file_location(
    "securewatch_scan_runner", SCAN_RUNNER_PATH
)
scan_runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(scan_runner)


def finding(severity=1):
    return {
        "ts": "2026-01-01T00:00:00Z",
        "host": "test-host",
        "category": "test",
        "severity": severity,
        "summary": "Test finding",
        "data": {},
    }


class SecureWatchScanRunnerTests(unittest.TestCase):
    def test_invalid_fields_cannot_poison_an_otherwise_valid_report(self):
        from report_generator import render_html
        from report_io import validate_events

        for field, value in (
            ("category", 123),
            ("category", ""),
            ("summary", None),
            ("host", []),
            ("ts", {}),
            ("severity", True),
            ("severity", "2"),
            ("severity", 1.5),
            ("severity", 5),
            ("severity", -1),
            ("data", []),
            ("data", {"value": float("nan")}),
            ("data", {"value": float("inf")}),
        ):
            with self.subTest(field=field, value=value):
                invalid = {**finding(), field: value}
                output = "\n".join(
                    [json.dumps(finding()), json.dumps(invalid), json.dumps(finding(0))]
                )
                events = scan_runner.parse_module_output("example.sh", output, 0)
                self.assertEqual(events[:2], [finding(), finding(0)])
                self.assertEqual(events[2]["data"]["reason"], "invalid_event_on_line_2")
                self.assertEqual(validate_events(events), events)
                with tempfile.TemporaryDirectory() as temp_dir:
                    render_html(events, Path(temp_dir) / "report.html")

    def test_missing_required_fields_are_reported_without_exposing_payload(self):
        for field in finding():
            with self.subTest(field=field):
                event = finding()
                del event[field]
                events = scan_runner.parse_module_output(
                    "example.sh", json.dumps(event), 0
                )
                self.assertEqual(len(events), 1)
                self.assertEqual(events[0]["category"], "audit")
                self.assertEqual(events[0]["data"]["reason"], "invalid_event_on_line_1")
                self.assertNotIn("diagnostic", events[0]["data"])

    def test_deep_json_is_a_failed_check_instead_of_aborting_the_scan(self):
        for payload in ("[" * 2000, '{"severity":' + "9" * 10000 + "}"):
            with self.subTest(length=len(payload)):
                events = scan_runner.parse_module_output("example.sh", payload, 0)
                self.assertEqual(events[0]["data"]["reason"], "invalid_json_on_line_1")

    def test_collect_events_preserves_findings_and_reports_invalid_module_events(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "modules").mkdir()
            (root / "python").mkdir()
            payload = "\n".join([json.dumps(finding()), '{"severity": true}'])
            (root / "modules" / "example.sh").write_text(
                "cat <<'EVENTS'\n" + payload + "\nEVENTS\n", encoding="utf-8"
            )
            (root / "python" / "log_parser.py").write_text("", encoding="utf-8")
            with patch.object(scan_runner, "MODULES", ("example.sh",)):
                events = scan_runner.collect_events(root, root, 5)
            self.assertEqual(events[0], finding())
            self.assertEqual(events[1]["data"]["reason"], "invalid_event_on_line_2")

    def test_nonzero_module_exit_is_reported_without_discarding_findings(self):
        event = finding()
        events = scan_runner.parse_module_output(
            "check_ports.sh",
            json.dumps(event),
            7,
            "permission denied\nadditional details",
        )

        self.assertEqual(events[0], event)
        self.assertEqual(events[1]["category"], "audit")
        self.assertEqual(events[1]["severity"], 2)
        self.assertEqual(events[1]["data"]["module"], "check_ports.sh")
        self.assertEqual(events[1]["data"]["reason"], "nonzero_exit")
        self.assertEqual(events[1]["data"]["exit_code"], 7)
        self.assertEqual(
            events[1]["data"]["diagnostic"], "permission denied additional details"
        )

    def test_invalid_module_output_is_reported_and_valid_lines_are_kept(self):
        first_finding = finding()
        last_finding = finding(0)
        output = "\n".join(
            [json.dumps(first_finding), "not-json", json.dumps(last_finding)]
        )

        events = scan_runner.parse_module_output("firewall_status.sh", output, 0)

        self.assertEqual(events[0], first_finding)
        self.assertEqual(events[1], last_finding)
        self.assertEqual(events[2]["data"]["reason"], "invalid_json_on_line_2")

    def test_report_is_atomic_valid_json_with_private_permissions(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "logs" / "events.json"
            events = [{"category": "test", "severity": 0}]

            scan_runner.write_report(output, events)

            self.assertEqual(json.loads(output.read_text(encoding="utf-8")), events)
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
