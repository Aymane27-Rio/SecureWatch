"""Distinguish absent authentication sources from completed and failed audits."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

import log_parser  # noqa: E402
import scan_runner  # noqa: E402
from report_io import validate_events  # noqa: E402


class AuthenticationCoverageTests(unittest.TestCase):
    def collect(self, root, sources, content=None):
        output = root / "anomalies.ndjson"
        if content is not None:
            Path(sources[0]).write_text(content, encoding="utf-8")
        with patch.object(log_parser, "AUTH_LOGS", sources):
            log_parser.main(["--threshold", "2", "--out", str(output)])
        events = [json.loads(line) for line in output.read_text().splitlines()]
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(validate_events(events), events)
        return events

    def test_missing_logs_emit_unavailable_and_replace_stale_output(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            sources = [str(root / "auth.log"), str(root / "secure")]
            (root / "anomalies.ndjson").write_text("stale findings\n")
            events = self.collect(root, sources)
            self.assertEqual(len(events), 1)
            self.assertEqual(
                events[0]["summary"], "Authentication log audit unavailable"
            )
            self.assertEqual(events[0]["severity"], 1)
            self.assertEqual(events[0]["data"]["paths_checked"], sources)

    def test_empty_and_below_threshold_logs_emit_completed(self):
        for content in ("", "Failed password for root from 192.0.2.8 port 22 ssh2\n"):
            with self.subTest(
                content=content
            ), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                source = str(root / "auth.log")
                events = self.collect(root, [source], content)
                self.assertEqual(len(events), 1)
                self.assertEqual(
                    events[0]["summary"], "Authentication log audit completed"
                )
                self.assertEqual(events[0]["severity"], 0)
                self.assertEqual(events[0]["data"]["ssh_failed_threshold"], 2)

    def test_findings_remain_unchanged_beside_completed_event(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            events = self.collect(
                root,
                [str(root / "auth.log")],
                "Failed password for root from 192.0.2.8 port 22 ssh2\n" * 2
                + "sudo: user : authentication failure\n",
            )
            self.assertEqual(events[0]["data"], {"ip": "192.0.2.8", "count": 2})
            self.assertEqual(events[1]["summary"], "Sudo authentication failures: 1")
            self.assertEqual(events[2]["summary"], "Authentication log audit completed")

    def test_second_supported_log_is_used_when_first_is_missing(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "secure"
            source.write_text("", encoding="utf-8")
            events = self.collect(root, [str(root / "missing"), str(source)])
            self.assertEqual(events[0]["data"]["log_path"], str(source))

    def test_permission_errors_are_not_misclassified_as_missing_logs(self):
        with patch.object(log_parser.os, "stat", side_effect=PermissionError("denied")):
            with self.assertRaises(PermissionError):
                log_parser.find_auth_log()

    def test_unreadable_source_becomes_runner_failure(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            # A directory reproduces a read failure even when tests run as root.
            code = (
                f"import sys; sys.path.insert(0, {str(ROOT / 'python')!r}); "
                f"import log_parser; log_parser.AUTH_LOGS = [{str(root)!r}]; "
                "log_parser.main()"
            )
            events = scan_runner.run_check(
                "log_parser.py",
                [sys.executable, "-c", code, "--out", str(root / "out.ndjson")],
                ROOT,
                output_path=root / "out.ndjson",
            )
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["summary"], "Audit check failed: log_parser.py")
            self.assertEqual(events[0]["data"]["reason"], "nonzero_exit")

    def test_standalone_cli_rejects_nonpositive_threshold(self):
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "python/log_parser.py"),
                "--threshold",
                "0",
                "--out",
                "/unused",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("must be at least 1", result.stderr)


if __name__ == "__main__":
    unittest.main()
