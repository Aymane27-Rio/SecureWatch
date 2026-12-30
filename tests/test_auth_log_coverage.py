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
        with patch.object(log_parser, "AUTH_LOGS", sources), patch.object(
            log_parser.shutil, "which", return_value=None
        ):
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
            self.assertEqual(events[0]["data"]["reason"], "no_supported_auth_log")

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

    def test_journal_fallback_reports_findings_and_completion(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            output = root / "auth.ndjson"
            entries = [
                {
                    "SYSLOG_IDENTIFIER": "sshd",
                    "MESSAGE": "Failed password for root from 192.0.2.8 port 22 ssh2",
                },
                {
                    "SYSLOG_IDENTIFIER": "sshd-session",
                    "MESSAGE": "Failed password for root from 192.0.2.8 port 22 ssh2",
                },
                {
                    "SYSLOG_IDENTIFIER": "sudo",
                    "MESSAGE": "user : authentication failure",
                },
            ]
            with patch.object(
                log_parser, "AUTH_LOGS", [str(root / "missing")]
            ), patch.object(
                log_parser.shutil, "which", return_value="/usr/bin/journalctl"
            ), patch.object(
                log_parser,
                "journal_query",
                side_effect=[
                    json.dumps({"MESSAGE": "system up"}),
                    "\n".join(map(json.dumps, entries)),
                ],
            ) as query:
                log_parser.main(["--threshold", "2", "--out", str(output)])
            events = [json.loads(line) for line in output.read_text().splitlines()]
            self.assertEqual(validate_events(events), events)
            self.assertEqual(events[0]["data"], {"ip": "192.0.2.8", "count": 2})
            self.assertEqual(events[1]["summary"], "Sudo authentication failures: 1")
            self.assertEqual(
                events[2]["summary"], "Authentication journal audit completed"
            )
            self.assertEqual(events[2]["data"]["entries_checked"], 3)
            self.assertIn("--reverse", query.call_args_list[1].args[0])
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)

    def test_missing_journal_is_unavailable_and_entry_limit_is_partial(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            with patch.object(
                log_parser, "AUTH_LOGS", [str(root / "missing")]
            ), patch.object(
                log_parser.shutil, "which", return_value="/usr/bin/journalctl"
            ), patch.object(
                log_parser, "journal_query", return_value=""
            ):
                events = log_parser.collect_auth_events(2)
            self.assertEqual(
                events[0]["summary"], "Authentication log audit unavailable"
            )
            self.assertEqual(events[0]["data"]["reason"], "no_journal_entries")

            entry = json.dumps(
                {
                    "SYSLOG_IDENTIFIER": "sshd",
                    "MESSAGE": "Failed password for root from 192.0.2.8 port 22 ssh2",
                }
            )
            with patch.object(
                log_parser, "AUTH_LOGS", [str(root / "missing")]
            ), patch.object(
                log_parser.shutil, "which", return_value="/usr/bin/journalctl"
            ), patch.object(
                log_parser, "JOURNAL_ENTRY_LIMIT", 2
            ), patch.object(
                log_parser,
                "journal_query",
                side_effect=["system up", "\n".join([entry] * 3)],
            ):
                events = log_parser.collect_auth_events(2)
            self.assertEqual(events[0]["data"]["count"], 2)
            self.assertEqual(
                events[1]["summary"], "Authentication journal audit partial"
            )
            self.assertEqual(events[1]["data"]["entries_checked"], 2)

    def test_journal_failures_do_not_expose_command_output(self):
        for exit_code, reason in (
            (1, None),
            (-15, "output_limit_exceeded"),
            (-15, "timeout"),
        ):
            with self.subTest(reason=reason), patch.object(
                log_parser,
                "_capture_check",
                return_value=(
                    "private message",
                    "private diagnostic",
                    exit_code,
                    reason,
                ),
            ):
                with self.assertRaisesRegex(
                    RuntimeError, "journal query failed"
                ) as error:
                    log_parser.journal_query(["--lines=1"])
                self.assertNotIn("private", str(error.exception))

    def test_output_replaces_link_without_writing_through_it(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            target = root / "existing.txt"
            target.write_text("keep this data", encoding="utf-8")
            output = root / "auth.ndjson"
            output.symlink_to(target)
            with patch.object(
                log_parser, "AUTH_LOGS", [str(root / "missing")]
            ), patch.object(log_parser.shutil, "which", return_value=None):
                log_parser.main(["--out", str(output)])
            self.assertEqual(target.read_text(), "keep this data")
            self.assertFalse(output.is_symlink())
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)

    def test_failed_publication_preserves_old_output_and_removes_temporary(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            output = root / "auth.ndjson"
            output.write_text("old data", encoding="utf-8")
            with patch.object(
                log_parser, "AUTH_LOGS", [str(root / "missing")]
            ), patch.object(
                log_parser.shutil, "which", return_value=None
            ), patch.object(
                log_parser.os, "replace", side_effect=OSError("denied")
            ):
                with self.assertRaises(OSError):
                    log_parser.main(["--out", str(output)])
            self.assertEqual(output.read_text(), "old data")
            self.assertEqual(
                sorted(path.name for path in root.iterdir()), ["auth.ndjson"]
            )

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
