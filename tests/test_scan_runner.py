import importlib.util
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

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
    def test_unreapable_process_does_not_make_cleanup_wait_indefinitely(self):
        process = Mock(pid=123, returncode=None)
        process.wait.side_effect = subprocess.TimeoutExpired("fixture", 1)
        with patch.object(scan_runner.os, "killpg"):
            scan_runner._stop_process_group(process)
        self.assertEqual(process.wait.call_count, 2)
        self.assertTrue(
            all(call.kwargs["timeout"] == 1 for call in process.wait.call_args_list)
        )
        with patch.object(
            scan_runner, "_capture_check", return_value=("", "", None, "timeout")
        ):
            events = scan_runner.run_check("fixture.py", [], "/tmp")
        self.assertTrue(events[0]["data"]["termination_pending"])
        self.assertEqual(events[0]["data"]["reason"], "timeout")

    def assert_process_stopped(self, pid):
        deadline = time.monotonic() + 1
        while True:
            try:
                state = (
                    Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
                )
            except FileNotFoundError:
                state = None
            if state in (None, "Z") or time.monotonic() >= deadline:
                break
            time.sleep(0.01)
        self.assertIn(state, (None, "Z"), "descendant is still running")

    def run_fixture(self, source, root, **limits):
        return scan_runner.run_check(
            "fixture.py", [sys.executable, "-c", source], root, **limits
        )

    def test_timeout_preserves_complete_findings_and_reports_failed_coverage(self):
        from audit_coverage import coverage_status
        from report_io import validate_events

        with tempfile.TemporaryDirectory() as directory:
            started = time.monotonic()
            events = self.run_fixture(
                f"import time; print({json.dumps(finding())!r}, flush=True); time.sleep(60)",
                directory,
                timeout=0.5,
            )
            self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(events[0], finding())
        self.assertEqual(events[1]["data"]["reason"], "timeout")
        self.assertEqual(events[1]["data"]["timeout_seconds"], 0.5)
        self.assertEqual(coverage_status(events[1]), "failed")
        self.assertEqual(validate_events(events), events)

    def test_timeout_kills_term_resistant_leader_and_descendant(self):
        with tempfile.TemporaryDirectory() as directory:
            pid_file = Path(directory) / "child.pid"
            child_source = (
                "import os, signal, time; from pathlib import Path; "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                f"Path({str(pid_file)!r}).write_text(str(os.getpid())); time.sleep(60)"
            )
            source = (
                "import subprocess, sys, signal, time; "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                f"subprocess.Popen([sys.executable, '-c', {child_source!r}]); time.sleep(60)"
            )
            events = self.run_fixture(source, directory, timeout=1)
            self.assertEqual(events[-1]["data"]["reason"], "timeout")
            pid = int(pid_file.read_text())
            self.assert_process_stopped(pid)

    def test_normal_exit_stops_background_descendants_with_closed_pipes(self):
        with tempfile.TemporaryDirectory() as directory:
            pid_file = Path(directory) / "child.pid"
            child_source = (
                "import os, time; from pathlib import Path; "
                f"Path({str(pid_file)!r}).write_text(str(os.getpid())); time.sleep(60)"
            )
            source = (
                "import subprocess, sys, time; from pathlib import Path\n"
                f"subprocess.Popen([sys.executable, '-c', {child_source!r}], "
                "stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
                f"while not Path({str(pid_file)!r}).exists(): time.sleep(0.01)\n"
            )
            events = self.run_fixture(source, directory, timeout=3)
            self.assertEqual(events, [])
            self.assert_process_stopped(int(pid_file.read_text()))

    def test_exited_leader_cannot_leave_an_inherited_pipe_hanging(self):
        with tempfile.TemporaryDirectory() as directory:
            source = (
                "import subprocess, sys; "
                "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])"
            )
            started = time.monotonic()
            events = self.run_fixture(source, directory, timeout=0.5)
            self.assertLess(time.monotonic() - started, 5)
            self.assertEqual(events[-1]["data"]["reason"], "timeout")

    def test_closed_pipes_do_not_bypass_the_process_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            events = self.run_fixture(
                "import os, time; os.close(1); os.close(2); time.sleep(60)",
                directory,
                timeout=0.5,
            )
        self.assertEqual(events[-1]["data"]["reason"], "timeout")

    def test_stdout_and_stderr_floods_are_bounded_without_fabricated_json_errors(self):
        for channel in (1, 2):
            with self.subTest(
                channel=channel
            ), tempfile.TemporaryDirectory() as directory:
                source = (
                    "import os; "
                    f"os.write(1, {json.dumps(finding()).encode() + bytes([10])!r}); "
                    f"os.write({channel}, b'x' * 1000000)"
                )
                events = self.run_fixture(
                    source, directory, timeout=3, max_output_bytes=512
                )
                self.assertEqual(events[0], finding())
                self.assertEqual(events[1]["data"]["reason"], "output_limit_exceeded")
                self.assertEqual(len(events), 2)

    def test_combined_channel_budget_is_measured_in_bytes(self):
        # Each channel fits alone, but their combined UTF-8 byte count exceeds 512.
        source = "import os; os.write(1, 'é'.encode() * 150); os.write(2, b'x' * 300)"
        with tempfile.TemporaryDirectory() as directory:
            events = self.run_fixture(source, directory, max_output_bytes=512)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["data"]["reason"], "output_limit_exceeded")

    def test_output_file_budget_preserves_prefix_and_includes_captured_pipes(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "parser.ndjson"
            line = json.dumps(finding()).encode() + b"\n"
            for padding in (b"x" * 1000000, b""):
                with self.subTest(oversized_file=bool(padding)):
                    output.unlink(missing_ok=True)
                    source = (
                        "import os; from pathlib import Path; "
                        f"Path({str(output)!r}).write_bytes({line!r} + b'x' * {len(padding)}); "
                        f"os.write(2, b'x' * {0 if padding else 450})"
                    )
                    events = self.run_fixture(
                        source, directory, output_path=output, max_output_bytes=512
                    )
                    if padding:
                        self.assertEqual(events[0], finding())
                    self.assertEqual(
                        events[-1]["data"]["reason"], "output_limit_exceeded"
                    )

    def test_exact_output_budget_is_accepted(self):
        payload = json.dumps(finding())  # Successful output need not end in a newline.
        with tempfile.TemporaryDirectory() as directory:
            events = self.run_fixture(
                f"import os; os.write(1, {payload.encode()!r})",
                directory,
                max_output_bytes=len(payload.encode()),
            )
        self.assertEqual(events, [finding()])

    def test_limit_failures_do_not_prevent_later_checks_or_report_generation(self):
        from report_generator import render_html

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "modules").mkdir()
            (root / "python").mkdir()
            (root / "modules/slow.sh").write_text("sleep 60\n")
            (root / "modules/good.sh").write_text(
                "cat <<'EVENTS'\n" + json.dumps(finding()) + "\nEVENTS\n"
            )
            (root / "python/log_parser.py").write_text("")
            with patch.object(scan_runner, "MODULES", ("slow.sh", "good.sh")):
                events = scan_runner.collect_events(root, root, 5, check_timeout=0.5)
            self.assertEqual(events[0]["data"]["reason"], "timeout")
            self.assertEqual(events[1], finding())
            render_html(events, root / "report.html")
            self.assertIn(
                "Audit check failed: slow.sh", (root / "report.html").read_text()
            )

    def test_invalid_cli_limits_are_rejected_before_checks_start(self):
        for option in ("--check-timeout", "--max-output-bytes"):
            for value in ("0", "-1", "invalid", "9" * 100):
                with self.subTest(option=option, value=value), patch.object(
                    scan_runner, "collect_events"
                ) as collect, contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as failure:
                        scan_runner.main(
                            [
                                "--root",
                                "/tmp",
                                "--work-dir",
                                "/tmp",
                                "--output",
                                "/tmp/unused",
                                option,
                                value,
                            ]
                        )
                    self.assertEqual(failure.exception.code, 2)
                    collect.assert_not_called()

    def test_orchestrator_applies_configured_limits_and_preserves_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for folder in ("scripts", "config", "python", "modules"):
                (root / folder).mkdir()
            for name in (
                "scan_runner.py",
                "report_io.py",
                "report_generator.py",
                "audit_coverage.py",
            ):
                (root / "python" / name).write_text(
                    (ROOT / "python" / name).read_text()
                )
            (root / "python/coverage-rules.json").write_text(
                (ROOT / "frontend/src/coverage-rules.json").read_text()
            )
            script = root / "scripts/securewatch.sh"
            script.write_text((ROOT / "scripts/securewatch.sh").read_text())
            config = root / "config/securewatch.conf"
            config.write_text((ROOT / "config/securewatch.conf").read_text())
            for name in scan_runner.MODULES:
                (root / "modules" / name).write_text("exit 0\n")
            (root / "python/log_parser.py").write_text("")
            module = root / "modules/audit_users.sh"
            env = {
                **os.environ,
                "BASE_DIR": str(root),
                "SECUREWATCH_CONFIG": str(config),
                "SCAN_CHECK_TIMEOUT_SECONDS": "1",
                "SCAN_CHECK_MAX_OUTPUT_BYTES": "512",
            }
            for body, reason in (
                ("sleep 60\n", "timeout"),
                ("printf '%10000s' x\n", "output_limit_exceeded"),
            ):
                with self.subTest(reason=reason):
                    module.write_text(
                        "cat <<'EVENTS'\n" + json.dumps(finding()) + "\nEVENTS\n" + body
                    )
                    completed = subprocess.run(
                        ["bash", str(script), "--no-delivery"],
                        cwd=root,
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                    )
                    self.assertEqual(completed.returncode, 0, completed.stderr)
                    self.assertIn("Audit checks failed: 1", completed.stdout)
                    self.assertIn(
                        "Mail, webhook, and API delivery skipped", completed.stdout
                    )
                    latest = max(
                        (root / "data/logs").glob("events_*.json"),
                        key=lambda p: p.stat().st_mtime_ns,
                    )
                    events = json.loads(latest.read_text())
                    self.assertEqual(events[0], finding())
                    self.assertEqual(events[1]["data"]["reason"], reason)
                    self.assertEqual(events[1]["data"]["timeout_seconds"], 1)
                    self.assertEqual(events[1]["data"]["max_output_bytes"], 512)
                    self.assertEqual(latest.stat().st_mode & 0o777, 0o600)
            reports = list((root / "data/reports").glob("*.html"))
            self.assertEqual(len(reports), 2)
            self.assertTrue(
                all(path.stat().st_mode & 0o777 == 0o600 for path in reports)
            )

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
