"""Exercise delivery failures through the real scan and notification scripts."""

import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ScanDeliveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = root = Path(temporary.name)
        for directory in ("scripts", "config", "python", "bin"):
            (root / directory).mkdir()
        for destination, source in (
            ("scripts/securewatch.sh", "scripts/securewatch.sh"),
            ("scripts/notify.sh", "scripts/notify.sh"),
            ("python/audit_coverage.py", "python/audit_coverage.py"),
            ("python/coverage-rules.json", "frontend/src/coverage-rules.json"),
        ):
            (root / destination).write_text((ROOT / source).read_text(encoding="utf-8"))
        (root / "config/securewatch.conf").write_text(
            'LOG_DIR="$BASE_DIR/logs"\n'
            'REPORT_DIR="$BASE_DIR/reports"\n'
            'STATE_DIR="$BASE_DIR/state"\n'
            'SLACK_WEBHOOK_URL="https://hooks.example.invalid/private-token"\n'
            'MAIL_TIMEOUT_SECONDS="${MAIL_TIMEOUT_SECONDS:-15}"\n'
            "SSH_FAILED_THRESHOLD=5\n",
            encoding="utf-8",
        )
        (root / "python/scan_runner.py").write_text(
            "import os, sys\n"
            "from pathlib import Path\n"
            "Path(os.environ['DELIVERY_MODE_LOG']).write_text("
            "os.environ.get('SECUREWATCH_NO_DELIVERY', 'missing'))\n"
            "Path(sys.argv[sys.argv.index('--output') + 1]).write_text(os.environ['SCAN_EVENTS'])\n",
            encoding="utf-8",
        )
        (root / "python/report_generator.py").write_text(
            "import os, sys\n"
            "from pathlib import Path\n"
            "if os.environ['RENDERER_FAILURE'] == '1':\n"
            "    print('simulated render failure', file=sys.stderr)\n"
            "    raise SystemExit(23)\n"
            "Path(sys.argv[sys.argv.index('--out') + 1]).write_text('report')\n",
            encoding="utf-8",
        )
        for name, body in {
            "mail": 'cat >/dev/null\nprintf "mail\\n" >> "$CALLS_LOG"\n'
            'echo "sensitive-mail-diagnostic" >&2\nexit "$MAIL_EXIT"\n',
            "jq": 'echo "sensitive-payload-diagnostic" >&2\n'
            'printf \'%s\\n\' \'{"text":"test"}\'\nexit "$PAYLOAD_EXIT"\n',
            "curl": 'echo "sensitive-http-diagnostic" >&2\necho "sensitive-http-response"\n'
            'case "${@: -1}" in\n'
            '  *hooks.example.invalid*) printf "webhook\\n" >> "$CALLS_LOG"; exit "$WEBHOOK_EXIT" ;;\n'
            '  *) printf "api\\n" >> "$CALLS_LOG"; '
            'printf "%s\\n" "$@" > "$API_ARGS_LOG"; '
            'cat > "$API_HEADER_LOG"; '
            'printf "%s\\n" "${WEBAPI_API_KEY-unset}" > "$API_ENV_LOG"; '
            'exit "$API_EXIT" ;;\n'
            "esac\n",
        }.items():
            path = root / "bin" / name
            path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8")
            path.chmod(0o755)
        events = [
            {
                "category": "test",
                "severity": 3,
                "summary": "simulated critical finding",
            },
            {
                "category": "ssh",
                "severity": 2,
                "summary": "OpenSSH context inspection exceeded its time budget",
            },
            {
                "category": "accounts",
                "severity": 2,
                "summary": "Account database contains invalid entries",
            },
            {
                "category": "auth",
                "severity": 1,
                "summary": "Authentication log audit unavailable",
            },
        ]
        self.env = {
            **os.environ,
            "BASE_DIR": str(root),
            "SECUREWATCH_CONFIG": str(root / "config/securewatch.conf"),
            "CALLS_LOG": str(root / "calls.log"),
            "API_ARGS_LOG": str(root / "api-args.log"),
            "API_HEADER_LOG": str(root / "api-header.log"),
            "API_ENV_LOG": str(root / "api-env.log"),
            "DELIVERY_MODE_LOG": str(root / "delivery-mode.log"),
            "RENDERER_FAILURE": "0",
            "MAIL_EXIT": "0",
            "WEBHOOK_EXIT": "0",
            "API_EXIT": "0",
            "PAYLOAD_EXIT": "0",
            "WEBAPI_INGEST_URL": "https://api.example.invalid/private-ingest",
            "WEBAPI_API_KEY": "a" * 64,
            "PATH": f"{root / 'bin'}:{os.environ['PATH']}",
            "SCAN_EVENTS": json.dumps(events),
        }
        # Check that a configured, unexported webhook reaches notify.sh.
        self.env.pop("SLACK_WEBHOOK_URL", None)
        self.env.pop("MAIL_TIMEOUT_SECONDS", None)

    def run_scan(self, *arguments, **overrides):
        result = subprocess.run(
            ["bash", str(self.root / "scripts/securewatch.sh"), *arguments],
            cwd=self.root,
            env={**self.env, **overrides},
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        output = result.stdout + result.stderr
        for secret in ("private-token", "private-ingest", "a" * 64, "sensitive-"):
            self.assertNotIn(secret, output)
        return result

    def calls(self):
        path = self.root / "calls.log"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def isolated_command_path(self):
        # Exclude host delivery commands; only these utilities and our stubs remain.
        for command in (
            "bash",
            "python3",
            "dirname",
            "mkdir",
            "flock",
            "chown",
            "date",
            "mktemp",
            "cat",
            "sleep",
        ):
            target = shutil.which(command)
            self.assertIsNotNone(target)
            (self.root / "bin" / command).symlink_to(target)
        return str(self.root / "bin")

    def assert_reports(self, count=1, html_count=None):
        events = list((self.root / "logs").glob("events_*.json"))
        self.assertEqual(len(events), count)
        for path in events:
            self.assertEqual(
                json.loads(path.read_text()), json.loads(self.env["SCAN_EVENTS"])
            )
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(
            len(list((self.root / "reports").glob("report_*.html"))),
            count if html_count is None else html_count,
        )

    def test_successful_delivery_preserves_reports_and_coverage(self):
        result = self.run_scan()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), ["mail", "webhook", "api"])
        self.assertIn("SecureWatch run complete.", result.stdout)
        self.assertIn("Critical findings: 1", result.stdout)
        for message in (
            "Audit checks failed: 1",
            "Partial audit coverage: 1",
            "Unavailable audit checks: 1",
        ):
            self.assertIn(message, result.stdout)
        self.assertEqual((self.root / "delivery-mode.log").read_text(), "0")
        self.assert_reports()

    def test_no_delivery_skips_even_failing_or_incomplete_channels(self):
        result = self.run_scan(
            "--no-delivery",
            MAIL_EXIT="1",
            WEBHOOK_EXIT="28",
            API_EXIT="22",
            WEBAPI_API_KEY="",
            MAIL_TIMEOUT_SECONDS="invalid",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), [])
        self.assertIn("Mail, webhook, and API delivery skipped", result.stdout)
        self.assertEqual((self.root / "delivery-mode.log").read_text(), "1")
        self.assert_reports()

    def test_each_failed_channel_is_reported_and_other_channels_are_attempted(self):
        for variable, diagnostic in (
            ("MAIL_EXIT", "Local mail delivery failed"),
            ("WEBHOOK_EXIT", "Slack webhook delivery failed"),
            ("API_EXIT", "API ingestion request failed"),
        ):
            with self.subTest(channel=variable):
                (self.root / "calls.log").unlink(missing_ok=True)
                result = self.run_scan(**{variable: "28"})
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(self.calls(), ["mail", "webhook", "api"])
                self.assertIn(diagnostic, result.stderr)
                self.assertIn("exit 28", result.stderr)
                self.assertIn("delivery errors", result.stderr)
                self.assertNotIn("SecureWatch run complete.", result.stdout)
        self.assert_reports(count=3)
        # A subsequent run succeeds, proving the failed runs released the lock.
        self.assertEqual(self.run_scan().returncode, 0)
        self.assert_reports(count=4)

    def test_mail_timeout_stops_children_keeps_reports_and_continues_delivery(self):
        config = self.root / "config/securewatch.conf"
        config.write_text(
            config.read_text().replace(
                "MAIL_TIMEOUT_SECONDS:-15", "MAIL_TIMEOUT_SECONDS:-1"
            )
        )
        mail = self.root / "bin/mail"
        original = mail.read_text()
        pid_file = self.root / "mail-child.pid"

        def cleanup_child():
            if pid_file.exists():
                try:
                    os.kill(int(pid_file.read_text()), signal.SIGKILL)
                except ProcessLookupError:
                    pass

        self.addCleanup(cleanup_child)
        for resist_term, expected_status in ((False, 124), (True, 137)):
            with self.subTest(resist_term=resist_term):
                (self.root / "calls.log").unlink(missing_ok=True)
                pid_file.unlink(missing_ok=True)
                mail.write_text(
                    "#!/usr/bin/env bash\n"
                    + ("trap '' TERM\n" if resist_term else "")
                    + 'cat >/dev/null\nprintf "mail\\n" >> "$CALLS_LOG"\n'
                    + 'sleep 60 &\nprintf "%s\\n" "$!" > "$MAIL_CHILD_PID"\nwait\n'
                )
                started = time.monotonic()
                result = self.run_scan(MAIL_CHILD_PID=str(pid_file))
                self.assertLess(time.monotonic() - started, 7)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(self.calls(), ["mail", "webhook", "api"])
                self.assertIn(f"exit {expected_status}", result.stderr)
                if not resist_term:
                    self.assertIn(
                        "Local mail delivery timed out after 1s", result.stderr
                    )
                self.assertNotIn("SecureWatch run complete.", result.stdout)
                self.assertNotIn("Killed", result.stderr)
                pid = int(pid_file.read_text())
                deadline = time.monotonic() + 1
                while True:
                    try:
                        state = (
                            Path(f"/proc/{pid}/stat")
                            .read_text()
                            .rsplit(")", 1)[1]
                            .split()[0]
                        )
                    except FileNotFoundError:
                        state = None
                    if state in (None, "Z") or time.monotonic() >= deadline:
                        break
                    time.sleep(0.01)
                self.assertIn(state, (None, "Z"), "mail child is still running")
                pid_file.unlink()
        self.assert_reports(count=2)
        mail.write_text(original)
        self.assertEqual(self.run_scan().returncode, 0)
        self.assert_reports(count=3)

    def test_invalid_mail_timeout_does_not_block_other_channels(self):
        marker = self.root / "unexpected-evaluation"
        values = ("0", "-1", "301", "1.5", "invalid", "9" * 100, f"1+$(touch {marker})")
        for value in values:
            with self.subTest(value=value):
                (self.root / "calls.log").unlink(missing_ok=True)
                result = self.run_scan(MAIL_TIMEOUT_SECONDS=value)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("MAIL_TIMEOUT_SECONDS from 1 to 300", result.stderr)
                self.assertEqual(self.calls(), ["webhook", "api"])
        self.assertFalse(marker.exists())
        self.assert_reports(count=len(values))

    def test_missing_timeout_refuses_unbounded_mail_and_continues_delivery(self):
        result = self.run_scan(PATH=self.isolated_command_path())
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Local mail delivery requires GNU timeout", result.stderr)
        self.assertEqual(self.calls(), ["webhook", "api"])
        self.assert_reports()

    def install_non_gnu_timeout(self, name="timeout"):
        timeout = self.root / "bin" / name
        timeout.write_text(
            "#!/usr/bin/env bash\n"
            'if [[ "${1:-}" == --version ]]; then\n'
            '  printf "timeout (uutils coreutils) 0.10.0\\n"\n  exit 0\nfi\n'
            'printf "unsafe timeout invoked\\n" > "$UNSAFE_TIMEOUT_LOG"\nexit 137\n'
        )
        timeout.chmod(0o755)

    def test_non_gnu_timeout_is_rejected_without_starting_mail(self):
        path = self.isolated_command_path()
        self.install_non_gnu_timeout()
        marker = self.root / "unsafe-timeout.log"
        result = self.run_scan(PATH=path, UNSAFE_TIMEOUT_LOG=str(marker))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Local mail delivery requires GNU timeout", result.stderr)
        self.assertEqual(self.calls(), ["webhook", "api"])
        self.assertFalse(marker.exists())
        self.assert_reports()

    def test_gnu_timeout_is_selected_with_either_command_name(self):
        gnu_timeout = None
        for candidate in ("gnutimeout", "timeout"):
            command = shutil.which(candidate)
            if command:
                version = subprocess.run(
                    [command, "--version"], capture_output=True, text=True, timeout=5
                )
                if (
                    version.returncode == 0
                    and "(GNU coreutils)" in version.stdout.splitlines()[0]
                ):
                    gnu_timeout = command
                    break
        self.assertIsNotNone(
            gnu_timeout, "GNU timeout is required for real mail deadline tests"
        )
        path = self.isolated_command_path()
        marker = self.root / "unsafe-timeout.log"
        for chosen, rejected in (("gnutimeout", "timeout"), ("timeout", "gnutimeout")):
            with self.subTest(chosen=chosen):
                for command in (chosen, rejected):
                    (self.root / "bin" / command).unlink(missing_ok=True)
                (self.root / "calls.log").unlink(missing_ok=True)
                (self.root / "bin" / chosen).symlink_to(gnu_timeout)
                self.install_non_gnu_timeout(rejected)
                result = self.run_scan(PATH=path, UNSAFE_TIMEOUT_LOG=str(marker))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.calls(), ["mail", "webhook", "api"])
                self.assertFalse(marker.exists())
        self.assert_reports(count=2)

    def test_absent_mail_is_optional_even_with_invalid_timeout_configuration(self):
        (self.root / "bin/mail").unlink()
        result = self.run_scan(
            PATH=self.isolated_command_path(), MAIL_TIMEOUT_SECONDS="invalid"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), ["webhook", "api"])
        self.assert_reports()

    def test_combined_render_and_delivery_failures_keep_json_and_try_all_channels(self):
        result = self.run_scan(
            RENDERER_FAILURE="1", MAIL_EXIT="1", WEBHOOK_EXIT="22", API_EXIT="28"
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.calls(), ["mail", "webhook", "api"])
        for message in (
            "HTML report errors",
            "delivery errors",
            "Local mail delivery failed",
            "Slack webhook delivery failed",
            "API ingestion request failed",
        ):
            self.assertIn(message, result.stderr)
        self.assertNotIn("SecureWatch run complete.", result.stdout)
        self.assert_reports(html_count=0)

    def test_renderer_failure_preserves_delivery_suppression(self):
        result = self.run_scan("--no-delivery", RENDERER_FAILURE="1")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("HTML report generation failed", result.stderr)
        self.assertIn("JSON scan retained at", result.stderr)
        self.assertNotIn("delivery errors", result.stderr)
        self.assertEqual(self.calls(), [])
        self.assert_reports(html_count=0)

    def test_payload_failure_still_allows_api_ingestion(self):
        result = self.run_scan(PAYLOAD_EXIT="2")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Slack webhook payload generation failed", result.stderr)
        self.assertEqual(self.calls(), ["mail", "api"])
        self.assert_reports()

    def test_partial_api_configuration_fails_without_an_api_request(self):
        for missing in ("WEBAPI_INGEST_URL", "WEBAPI_API_KEY"):
            with self.subTest(missing=missing):
                (self.root / "calls.log").unlink(missing_ok=True)
                result = self.run_scan(**{missing: ""})
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(
                    "requires both WEBAPI_INGEST_URL and WEBAPI_API_KEY", result.stderr
                )
                self.assertEqual(self.calls(), ["mail", "webhook"])
        self.assert_reports(count=2)

    def test_api_key_uses_stdin_header_without_argv_or_environment_exposure(self):
        secret = 'space $quote" backslash\\ colon: percent%'
        result = self.run_scan(WEBAPI_API_KEY=secret)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), ["mail", "webhook", "api"])
        self.assertEqual(
            (self.root / "api-header.log").read_text(encoding="utf-8"),
            f"X-API-Key: {secret}\n",
        )
        self.assertNotIn(
            secret, (self.root / "api-args.log").read_text(encoding="utf-8")
        )
        self.assertEqual(
            (self.root / "api-env.log").read_text(encoding="utf-8"), "unset\n"
        )

    def test_api_key_rejects_newline_without_skipping_other_channels(self):
        for secret in ("safe\nX-Extra: injected", "safe\rX-Extra: injected"):
            with self.subTest(secret=repr(secret)):
                (self.root / "calls.log").unlink(missing_ok=True)
                result = self.run_scan(WEBAPI_API_KEY=secret)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(self.calls(), ["mail", "webhook"])
                self.assertIn("invalid header character", result.stderr)
        self.assert_reports(count=2)

    def test_absent_api_configuration_is_optional(self):
        result = self.run_scan(WEBAPI_INGEST_URL="", WEBAPI_API_KEY="")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), ["mail", "webhook"])
        self.assert_reports()

    def test_low_severity_findings_do_not_send_alerts(self):
        events = json.loads(self.env["SCAN_EVENTS"])
        events[0]["severity"] = 2
        self.env["SCAN_EVENTS"] = json.dumps(events)
        result = self.run_scan(
            MAIL_EXIT="1", WEBHOOK_EXIT="28", MAIL_TIMEOUT_SECONDS="invalid"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), ["api"])
        self.assert_reports()


if __name__ == "__main__":
    unittest.main()
