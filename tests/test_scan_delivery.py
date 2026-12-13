"""Check that local-report scans keep reports without dispatching alerts or ingestion."""

import os
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ScanDeliveryTests(unittest.TestCase):
    def test_no_delivery_keeps_reports_and_skips_notification_and_ingestion(self):
        self.exercise_delivery(renderer_failure=False)

    def test_renderer_failure_keeps_json_and_preserves_delivery_controls(self):
        self.exercise_delivery(renderer_failure=True)

    def exercise_delivery(self, renderer_failure):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            for directory in ("scripts", "config", "python", "bin"):
                (root / directory).mkdir()
            for name, source in (
                ("audit_coverage.py", ROOT / "python/audit_coverage.py"),
                ("coverage-rules.json", ROOT / "frontend/src/coverage-rules.json"),
            ):
                (root / "python" / name).write_text(source.read_text(encoding="utf-8"))

            script = root / "scripts" / "securewatch.sh"
            script.write_text(
                (ROOT / "scripts" / "securewatch.sh").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (root / "config" / "securewatch.conf").write_text(
                'LOG_DIR="$BASE_DIR/logs"\n'
                'REPORT_DIR="$BASE_DIR/reports"\n'
                'STATE_DIR="$BASE_DIR/state"\n'
                "SSH_FAILED_THRESHOLD=5\n",
                encoding="utf-8",
            )
            (root / "python" / "scan_runner.py").write_text(
                "import json, os, sys\n"
                "from pathlib import Path\n"
                "Path(os.environ['DELIVERY_MODE_LOG']).write_text("
                "os.environ.get('SECUREWATCH_NO_DELIVERY', 'missing'))\n"
                "output = Path(sys.argv[sys.argv.index('--output') + 1])\n"
                "output.write_text(os.environ['SCAN_EVENTS'])\n",
                encoding="utf-8",
            )
            (root / "python" / "report_generator.py").write_text(
                "import os, sys\n"
                "from pathlib import Path\n"
                "if os.environ['RENDERER_FAILURE'] == '1':\n"
                "    print('simulated render failure', file=sys.stderr)\n"
                "    raise SystemExit(23)\n"
                "Path(sys.argv[sys.argv.index('--out') + 1]).write_text('report')\n",
                encoding="utf-8",
            )
            (root / "scripts" / "notify.sh").write_text(
                '#!/bin/bash\nprintf "called\\n" >> "$NOTIFY_LOG"\n',
                encoding="utf-8",
            )
            (root / "bin" / "curl").write_text(
                '#!/bin/bash\nprintf "called\\n" >> "$CURL_LOG"\n',
                encoding="utf-8",
            )
            (root / "bin" / "curl").chmod(0o755)

            notify_log = root / "notify.log"
            curl_log = root / "curl.log"
            delivery_mode_log = root / "delivery-mode.log"
            env = {
                **os.environ,
                "BASE_DIR": str(root),
                "NOTIFY_LOG": str(notify_log),
                "CURL_LOG": str(curl_log),
                "DELIVERY_MODE_LOG": str(delivery_mode_log),
                "RENDERER_FAILURE": "1" if renderer_failure else "0",
                "WEBAPI_INGEST_URL": "https://api.example.invalid/ingest",
                "WEBAPI_API_KEY": "a" * 64,
                "PATH": f"{root / 'bin'}:{os.environ['PATH']}",
                "SCAN_EVENTS": json.dumps(
                    [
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
                ),
            }

            local = subprocess.run(
                ["bash", str(script), "--no-delivery"],
                cwd=root,
                env=env,
                capture_output=True,
                check=False,
                text=True,
            )
            self.assertEqual(
                local.returncode, 1 if renderer_failure else 0, local.stderr
            )
            self.assertIn("Critical findings: 1", local.stdout)
            self.assertIn("Mail, webhook, and API delivery skipped", local.stdout)
            self.assertIn("Audit checks failed: 1", local.stdout)
            self.assertIn("Partial audit coverage: 1", local.stdout)
            self.assertIn("Unavailable audit checks: 1", local.stdout)
            self.assertEqual(len(list((root / "logs").glob("events_*.json"))), 1)
            self.assertEqual(
                len(list((root / "reports").glob("report_*.html"))),
                0 if renderer_failure else 1,
            )
            self.assertFalse(notify_log.exists())
            self.assertFalse(curl_log.exists())
            self.assertEqual(delivery_mode_log.read_text(encoding="utf-8"), "1")
            if renderer_failure:
                self.assertIn("HTML report generation failed", local.stderr)
                self.assertIn("JSON scan retained at", local.stderr)
                self.assertNotIn("SecureWatch run complete.", local.stdout)

            normal = subprocess.run(
                ["bash", str(script)],
                cwd=root,
                env=env,
                capture_output=True,
                check=False,
                text=True,
            )
            self.assertEqual(
                normal.returncode, 1 if renderer_failure else 0, normal.stderr
            )
            self.assertEqual(notify_log.read_text(encoding="utf-8"), "called\n")
            self.assertEqual(curl_log.read_text(encoding="utf-8"), "called\n")
            self.assertEqual(delivery_mode_log.read_text(encoding="utf-8"), "0")
            self.assertEqual(len(list((root / "logs").glob("events_*.json"))), 2)


if __name__ == "__main__":
    unittest.main()
