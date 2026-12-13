"""HTML artifacts are private and atomic, and failures reach the CLI caller."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

import report_generator  # noqa: E402

EVENTS = [{"category": "test", "severity": 2, "summary": "<unsafe>", "data": {}}]


class ReportGenerationTests(unittest.TestCase):
    def test_atomic_publish_uses_a_private_complete_temporary_file(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.html"
            output.write_text("previous report", encoding="utf-8")
            replace = os.replace

            def inspect_publish(temporary, destination):
                self.assertEqual(output.read_text(), "previous report")
                self.assertEqual(Path(temporary).stat().st_mode & 0o777, 0o600)
                self.assertIn("&lt;unsafe&gt;", Path(temporary).read_text())
                replace(temporary, destination)

            with patch.object(
                report_generator.os, "replace", side_effect=inspect_publish
            ):
                report_generator.render_html(EVENTS, output)
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            self.assertIn("&lt;unsafe&gt;", output.read_text())
            self.assertEqual(list(Path(directory).glob(".report.html.*")), [])

    def test_failed_write_or_publish_preserves_previous_report_and_cleans_temporary_file(
        self,
    ):
        for operation in ("fsync", "replace"):
            with self.subTest(
                operation=operation
            ), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "report.html"
                output.write_text("previous report", encoding="utf-8")
                with patch.object(
                    report_generator.os,
                    operation,
                    side_effect=OSError("simulated IO failure"),
                ):
                    with self.assertRaises(OSError):
                        report_generator.render_html(EVENTS, output)
                self.assertEqual(output.read_text(), "previous report")
                self.assertEqual(list(Path(directory).glob(".report.html.*")), [])

    def test_destination_links_do_not_overwrite_their_targets(self):
        for kind in ("symlink", "hardlink"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                target = Path(directory) / "unrelated.txt"
                target.write_text("keep this", encoding="utf-8")
                output = Path(directory) / "report.html"
                if kind == "symlink":
                    output.symlink_to(target)
                else:
                    os.link(target, output)
                report_generator.render_html(EVENTS, output)
                self.assertEqual(target.read_text(), "keep this")
                self.assertFalse(output.is_symlink())
                self.assertIn("SecureWatch Report", output.read_text())

    def test_historical_null_text_and_numeric_severity_are_normalized(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.html"
            report_generator.render_html(
                [
                    {
                        "ts": None,
                        "host": None,
                        "category": None,
                        "summary": None,
                        "severity": "2",
                    }
                ],
                output,
            )
            self.assertIn("medium", output.read_text())

    def test_invalid_events_do_not_overwrite_previous_report(self):
        for events in ({}, [None], [{"severity": True}], [{"summary": 123}]):
            with self.subTest(
                events=events
            ), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "report.html"
                output.write_text("previous report", encoding="utf-8")
                with self.assertRaises(ValueError):
                    report_generator.render_html(events, output)
                self.assertEqual(output.read_text(), "previous report")

    def test_renderer_cli_accepts_a_bare_output_filename(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "events.json"
            source.write_text(json.dumps(EVENTS), encoding="utf-8")
            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "python/report_generator.py"),
                    "--input",
                    str(source),
                    "--out",
                    "report.html",
                ],
                cwd=directory,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                (Path(directory) / "report.html").stat().st_mode & 0o777, 0o600
            )

    def test_public_report_cli_propagates_render_failure_and_keeps_json(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "events.json"
            source.write_text("not JSON", encoding="utf-8")
            config = root / "securewatch.conf"
            config.write_text(
                f'LOG_DIR="{root / "logs"}"\nREPORT_DIR="{root / "reports"}"\nSTATE_DIR="{root / "state"}"\n',
                encoding="utf-8",
            )
            output = root / "report.html"
            output.write_text("previous report", encoding="utf-8")
            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "bin/securewatch"),
                    "report",
                    "--input",
                    str(source),
                    "--output",
                    str(output),
                ],
                env={**os.environ, "SECUREWATCH_CONFIG": str(config)},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("securewatch report:", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertEqual(source.read_text(), "not JSON")
            self.assertEqual(output.read_text(), "previous report")


if __name__ == "__main__":
    unittest.main()
