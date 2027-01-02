"""Exporter health regressions without a running Prometheus service."""

import importlib.util
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
EXPORTER_PATH = ROOT / "python/exporters/securewatch_exporter.py"


class FakeValue:
    def __init__(self):
        self.value = 0

    def set(self, value):
        self.value = value

    def get(self):
        return self.value


class FakeGauge:
    def __init__(self, *args):
        self._value = FakeValue()
        self.children = {}

    def set(self, value):
        self._value.set(value)

    def labels(self, **labels):
        key = tuple(sorted(labels.items()))
        return self.children.setdefault(key, FakeGauge())


def load_exporter():
    fake_client = types.SimpleNamespace(
        Gauge=FakeGauge, start_http_server=lambda _: None
    )
    spec = importlib.util.spec_from_file_location("health_test_exporter", EXPORTER_PATH)
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, {"prometheus_client": fake_client}):
        spec.loader.exec_module(module)
    return module


class ExporterHealthTests(unittest.TestCase):
    def test_empty_valid_report_is_distinct_from_missing_or_corrupt_report(self):
        exporter = load_exporter()
        with tempfile.TemporaryDirectory() as temporary:
            logs = Path(temporary) / "logs"
            logs.mkdir(mode=0o700)
            exporter.LOG_DIR = str(logs)

            exporter.tick()
            self.assertEqual(exporter.g_readable._value.get(), 0)
            self.assertEqual(exporter.g_timestamp._value.get(), 0)

            report = logs / "events_20270101_000000.json"
            report.write_text("[]\n", encoding="utf-8")
            report.chmod(0o600)
            exporter.tick()
            self.assertEqual(exporter.g_total._value.get(), 0)
            self.assertEqual(exporter.g_readable._value.get(), 1)
            self.assertEqual(exporter.g_timestamp._value.get(), report.stat().st_mtime)

            report.write_text("{invalid", encoding="utf-8")
            exporter.tick()
            self.assertEqual(exporter.g_readable._value.get(), 0)
            self.assertEqual(exporter.g_timestamp._value.get(), 0)

            report.unlink()
            exporter.tick()
            self.assertEqual(exporter.g_readable._value.get(), 0)

    def test_newest_symlink_and_unreadable_file_do_not_hide_behind_older_report(self):
        exporter = load_exporter()
        with tempfile.TemporaryDirectory() as temporary:
            logs = Path(temporary) / "logs"
            logs.mkdir(mode=0o700)
            exporter.LOG_DIR = str(logs)
            old = logs / "events_20270101_000000.json"
            old.write_text(json.dumps([{"severity": 2, "category": "auth"}]))
            exporter.tick()
            self.assertEqual(exporter.g_readable._value.get(), 1)

            latest = logs / "events_20270102_000000.json"
            latest.symlink_to(old)
            exporter.tick()
            self.assertEqual(exporter.g_readable._value.get(), 0)
            latest.unlink()

            latest.write_text("[]", encoding="utf-8")
            with patch.object(exporter, "read_report", side_effect=PermissionError):
                exporter.tick()
            self.assertEqual(exporter.g_readable._value.get(), 0)
            self.assertEqual(exporter.g_total._value.get(), 0)


if __name__ == "__main__":
    unittest.main()
