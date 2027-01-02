"""Storage checks use a private anchor so no test needs host root access."""

import os
import tempfile
import unittest
from pathlib import Path

from python import scan_storage


class ScanStorageTests(unittest.TestCase):
    def prepare(self, anchor):
        scan_storage.prepare_storage(
            "/logs", "/reports", "/state", owner_uid=os.getuid(), anchor=anchor
        )

    def test_existing_lock_is_not_truncated(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "state"
            state.mkdir(mode=0o700)
            lock = state / "scan.lock"
            lock.write_text("existing lock contents", encoding="utf-8")
            lock.chmod(0o600)

            self.prepare(temporary)

            self.assertEqual(lock.read_text(encoding="utf-8"), "existing lock contents")
            self.assertEqual(lock.stat().st_uid, os.getuid())

    def test_planted_lock_symlink_cannot_change_target(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = root / "state"
            state.mkdir(mode=0o700)
            target = root / "target"
            target.write_text("keep this content", encoding="utf-8")
            target.chmod(0o600)
            before = target.stat()
            (state / "scan.lock").symlink_to(target)

            with self.assertRaises(OSError):
                self.prepare(temporary)

            self.assertEqual(target.read_text(encoding="utf-8"), "keep this content")
            after = target.stat()
            self.assertEqual(
                (after.st_uid, after.st_gid), (before.st_uid, before.st_gid)
            )
            self.assertEqual(after.st_mode, before.st_mode)

    def test_untrusted_directory_and_hardlinked_lock_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = root / "state"
            state.mkdir(mode=0o700)
            state.chmod(0o777)
            with self.assertRaises(scan_storage.UnsafeStorageError):
                self.prepare(temporary)

            state.chmod(0o700)
            target = root / "target"
            target.write_text("keep this content", encoding="utf-8")
            target.chmod(0o600)
            os.link(target, state / "scan.lock")
            with self.assertRaises(scan_storage.UnsafeStorageError):
                self.prepare(temporary)
            self.assertEqual(target.read_text(encoding="utf-8"), "keep this content")

    def test_symlinked_parent_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "real").mkdir(mode=0o700)
            (root / "state").symlink_to(root / "real", target_is_directory=True)
            with self.assertRaises(OSError):
                self.prepare(temporary)
