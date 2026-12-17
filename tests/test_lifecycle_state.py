"""Lifecycle snapshots detect content, metadata, link and removal regressions."""

import importlib.util
import errno
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "packaging/lifecycle_state.py"
SPEC = importlib.util.spec_from_file_location("securewatch_lifecycle_state", TOOL)
lifecycle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lifecycle)


class LifecycleStateTests(unittest.TestCase):
    def test_preserves_existing_paths_and_allows_new_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "report.html").write_text("original")
            records = lifecycle.snapshot([root])
            self.assertEqual(records[str(root)]["kind"], "directory")
            self.assertEqual(records[str(root)]["uid"], os.getuid())
            (root / "new-report.html").write_text("new scan")
            lifecycle.verify(records)

    def test_content_changes_and_missing_files_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "baseline.json"
            path.write_text("original")
            records = lifecycle.snapshot([root])
            path.write_text("changed")
            with self.assertRaisesRegex(ValueError, "sha256"):
                lifecycle.verify(records)
            path.unlink()
            with self.assertRaisesRegex(ValueError, "baseline.json"):
                lifecycle.verify(records)

    def test_file_and_directory_permissions_are_checked(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "private.json"
            path.write_text("private")
            path.chmod(0o600)
            records = lifecycle.snapshot([root])
            path.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "mode"):
                lifecycle.verify(records)
            path.chmod(0o600)
            root.chmod(0o755)
            with self.assertRaisesRegex(ValueError, "mode"):
                lifecycle.verify(records)

    def test_extended_attributes_are_recorded_and_changes_do_not_expose_values(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "private.json"
            path.write_text("private")
            try:
                os.setxattr(path, "user.securewatch-test", b"sensitive-original-value")
            except OSError as error:
                if error.errno in (errno.ENOTSUP, errno.EOPNOTSUPP):
                    self.skipTest("fixture filesystem does not support user xattrs")
                raise
            records = lifecycle.snapshot([root])
            self.assertIn("user.securewatch-test", records[str(path)]["xattrs"])
            lifecycle.verify(records)
            os.setxattr(path, "user.securewatch-test", b"sensitive-changed-value")
            with self.assertRaisesRegex(ValueError, "xattrs") as failure:
                lifecycle.verify(records)
            self.assertNotIn("sensitive", str(failure.exception))
            os.removexattr(path, "user.securewatch-test")
            with self.assertRaisesRegex(ValueError, "xattrs"):
                lifecycle.verify(records)

    def test_ownership_mismatch_is_checked_without_privileged_chown(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            records = lifecycle.snapshot([root])
            records[str(root)]["uid"] += 1
            records[str(root)]["gid"] += 1
            with self.assertRaisesRegex(ValueError, "gid, uid"):
                lifecycle.verify(records)

    def test_symlinks_are_recorded_without_following_targets(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tracked = root / "tracked"
            tracked.mkdir()
            outside = root / "outside"
            outside.mkdir()
            (outside / "untracked").write_text("not part of snapshot")
            link = tracked / "link"
            link.symlink_to(outside, target_is_directory=True)
            records = lifecycle.snapshot([tracked])
            self.assertEqual(len(records), 2)
            link.unlink()
            link.symlink_to(root / "different")
            with self.assertRaisesRegex(ValueError, "target"):
                lifecycle.verify(records)

    def test_cli_manifest_is_private_and_detects_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tracked = root / "tracked"
            tracked.mkdir()
            path = tracked / "config"
            path.write_text("original")
            manifest = root / "manifest.json"
            command = [sys.executable, str(TOOL)]
            result = subprocess.run(
                command + ["snapshot", str(manifest), str(tracked)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(manifest.stat().st_mode & 0o777, 0o600)
            self.assertIn(str(path), json.loads(manifest.read_text()))
            path.write_text("changed")
            result = subprocess.run(
                command + ["verify", str(manifest)], capture_output=True, text=True
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("lifecycle preservation failed", result.stderr)
            self.assertNotIn("original", result.stderr)

    @unittest.skipUnless(shutil.which("dpkg"), "Debian version comparison needs dpkg")
    def test_generated_versions_sort_higher_for_stable_and_prerelease_packages(self):
        for base in ("0.5.0~rc.1", "0.5.0", "1.2.99", "1.0.0~beta.2"):
            with self.subTest(base=base):
                version = lifecycle.upgrade_version(base)
                debian = version.replace("-", "~", 1)
                result = subprocess.run(
                    ["dpkg", "--compare-versions", debian, "gt", base]
                )
                self.assertEqual(result.returncode, 0)

    def test_invalid_version_and_empty_manifest_are_rejected(self):
        with self.assertRaises(ValueError):
            lifecycle.upgrade_version("../unsafe")
        with self.assertRaises(ValueError):
            lifecycle.verify({})

    def test_package_helper_refuses_missing_disposable_authorization(self):
        env = dict(os.environ)
        env.pop("SECUREWATCH_DISPOSABLE_TEST", None)
        result = subprocess.run(
            ["bash", str(ROOT / "packaging/test-deb-lifecycle.sh"), "/unused"],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("Requires SECUREWATCH_DISPOSABLE_TEST=1", result.stderr)


if __name__ == "__main__":
    unittest.main()
