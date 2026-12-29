"""Keep release reruns from creating duplicate or mismatched drafts."""

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "packaging/create-draft-release.sh"


@unittest.skipUnless(shutil.which("jq"), "jq is needed to inspect release drafts")
class ReleaseDraftTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        gh = self.bin_dir / "gh"
        gh.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = api ]; then cat "$FAKE_RELEASES"; exit; fi\n'
            'printf "%s\\n" "$*" >> "$FAKE_CALLS"\n',
            encoding="utf-8",
        )
        gh.chmod(0o755)
        self.notes = self.root / "notes.md"
        self.notes.write_text("Release notes\n", encoding="utf-8")
        self.package_dir = self.root / "packages"
        self.package_dir.mkdir()
        self.assets = [
            self.package_dir / "securewatch_0.5.0.rc.6_all.deb",
            self.package_dir / "securewatch-0.5.0-0.rc.6.noarch.rpm",
            self.package_dir / "SHA256SUMS",
        ]
        for asset in self.assets:
            asset.write_bytes(asset.name.encode())
        self.releases = self.root / "releases.json"
        self.calls = self.root / "calls.txt"

    def run_script(self, releases):
        self.releases.write_text(json.dumps(releases), encoding="utf-8")
        env = os.environ.copy()
        env.update(
            GH_REPO="Aymane27-Rio/SecureWatch",
            FAKE_RELEASES=str(self.releases),
            FAKE_CALLS=str(self.calls),
            PATH=f"{self.bin_dir}:{env['PATH']}",
        )
        return subprocess.run(
            [
                "bash",
                str(SCRIPT),
                "v0.5.0-rc.6",
                str(self.notes),
                str(self.package_dir),
            ],
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )

    def draft(self, release_id=42, assets=None):
        if assets is None:
            assets = [
                {
                    "name": path.name,
                    "digest": "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(),
                }
                for path in self.assets
            ]
        return {
            "id": release_id,
            "name": "SecureWatch 0.5.0-rc.6",
            "draft": True,
            "tag_name": f"untagged-{release_id}",
            "assets": assets,
        }

    def test_creates_first_draft(self):
        result = self.run_script([])
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls.read_text(encoding="utf-8")
        self.assertIn("release create v0.5.0-rc.6", calls)
        self.assertIn("--draft", calls)
        self.assertIn("--prerelease", calls)

    def test_rerun_reuses_matching_draft(self):
        result = self.run_script([self.draft()])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("skipping creation", result.stdout)
        self.assertFalse(self.calls.exists())

    def test_rerun_rejects_partial_or_duplicate_drafts(self):
        for releases in ([self.draft(assets=[])], [self.draft(), self.draft(43)]):
            with self.subTest(releases=len(releases)):
                result = self.run_script(releases)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.calls.exists())


if __name__ == "__main__":
    unittest.main()
