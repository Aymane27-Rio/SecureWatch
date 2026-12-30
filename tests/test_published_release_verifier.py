"""Guard the public release checks against tampered or missing artifacts."""

import contextlib
import hashlib
import importlib.util
import io
import json
import unittest
from pathlib import Path
from unittest.mock import patch

MODULE_PATH = (
    Path(__file__).resolve().parents[1] / "packaging/verify_published_release.py"
)
SPEC = importlib.util.spec_from_file_location("verify_published_release", MODULE_PATH)
verifier = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verifier)


class PublicResponse(io.BytesIO):
    def __init__(self, content, headers=None):
        super().__init__(content)
        self.headers = headers or {}


class PublishedReleaseVerifierTests(unittest.TestCase):
    def test_manifest_rejects_duplicate_or_unexpected_package_names(self):
        digest = "a" * 64
        with self.assertRaises(verifier.VerificationError):
            verifier.parse_sums(
                (
                    f"{digest}  securewatch_0.5.0_all.deb\n"
                    f"{digest}  securewatch_0.5.0_all.deb\n"
                ).encode()
            )
        with self.assertRaises(verifier.VerificationError):
            verifier.parse_sums(
                (
                    f"{digest}  ../securewatch_0.5.0_all.deb\n"
                    f"{digest}  securewatch-0.5.0-1.noarch.rpm\n"
                ).encode()
            )

    def test_release_rejects_package_changed_after_checksums_were_recorded(self):
        deb_name = "securewatch_0.5.0.rc.5_all.deb"
        rpm_name = "securewatch-0.5.0-0.rc.5.noarch.rpm"
        packages = {deb_name: b"original deb", rpm_name: b"original rpm"}
        sums = "".join(
            f"{hashlib.sha256(content).hexdigest()}  {name}\n"
            for name, content in packages.items()
        ).encode()
        bodies = {"SHA256SUMS": sums, **packages}
        assets = [
            {
                "name": name,
                "digest": "sha256:" + hashlib.sha256(body).hexdigest(),
                "browser_download_url": f"https://example.test/{name}",
            }
            for name, body in bodies.items()
        ]
        release = {
            "tag_name": "v0.5.0-rc.5",
            "draft": False,
            "prerelease": True,
            "assets": assets,
            "html_url": "https://example.test/release",
        }

        def open_asset(url, **_kwargs):
            return PublicResponse(bodies[url.rsplit("/", 1)[-1]])

        with patch.object(verifier, "read_json", return_value=release), patch.object(
            verifier, "tag_commit", return_value="f" * 40
        ), patch.object(
            verifier, "open_public", side_effect=open_asset
        ), contextlib.redirect_stdout(
            io.StringIO()
        ):
            verifier.check_release("owner/repo", "v0.5.0-rc.5")
            bodies[deb_name] = b"changed deb"
            with self.assertRaisesRegex(
                verifier.VerificationError, "Checksum mismatch"
            ):
                verifier.check_release("owner/repo", "v0.5.0-rc.5")

    def test_image_requires_matching_digest_and_linux_amd64_platform(self):
        index = {
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [{"platform": {"os": "linux", "architecture": "amd64"}}],
        }
        body = json.dumps(index).encode()
        recorded = "sha256:" + hashlib.sha256(body).hexdigest()

        def open_manifest(_url, **_kwargs):
            return PublicResponse(body, {"Docker-Content-Digest": recorded})

        with patch.object(
            verifier, "read_json", return_value={"token": "public"}
        ), patch.object(
            verifier, "open_public", side_effect=open_manifest
        ), contextlib.redirect_stdout(
            io.StringIO()
        ):
            verifier.check_image("owner/repo", "v0.5.0-rc.5", "exporter")
            index["manifests"][0]["platform"]["architecture"] = "arm64"
            body = json.dumps(index).encode()
            recorded = "sha256:" + hashlib.sha256(body).hexdigest()
            with self.assertRaisesRegex(verifier.VerificationError, "No Linux amd64"):
                verifier.check_image("owner/repo", "v0.5.0-rc.5", "exporter")
            recorded = "sha256:" + "0" * 64
            with self.assertRaisesRegex(verifier.VerificationError, "digest mismatch"):
                verifier.check_image("owner/repo", "v0.5.0-rc.5", "exporter")

    def test_single_manifest_checks_config_platform_and_bytes(self):
        config = json.dumps({"os": "linux", "architecture": "amd64"}).encode()
        config_digest = "sha256:" + hashlib.sha256(config).hexdigest()
        manifest = json.dumps(
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {"digest": config_digest},
                "layers": [{"digest": "sha256:" + "1" * 64}],
            }
        ).encode()
        manifest_digest = "sha256:" + hashlib.sha256(manifest).hexdigest()

        def open_blob(url, **_kwargs):
            if "/blobs/" in url:
                return PublicResponse(config)
            return PublicResponse(manifest, {"Docker-Content-Digest": manifest_digest})

        with patch.object(
            verifier, "read_json", return_value={"token": "public"}
        ), patch.object(
            verifier, "open_public", side_effect=open_blob
        ), contextlib.redirect_stdout(
            io.StringIO()
        ):
            verifier.check_image("owner/repo", "v0.5.0-rc.5", "exporter")
            config = json.dumps({"os": "linux", "architecture": "arm64"}).encode()
            with self.assertRaisesRegex(
                verifier.VerificationError, "config digest mismatch"
            ):
                verifier.check_image("owner/repo", "v0.5.0-rc.5", "exporter")


if __name__ == "__main__":
    unittest.main()
