#!/usr/bin/env python3
"""Check public release packages and image manifests without credentials."""

import argparse
import hashlib
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "SecureWatch-release-verifier"
IMAGE_TYPES = (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
)
HEX_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
SUM_LINE = re.compile(r"([0-9a-f]{64})  (securewatch[\w.+-]+\.(?:deb|rpm))\Z")
TAG = re.compile(r"v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\Z")
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")


class VerificationError(Exception):
    """A public release does not meet the declared artifact contract."""


def open_public(url, *, headers=None):
    request = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, **(headers or {})}
    )
    return urllib.request.urlopen(request, timeout=30)


def read_limited(response, limit):
    data = response.read(limit + 1)
    if len(data) > limit:
        raise VerificationError("Response exceeds the verifier's size limit")
    return data


def read_json(url, *, headers=None, limit=1024 * 1024):
    with open_public(url, headers=headers) as response:
        return json.loads(read_limited(response, limit))


def hash_asset(url, *, limit=100 * 1024 * 1024):
    digest = hashlib.sha256()
    size = 0
    with open_public(url) as response:
        while chunk := response.read(1024 * 1024):
            size += len(chunk)
            if size > limit:
                raise VerificationError(
                    "Release asset exceeds the verifier's size limit"
                )
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def parse_sums(content):
    try:
        lines = content.decode("ascii").splitlines()
    except UnicodeDecodeError as error:
        raise VerificationError("SHA256SUMS must be ASCII") from error
    if len(lines) != 2:
        raise VerificationError("SHA256SUMS must list one Debian and one RPM package")
    checksums = {}
    for line in lines:
        match = SUM_LINE.fullmatch(line)
        if not match or match.group(2) in checksums:
            raise VerificationError("Invalid or duplicate SHA256SUMS entry")
        checksums[match.group(2)] = f"sha256:{match.group(1)}"
    if (
        sum(name.endswith(".deb") for name in checksums) != 1
        or sum(name.endswith(".rpm") for name in checksums) != 1
    ):
        raise VerificationError("SHA256SUMS must list one Debian and one RPM package")
    return checksums


def expected_package_names(tag):
    version = tag[1:]
    base, separator, prerelease = version.partition("-")
    if separator:
        deb_version = f"{base}.{prerelease}"
        rpm_release = "0." + prerelease.replace("-", ".")
    else:
        deb_version = base
        rpm_release = "1"
    return {
        f"securewatch_{deb_version}_all.deb",
        f"securewatch-{base}-{rpm_release}.noarch.rpm",
    }


def tag_commit(repo, tag):
    target = read_json(f"https://api.github.com/repos/{repo}/git/ref/tags/{tag}")[
        "object"
    ]
    for _ in range(4):
        if target["type"] == "commit":
            return target["sha"]
        if target["type"] != "tag":
            break
        target = read_json(
            f"https://api.github.com/repos/{repo}/git/tags/{target['sha']}"
        )["object"]
    raise VerificationError("Release tag does not resolve to a commit")


def check_release(repo, tag):
    url = f"https://api.github.com/repos/{repo}/releases/tags/{tag}"
    release = read_json(url, headers={"Accept": "application/vnd.github+json"})
    if release.get("tag_name") != tag or release.get("draft"):
        raise VerificationError("Release tag is wrong or release is still a draft")
    if release.get("prerelease") != ("-" in tag):
        raise VerificationError("Release prerelease flag disagrees with its tag")
    assets = release.get("assets", [])
    names = [asset.get("name") for asset in assets]
    if len(names) != len(set(names)) or "SHA256SUMS" not in names:
        raise VerificationError("Release assets are duplicated or lack SHA256SUMS")
    by_name = {asset["name"]: asset for asset in assets}
    sums_asset = by_name["SHA256SUMS"]
    with open_public(sums_asset["browser_download_url"]) as response:
        sums_content = read_limited(response, 64 * 1024)
    checksums = parse_sums(sums_content)
    if set(checksums) != expected_package_names(tag):
        raise VerificationError("Package filenames disagree with the release tag")
    if set(by_name) != set(checksums) | {"SHA256SUMS"}:
        raise VerificationError("Release assets disagree with SHA256SUMS")
    for name, expected in [("SHA256SUMS", None), *checksums.items()]:
        asset = by_name[name]
        recorded = asset.get("digest")
        if not isinstance(recorded, str) or not HEX_DIGEST.fullmatch(recorded):
            raise VerificationError(f"GitHub has no SHA-256 digest for {name}")
        if name == "SHA256SUMS":
            actual = "sha256:" + hashlib.sha256(sums_content).hexdigest()
        else:
            actual = hash_asset(asset["browser_download_url"])
        if actual != recorded or (expected is not None and actual != expected):
            raise VerificationError(f"Checksum mismatch for {name}")
        print(f"{name}: {actual}")
    print(f"Release: {release['html_url']} (commit {tag_commit(repo, tag)})")


def check_image(repo, tag, service):
    owner, project = repo.lower().split("/", 1)
    image = f"{owner}/{project}-{service}"
    token_url = "https://ghcr.io/token?" + urllib.parse.urlencode(
        {"scope": f"repository:{image}:pull", "service": "ghcr.io"}
    )
    token = read_json(token_url).get("token")
    if not isinstance(token, str) or not token:
        raise VerificationError(f"Anonymous GHCR token unavailable for {image}")
    url = f"https://ghcr.io/v2/{image}/manifests/{tag}"
    headers = {"Authorization": f"Bearer {token}", "Accept": ", ".join(IMAGE_TYPES)}
    with open_public(url, headers=headers) as response:
        manifest = read_limited(response, 1024 * 1024)
        recorded = response.headers.get("Docker-Content-Digest")
    actual = "sha256:" + hashlib.sha256(manifest).hexdigest()
    if recorded != actual:
        raise VerificationError(f"Manifest digest mismatch for {image}:{tag}")
    index = json.loads(manifest)
    if index.get("mediaType") not in IMAGE_TYPES:
        raise VerificationError(f"Unsupported manifest type for {image}:{tag}")
    if "manifests" in index:
        if not any(
            entry.get("platform", {}).get("os") == "linux"
            and entry.get("platform", {}).get("architecture") == "amd64"
            for entry in index["manifests"]
        ):
            raise VerificationError(f"No Linux amd64 image for {image}:{tag}")
    else:
        config_digest = index.get("config", {}).get("digest")
        if (
            not isinstance(config_digest, str)
            or not HEX_DIGEST.fullmatch(config_digest)
            or not index.get("layers")
        ):
            raise VerificationError(f"Incomplete image manifest for {image}:{tag}")
        config_url = f"https://ghcr.io/v2/{image}/blobs/{config_digest}"
        with open_public(config_url, headers=headers) as response:
            config_bytes = read_limited(response, 1024 * 1024)
        if "sha256:" + hashlib.sha256(config_bytes).hexdigest() != config_digest:
            raise VerificationError(f"Image config digest mismatch for {image}:{tag}")
        config = json.loads(config_bytes)
        if config.get("os") != "linux" or config.get("architecture") != "amd64":
            raise VerificationError(f"No Linux amd64 image for {image}:{tag}")
    print(f"ghcr.io/{image}:{tag}: {actual} (anonymous pull metadata)")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag", help="Published version tag, e.g. v0.5.0-rc.5")
    parser.add_argument("--repo", default="Aymane27-Rio/SecureWatch")
    args = parser.parse_args(argv)
    if not TAG.fullmatch(args.tag) or not REPOSITORY.fullmatch(args.repo):
        parser.error("Expected a semantic version tag and owner/repository")
    try:
        check_release(args.repo, args.tag)
        for service in ("exporter", "webapi", "frontend"):
            check_image(args.repo, args.tag, service)
    except (VerificationError, urllib.error.URLError, ValueError, KeyError) as error:
        print(f"Published release verification failed: {error}", file=sys.stderr)
        return 1
    print("Published release artifacts: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
