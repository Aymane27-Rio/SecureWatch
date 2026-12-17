#!/usr/bin/env python3
"""Capture and verify content and metadata for disposable package lifecycle tests."""

import argparse
import base64
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path


def upgrade_version(debian_version):
    match = re.fullmatch(
        r"([0-9]+)\.([0-9]+)\.([0-9]+)(?:~[0-9A-Za-z.-]+)?", debian_version
    )
    if not match:
        raise ValueError(
            "expected a SecureWatch builder version, optionally with ~prerelease"
        )
    major, minor, patch = map(int, match.groups())
    return f"{major}.{minor}.{patch + 1}-lifecycle.1"


def fingerprint(path):
    info = path.lstat()
    record = {
        "mode": stat.S_IMODE(info.st_mode),
        "uid": info.st_uid,
        "gid": info.st_gid,
        "xattrs": {
            name: base64.b64encode(
                os.getxattr(path, name, follow_symlinks=False)
            ).decode("ascii")
            for name in sorted(os.listxattr(path, follow_symlinks=False))
        },
    }
    if stat.S_ISREG(info.st_mode):
        record["kind"] = "file"
        with path.open("rb") as source:
            record["sha256"] = hashlib.file_digest(source, "sha256").hexdigest()
    elif stat.S_ISDIR(info.st_mode):
        record["kind"] = "directory"
    elif stat.S_ISLNK(info.st_mode):
        record.update(kind="symlink", target=os.readlink(path))
    else:
        raise ValueError(f"unsupported lifecycle fixture type: {path}")
    return record


def snapshot(roots):
    records = {}

    def visit(path):
        record = fingerprint(path)
        records[str(path)] = record
        if record["kind"] == "directory":
            for child in sorted(path.iterdir()):
                visit(child)

    for root in roots:
        visit(Path(root).absolute())
    return records


def verify(records):
    if not isinstance(records, dict) or not records:
        raise ValueError("lifecycle manifest must contain recorded paths")
    failures = []
    for name, expected in records.items():
        try:
            actual = fingerprint(Path(name))
        except (OSError, ValueError) as error:
            failures.append(f"{name}: {error}")
            continue
        if actual != expected:
            fields = sorted(
                key
                for key in set(actual) | set(expected)
                if actual.get(key) != expected.get(key)
            )
            failures.append(f"{name}: changed {', '.join(fields)}")
    if failures:
        raise ValueError("lifecycle preservation failed:\n" + "\n".join(failures))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    capture = commands.add_parser("snapshot")
    capture.add_argument("manifest", type=Path)
    capture.add_argument("roots", nargs="+", type=Path)
    check = commands.add_parser("verify")
    check.add_argument("manifest", type=Path)
    version = commands.add_parser("upgrade-version")
    version.add_argument("debian_version")
    args = parser.parse_args(argv)
    try:
        if args.command == "upgrade-version":
            print(upgrade_version(args.debian_version))
        elif args.command == "snapshot":
            records = snapshot(args.roots)
            with open(
                args.manifest,
                "w",
                encoding="utf-8",
                opener=lambda path, flags: os.open(path, flags, 0o600),
            ) as output:
                os.fchmod(output.fileno(), 0o600)
                json.dump(records, output, sort_keys=True, indent=2)
            print(f"Lifecycle snapshot: {len(records)} recorded paths")
        else:
            records = json.loads(args.manifest.read_text(encoding="utf-8"))
            verify(records)
            print(f"Lifecycle preservation verified: {len(records)} recorded paths")
    except (OSError, ValueError, TypeError) as error:
        print(f"securewatch lifecycle: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
