#!/usr/bin/env python3
"""Prepare trusted directories and a non-truncating lock for privileged scans."""

import os
import stat
import sys


class UnsafeStorageError(ValueError):
    """A scan path can be changed by another account or is not a directory."""


DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
LOCK_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def _check_directory(descriptor, path, owner_uid):
    metadata = os.fstat(descriptor)
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != owner_uid
        or metadata.st_mode & 0o022
    ):
        raise UnsafeStorageError(f"untrusted directory: {path}")


def prepare_directory(path, owner_uid=0, anchor="/"):
    """Walk from a trusted anchor using directory FDs, creating missing parts."""
    if not path.startswith("/") or any(
        component in (".", "..") for component in path.split("/")
    ):
        raise UnsafeStorageError(
            f"storage path must be absolute and normalized: {path}"
        )

    descriptor = os.open(anchor, DIRECTORY_FLAGS)
    try:
        _check_directory(descriptor, anchor, owner_uid)
        current = anchor.rstrip("/")
        for component in (part for part in path.split("/") if part):
            current += "/" + component
            try:
                child = os.open(component, DIRECTORY_FLAGS, dir_fd=descriptor)
            except FileNotFoundError:
                os.mkdir(component, mode=0o700, dir_fd=descriptor)
                child = os.open(component, DIRECTORY_FLAGS, dir_fd=descriptor)
            try:
                _check_directory(child, current, owner_uid)
            except BaseException:
                os.close(child)
                raise
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def prepare_lock(state_descriptor, owner_uid=0):
    """Create the historical lock name without truncating or following it."""
    try:
        descriptor = os.open(
            "scan.lock",
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=state_descriptor,
        )
    except FileExistsError:
        descriptor = os.open("scan.lock", LOCK_FLAGS, dir_fd=state_descriptor)
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != owner_uid
            or metadata.st_nlink != 1
            or metadata.st_mode & 0o077
        ):
            raise UnsafeStorageError("untrusted scan.lock")
    finally:
        os.close(descriptor)


def prepare_storage(log_dir, report_dir, state_dir, owner_uid=0, anchor="/"):
    for path in (log_dir, report_dir, state_dir):
        descriptor = prepare_directory(path, owner_uid=owner_uid, anchor=anchor)
        try:
            if path == state_dir:
                prepare_lock(descriptor, owner_uid=owner_uid)
        finally:
            os.close(descriptor)


def main(argv=None):
    arguments = sys.argv[1:] if argv is None else argv
    if len(arguments) != 3:
        print("Usage: scan_storage.py LOG_DIR REPORT_DIR STATE_DIR", file=sys.stderr)
        return 2
    try:
        prepare_storage(*arguments)
    except (OSError, UnsafeStorageError) as error:
        print(
            f"SecureWatch refused unsafe privileged storage: {error}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
