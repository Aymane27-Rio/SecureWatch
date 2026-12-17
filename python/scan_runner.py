#!/usr/bin/env python3
"""Run SecureWatch checks and write a validated JSON event report."""

import argparse
import datetime
import json
import os
import selectors
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from report_io import validate_events

MODULES = (
    "audit_users.sh",
    "check_ports.sh",
    "firewall_status.sh",
    "check_updates.sh",
    "ssh_hardening.sh",
    "rkhunter_run.sh",
    "aide_check.sh",
    "file_integrity.sh",
)
DEFAULT_CHECK_TIMEOUT = 900
DEFAULT_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_CHECK_TIMEOUT = 86400
MAX_CHECK_OUTPUT_BYTES = 64 * 1024 * 1024


def _failure_event(name, reason, exit_code=None, diagnostic=""):
    event = {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "host": socket.gethostname(),
        "category": "audit",
        "severity": 2,
        "summary": f"Audit check failed: {name}",
        "data": {"module": name, "reason": reason},
    }
    if exit_code is not None:
        event["data"]["exit_code"] = exit_code
    diagnostic = " ".join(diagnostic.split())[:300]
    if diagnostic:
        event["data"]["diagnostic"] = diagnostic
    return event


def parse_module_output(name, output, exit_code, stderr=""):
    """Return valid module events plus an explicit event for failed checks."""
    events = []
    malformed_line = None
    invalid_event_line = None
    for line_number, line in enumerate(output.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            malformed_line = malformed_line or line_number
            continue
        if not isinstance(event, dict):
            malformed_line = malformed_line or line_number
            continue
        try:
            # Producers have a stricter contract than historical imported reports.
            if (
                any(
                    not isinstance(event.get(field), str)
                    for field in ("ts", "host", "category", "summary")
                )
                or not event["category"]
            ):
                raise ValueError("missing or invalid event text fields")
            if type(event.get("severity")) is not int:
                raise ValueError("severity must be an integer")
            if not isinstance(event.get("data"), dict):
                raise ValueError("data must be an object")
            validate_events([event])
        except (ValueError, TypeError, RecursionError):
            invalid_event_line = invalid_event_line or line_number
            continue
        events.append(event)

    if exit_code != 0:
        events.append(_failure_event(name, "nonzero_exit", exit_code, stderr or output))
    if malformed_line is not None:
        events.append(
            _failure_event(
                name,
                f"invalid_json_on_line_{malformed_line}",
                exit_code if exit_code != 0 else None,
                stderr,
            )
        )
    if invalid_event_line is not None:
        events.append(
            _failure_event(name, f"invalid_event_on_line_{invalid_event_line}")
        )
    return events


def _stop_process_group(process):
    """Stop the check's group and wait for the leader within bounded grace periods."""
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired:
        pass
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired:
        # A process stuck in an uninterruptible kernel operation may not reap yet.
        pass


def _capture_check(command, root, output_path, timeout, max_output_bytes):
    """Capture bounded pipes while enforcing a deadline, including inherited pipes."""
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    captured = 0
    reason = None
    deadline = time.monotonic() + timeout
    process = subprocess.Popen(
        command,
        cwd=root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        with selectors.DefaultSelector() as selector:
            for channel in buffers:
                pipe = getattr(process, channel)
                os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, selectors.EVENT_READ, channel)
            while selector.get_map() or process.poll() is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    reason = "timeout"
                    break
                file_size = 0
                if output_path is not None:
                    try:
                        file_size = output_path.stat().st_size
                    except FileNotFoundError:
                        pass
                if captured + file_size > max_output_bytes:
                    reason = "output_limit_exceeded"
                    break
                for key, _ in selector.select(min(remaining, 0.1)):
                    available = max_output_bytes - captured - file_size
                    chunk = os.read(key.fd, min(65536, available + 1))
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    buffers[key.data].extend(chunk[:available])
                    captured += min(len(chunk), available)
                    if len(chunk) > available:
                        reason = "output_limit_exceeded"
                        break
                if reason:
                    break
    finally:
        try:
            _stop_process_group(process)
        finally:
            process.stdout.close()
            process.stderr.close()

    output = bytes(buffers["stdout"])
    if output_path is not None and output_path.is_file():
        with output_path.open("rb") as report:
            file_output = report.read(max_output_bytes - captured + 1)
        if len(file_output) > max_output_bytes - captured:
            file_output = file_output[: max_output_bytes - captured]
            reason = reason or "output_limit_exceeded"
        output = file_output
    if reason:
        # A limit can cut through a JSON object. Keep only completed NDJSON lines.
        output = output[: output.rfind(b"\n") + 1]
    return (
        output.decode("utf-8", errors="replace"),
        buffers["stderr"].decode("utf-8", errors="replace"),
        process.returncode,
        reason,
    )


def run_check(
    name,
    command,
    root,
    output_path=None,
    timeout=DEFAULT_CHECK_TIMEOUT,
    max_output_bytes=DEFAULT_MAX_OUTPUT_BYTES,
):
    if (
        not 0 < timeout <= MAX_CHECK_TIMEOUT
        or not 0 < max_output_bytes <= MAX_CHECK_OUTPUT_BYTES
    ):
        raise ValueError("check limits are outside supported ranges")
    try:
        output, stderr, exit_code, reason = _capture_check(
            command, root, output_path, timeout, max_output_bytes
        )
    except OSError as error:
        exit_code = 127
        stderr = str(error)
        output = ""
        reason = None

    events = parse_module_output(name, output, 0 if reason else exit_code, stderr)
    if reason:
        event = _failure_event(name, reason, exit_code)
        event["data"].update(timeout_seconds=timeout, max_output_bytes=max_output_bytes)
        if exit_code is None:
            event["data"]["termination_pending"] = True
        events.append(event)
    return events


def collect_events(
    root,
    work_dir,
    ssh_threshold,
    check_timeout=DEFAULT_CHECK_TIMEOUT,
    max_output_bytes=DEFAULT_MAX_OUTPUT_BYTES,
):
    root = Path(root).resolve()
    work_dir = Path(work_dir).resolve()
    events = []

    for module in MODULES:
        events.extend(
            run_check(
                module,
                ["bash", str(root / "modules" / module)],
                root,
                timeout=check_timeout,
                max_output_bytes=max_output_bytes,
            )
        )

    parser_output = work_dir / "log_anomalies.ndjson"
    parser_output.unlink(missing_ok=True)
    events.extend(
        run_check(
            "log_parser.py",
            [
                sys.executable,
                str(root / "python" / "log_parser.py"),
                "--threshold",
                str(ssh_threshold),
                "--out",
                str(parser_output),
            ],
            root,
            output_path=parser_output,
            timeout=check_timeout,
            max_output_bytes=max_output_bytes,
        )
    )
    return events


def write_report(output_path, events):
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=output_path.parent,
            prefix=f".{output_path.name}.",
            delete=False,
        ) as report:
            temporary_path = Path(report.name)
            json.dump(events, report, ensure_ascii=False, separators=(",", ":"))
            report.write("\n")
            report.flush()
            os.fsync(report.fileno())
            os.fchmod(report.fileno(), 0o600)
        os.replace(temporary_path, output_path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--ssh-threshold", type=int, default=5)
    parser.add_argument("--check-timeout", type=int, default=DEFAULT_CHECK_TIMEOUT)
    parser.add_argument(
        "--max-output-bytes", type=int, default=DEFAULT_MAX_OUTPUT_BYTES
    )
    args = parser.parse_args(argv)
    if args.ssh_threshold < 1:
        parser.error("--ssh-threshold must be at least 1")
    if not 1 <= args.check_timeout <= MAX_CHECK_TIMEOUT:
        parser.error(f"--check-timeout must be from 1 to {MAX_CHECK_TIMEOUT} seconds")
    if not 1 <= args.max_output_bytes <= MAX_CHECK_OUTPUT_BYTES:
        parser.error(f"--max-output-bytes must be from 1 to {MAX_CHECK_OUTPUT_BYTES}")

    try:
        events = collect_events(
            args.root,
            args.work_dir,
            args.ssh_threshold,
            args.check_timeout,
            args.max_output_bytes,
        )
        write_report(args.output, events)
    except (OSError, ValueError) as error:
        print(f"securewatch scan: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
