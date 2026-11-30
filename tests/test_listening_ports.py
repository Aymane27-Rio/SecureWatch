import contextlib
import io
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

import listening_ports  # noqa: E402


class ListeningPortTests(unittest.TestCase):
    def test_classifies_bind_scope_without_using_port_number(self):
        cases = {
            "127.0.0.2": "loopback",
            "::1": "loopback",
            "::ffff:127.0.0.1": "loopback",
            "0.0.0.0": "wildcard",
            "::": "wildcard",
            "*": "wildcard",
            "192.0.2.10": "specific",
            "fe80::1%eth0": "specific",
            "unparsed-address": "unknown",
        }
        for address, expected in cases.items():
            with self.subTest(address=address):
                self.assertEqual(listening_ports.classify_bind_scope(address), expected)

    def test_parses_ss_local_address_and_port(self):
        output = """\
tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:*
udp UNCONN 0 0 [::1]:5353 [::]:*
tcp LISTEN 0 128 0.0.0.0:0 0.0.0.0:*
tcp LISTEN 0 128 0.0.0.0:65536 0.0.0.0:*
"""

        self.assertEqual(
            listening_ports.parse_listeners(output, 4),
            [("tcp", "127.0.0.1", 22), ("udp6", "::1", 5353)],
        )

    def test_parses_netstat_local_column_instead_of_foreign_address(self):
        output = """\
Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address Foreign Address State
tcp 0 0 0.0.0.0:443 0.0.0.0:* LISTEN
tcp6 0 0 :::2222 :::* LISTEN
udp6 0 0 :::53 :::*
"""

        self.assertEqual(
            listening_ports.parse_listeners(output, 3),
            [
                ("tcp", "0.0.0.0", 443),
                ("tcp6", "::", 2222),
                ("udp6", "::", 53),
            ],
        )

    def test_falls_back_to_netstat_when_ss_fails(self):
        with patch.object(
            listening_ports.shutil, "which", return_value="/usr/bin/tool"
        ):
            with patch.object(
                listening_ports.subprocess,
                "run",
                side_effect=[
                    SimpleNamespace(returncode=1, stdout=""),
                    SimpleNamespace(
                        returncode=0, stdout="tcp 0 0 127.0.0.1:8080 0.0.0.0:* LISTEN\n"
                    ),
                ],
            ) as run:
                listeners = listening_ports.read_listeners()

        self.assertEqual(listeners, [("tcp", "127.0.0.1", 8080)])
        self.assertEqual(run.call_count, 2)
        self.assertEqual(run.call_args_list[0].args[0][0], "ss")
        self.assertEqual(run.call_args_list[1].args[0][0], "netstat")

    def test_missing_tools_are_reported_as_unavailable(self):
        output = io.StringIO()
        with patch.object(listening_ports, "read_listeners", return_value=None):
            with contextlib.redirect_stdout(output):
                status = listening_ports.main()

        event = json.loads(output.getvalue())
        self.assertEqual(status, 0)
        self.assertEqual(event["summary"], "Listening port audit unavailable")
        self.assertEqual(event["severity"], 1)

    def test_emitted_events_include_bind_address(self):
        output = io.StringIO()
        with patch.object(
            listening_ports, "read_listeners", return_value=[("tcp6", "::1", 443)]
        ):
            with contextlib.redirect_stdout(output):
                status = listening_ports.main()

        event = json.loads(output.getvalue())
        self.assertEqual(status, 0)
        self.assertEqual(
            event["data"],
            {
                "proto": "tcp6",
                "port": 443,
                "bind_address": "::1",
                "bind_scope": "loopback",
            },
        )
        self.assertEqual(event["severity"], 0)

    def test_wildcard_listener_is_a_review_finding_even_on_port_80(self):
        output = io.StringIO()
        with patch.object(
            listening_ports, "read_listeners", return_value=[("tcp", "0.0.0.0", 80)]
        ):
            with contextlib.redirect_stdout(output):
                status = listening_ports.main()

        event = json.loads(output.getvalue())
        self.assertEqual(status, 0)
        self.assertEqual(event["severity"], 1)
        self.assertEqual(event["data"]["bind_scope"], "wildcard")


if __name__ == "__main__":
    unittest.main()
