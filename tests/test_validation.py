"""Тесты сборки и разбора DNS-пакетов (проверка DNS без dig)."""
from __future__ import annotations

import socket
import struct
import unittest

from core.validation_engine import build_dns_query, encode_name, parse_dns_response


class DnsPacketTest(unittest.TestCase):
    def test_encode_name(self):
        self.assertEqual(encode_name("example.com"), b"\x07example\x03com\x00")
        self.assertEqual(encode_name("a.b."), b"\x01a\x01b\x00")

    def test_query_header(self):
        query = build_dns_query("example.com", qid=0x1234)
        qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", query[:12])
        self.assertEqual(qid, 0x1234)
        self.assertEqual(flags & 0x0100, 0x0100)  # recursion desired
        self.assertEqual((qd, an, ns, ar), (1, 0, 0, 0))

    def test_parse_compressed_answer(self):
        header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        question = encode_name("example.com") + struct.pack("!HH", 1, 1)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("93.184.216.34")
        parsed = parse_dns_response(header + question + answer)
        self.assertEqual(parsed["rcode"], 0)
        self.assertEqual(parsed["answers"][0]["value"], "93.184.216.34")
        self.assertEqual(parsed["answers"][0]["name"], "example.com")

    def test_parse_nxdomain(self):
        header = struct.pack("!HHHHHH", 1, 0x8183, 1, 0, 0, 0)
        question = encode_name("missing.example") + struct.pack("!HH", 1, 1)
        parsed = parse_dns_response(header + question)
        self.assertEqual(parsed["rcode"], 3)
        self.assertEqual(parsed["answers"], [])

    def test_short_packet_raises(self):
        with self.assertRaises(ValueError):
            parse_dns_response(b"\x00\x01")


class ListenerRetryTest(unittest.TestCase):
    """Проверка порта сразу после рестарта службы не должна ложно падать."""

    class FakeClock:
        def __init__(self):
            self.t = 0.0

        def monotonic(self):
            return self.t

        def sleep(self, seconds):
            self.t += seconds

    def _patches(self, clock):
        from unittest import mock

        return [
            mock.patch("core.validation_engine.time.monotonic", side_effect=clock.monotonic),
            mock.patch("core.validation_engine.time.sleep", side_effect=clock.sleep),
        ]

    def test_udp_listener_waits_for_socket(self):
        import subprocess
        from unittest import mock

        from core.validation_engine import ValidationEngine

        # реальный формат iproute2: State Recv-Q Send-Q Local:Port Peer:Port Process
        outputs = ["", "", "UNCONN 0 0 0.0.0.0:123 0.0.0.0:* users:((\"chronyd\",pid=1,fd=6))"]
        calls = []

        def fake_run(argv, **kw):  # noqa: ARG001
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, outputs[min(len(calls) - 1, len(outputs) - 1)], "")

        clock = self.FakeClock()
        patches = self._patches(clock) + [
            mock.patch("core.validation_engine.run", side_effect=fake_run)
        ]
        for patch in patches:
            patch.start()
        try:
            result = ValidationEngine().udp_listener(123)
        finally:
            for patch in reversed(patches):
                patch.stop()
        self.assertTrue(result.ok)
        self.assertEqual(len(calls), 3)

    def test_tcp_port_retries_until_connect(self):
        from unittest import mock

        from core.validation_engine import ValidationEngine

        attempts = []

        def fake_connect(addr, timeout=None):  # noqa: ARG001
            attempts.append(addr)
            if len(attempts) < 3:
                raise ConnectionRefusedError(111, "Connection refused")
            return mock.MagicMock()

        clock = self.FakeClock()
        patches = self._patches(clock) + [
            mock.patch("core.validation_engine.socket.create_connection", side_effect=fake_connect)
        ]
        for patch in patches:
            patch.start()
        try:
            result = ValidationEngine().tcp_port(80, wait=2.0)
        finally:
            for patch in reversed(patches):
                patch.stop()
        self.assertTrue(result.ok)
        self.assertEqual(len(attempts), 3)

    def test_tcp_port_gives_up(self):
        from unittest import mock

        from core.validation_engine import ValidationEngine

        clock = self.FakeClock()
        patches = self._patches(clock) + [
            mock.patch("core.validation_engine.socket.create_connection",
                       side_effect=ConnectionRefusedError(111, "Connection refused"))
        ]
        for patch in patches:
            patch.start()
        try:
            result = ValidationEngine().tcp_port(80, wait=1.0)
        finally:
            for patch in reversed(patches):
                patch.stop()
        self.assertFalse(result.ok)
        self.assertGreaterEqual(clock.t, 1.0)


if __name__ == "__main__":
    unittest.main()
