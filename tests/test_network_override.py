"""Тесты «Задать сеть» (0.3.2.EXP): переопределение топологии.

Проверяется:
  * разбор и валидация адреса с маской;
  * чтение/запись файла заданной сети, битые записи пропускаются;
  * наложение на снимок: IPv4 заменяется, IPv6 сохраняется;
  * модули видят заданную сеть (dnsmasq строит план по ней).
"""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.network_discovery import IpAddr
from core.network_override import (
    apply_overrides, load_overrides, normalize_cidr, override_path, save_overrides,
)
from core.topology import TopologyEngine, TopologyView
from modules.dnsmasq.module import DnsmasqModule
from tests.helpers import lan_iface, make_snapshot


class NormalizeTest(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(normalize_cidr("192.168.100.1/24"), "192.168.100.1/24")
        self.assertEqual(normalize_cidr(" 10.0.0.5/28 "), "10.0.0.5/28")

    def test_invalid(self):
        for bad in ("не-адрес", "192.168.1.1", "fd00::1/64"):
            with self.assertRaises(ValueError):
                normalize_cidr(bad)


class FileTest(unittest.TestCase):
    def test_roundtrip_and_bad_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "network.json"
            save_overrides(path, {"enp0s8": "10.0.0.1/24"})
            self.assertEqual(load_overrides(path), {"enp0s8": "10.0.0.1/24"})
            path.write_text('{"enp0s8": "10.0.0.1/24", "bad": "xxx"}', encoding="utf-8")
            self.assertEqual(load_overrides(path), {"enp0s8": "10.0.0.1/24"})
            path.write_text("не json", encoding="utf-8")
            self.assertEqual(load_overrides(path), {})

    def test_env_path_has_priority(self):
        with patch.dict(os.environ, {"ULIM_NETWORK_FILE": "/tmp/x.json"}):
            self.assertEqual(override_path(), Path("/tmp/x.json"))


class ApplyTest(unittest.TestCase):
    def test_replaces_ipv4_keeps_ipv6_and_skips_unknown(self):
        iface = lan_iface("enp0s8", "10.0.2.15", 24)
        iface.ips.append(IpAddr(address="fd00::5", prefix=64, family=6))
        snapshot = make_snapshot(interfaces={"enp0s8": iface})
        applied = apply_overrides(snapshot, {
            "enp0s8": "192.168.100.1/24",
            "nope": "10.9.9.9/32",
        })
        self.assertEqual(applied, ["enp0s8=192.168.100.1/24"])
        result = snapshot.interfaces["enp0s8"].ips
        self.assertEqual([a.cidr for a in result if a.family == 4], ["192.168.100.1/24"])
        self.assertEqual(len([a for a in result if a.family == 6]), 1)

    def test_module_builds_plan_for_given_network(self):
        iface = lan_iface("enp0s8", "10.0.2.15", 24)
        snapshot = make_snapshot(interfaces={"enp0s8": iface})
        apply_overrides(snapshot, {"enp0s8": "192.168.100.1/24"})
        view = TopologyView(TopologyEngine().build(snapshot), snapshot)
        plan = DnsmasqModule().analyze(view)
        self.assertEqual(plan.settings["interface"], "enp0s8")
        self.assertEqual(plan.settings["subnet"], "192.168.100.0/24")
        self.assertEqual(plan.settings["address"], "192.168.100.1")


if __name__ == "__main__":
    unittest.main()
