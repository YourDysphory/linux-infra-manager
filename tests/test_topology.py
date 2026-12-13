"""Тесты Topology Engine: конфликты, достоверность, обновление модели."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from core.network_discovery import Listener, NetService, Route
from core.topology import ASSUMED, CONFIRMED, TopologyEngine
from tests.helpers import default_route, lan_iface, make_snapshot


class TopologyTest(unittest.TestCase):
    def setUp(self):
        # Системный /etc/wireguard не читаем: тесты не должны зависеть от
        # настроек реальной машины (VPN-подсети дают конфликты vpn-overlap).
        self._wg = tempfile.TemporaryDirectory()
        self.addCleanup(self._wg.cleanup)

    def engine(self) -> TopologyEngine:
        return TopologyEngine(wireguard_dir=Path(self._wg.name))

    def test_subnet_overlap_and_duplicate_ip(self):
        interfaces = {
            "eth0": lan_iface("eth0", "192.168.10.10"),
            "eth1": lan_iface("eth1", "192.168.10.10"),
        }
        topology = self.engine().build(make_snapshot(interfaces=interfaces))
        kinds = {c.kind for c in topology.conflicts}
        self.assertIn("subnet-overlap", kinds)
        self.assertIn("ip-duplicate", kinds)

    def test_no_conflict_for_single_subnet(self):
        topology = self.engine().build(
            make_snapshot(interfaces={"eth0": lan_iface("eth0", "192.168.10.10")})
        )
        self.assertEqual(topology.conflicts, [])

    def test_dhcp_conflict_from_real_listener(self):
        snapshot = make_snapshot(
            interfaces={"eth0": lan_iface("eth0")},
            listeners=[Listener("udp", "0.0.0.0", 67, "dhcpd")],
        )
        topology = self.engine().build(snapshot)
        self.assertIn("dhcp-conflict", {c.kind for c in topology.conflicts})

    def test_route_conflict_two_defaults(self):
        snapshot = make_snapshot(
            interfaces={"eth0": lan_iface("eth0"), "eth1": lan_iface("eth1", "10.0.0.5")},
            routes=[default_route("192.168.10.1", "eth0"), default_route("10.0.0.1", "eth1")],
        )
        topology = self.engine().build(snapshot)
        self.assertIn("route-conflict", {c.kind for c in topology.conflicts})

    def test_default_routes_in_independent_families_tables_and_metrics_do_not_conflict(self):
        snapshot = make_snapshot(routes=[
            Route(dst="default", gateway="192.0.2.1", dev="eth0", family=4,
                  table="main", metric=100),
            Route(dst="default", gateway="2001:db8::1", dev="eth1", family=6,
                  table="main", metric=100),
            Route(dst="default", gateway="198.51.100.1", dev="eth2", family=4,
                  table="100", metric=100),
            Route(dst="default", gateway="203.0.113.1", dev="eth3", family=4,
                  table="main", metric=200),
        ])

        topology = self.engine().build(snapshot)

        self.assertNotIn("route-conflict", {c.kind for c in topology.conflicts})
        self.assertEqual(len(topology.by_kind("route")), 4)

    def test_multicast_routes_on_separate_interfaces_are_not_duplicates(self):
        snapshot = make_snapshot(routes=[
            Route(dst="ff00::/8", dev="wlp2s0", family=6, table="local"),
            Route(dst="ff00::/8", dev="tun0", family=6, table="local"),
        ])

        topology = self.engine().build(snapshot)

        self.assertNotIn("route-conflict", {c.kind for c in topology.conflicts})
        self.assertEqual(len(topology.by_kind("route")), 2)

    def test_same_destination_on_distinct_next_hops_is_preserved(self):
        snapshot = make_snapshot(routes=[
            Route(dst="10.0.0.0/8", gateway="192.0.2.1", dev="eth0",
                  family=4, table="main", metric=10),
            Route(dst="10.0.0.0/8", gateway="192.0.2.2", dev="eth1",
                  family=4, table="main", metric=10),
        ])

        topology = self.engine().build(snapshot)

        self.assertEqual(len(topology.by_kind("route")), 2)
        self.assertNotIn("route-conflict", {c.kind for c in topology.conflicts})

    def test_vpn_overlap_with_local_subnet(self):
        with tempfile.TemporaryDirectory() as tmp:
            wg_dir = Path(tmp) / "wireguard"
            wg_dir.mkdir()
            (wg_dir / "wg0.conf").write_text(
                "[Interface]\nAddress = 192.168.10.2/24\nListenPort = 51820\n",
                encoding="utf-8",
            )
            topology = TopologyEngine(wireguard_dir=wg_dir).build(
                make_snapshot(interfaces={"eth0": lan_iface("eth0", "192.168.10.10")})
            )
        self.assertIn("vpn-overlap", {c.kind for c in topology.conflicts})

    def test_wireguard_config_without_iface_is_assumed(self):
        with tempfile.TemporaryDirectory() as tmp:
            wg_dir = Path(tmp)
            (wg_dir / "wg9.conf").write_text("[Interface]\nAddress = 10.9.0.1/24\n", encoding="utf-8")
            topology = TopologyEngine(wireguard_dir=wg_dir).build(make_snapshot())
        vpn = topology.nodes["vpn:wg9"]
        self.assertEqual(vpn.confidence, ASSUMED)
        self.assertIn("конфиг", vpn.label)

    def test_interface_is_confirmed(self):
        topology = self.engine().build(
            make_snapshot(interfaces={"eth0": lan_iface("eth0")})
        )
        self.assertEqual(topology.nodes["iface:eth0"].confidence, CONFIRMED)

    def test_refresh_reports_changes(self):
        engine = self.engine()
        first = engine.build(make_snapshot(interfaces={"eth0": lan_iface("eth0", "192.168.10.10")}))
        second, changed = engine.refresh(
            make_snapshot(interfaces={"eth0": lan_iface("eth0", "192.168.10.20")})
        )
        self.assertNotEqual(first.fingerprint, second.fingerprint)
        self.assertTrue(any("192.168.10.20/24" in node_id for node_id in changed))

    def test_fingerprint_stable(self):
        snapshot = make_snapshot(interfaces={"eth0": lan_iface("eth0")})
        a = self.engine().build(snapshot)
        b = self.engine().build(snapshot)
        self.assertEqual(a.fingerprint, b.fingerprint)

    def test_service_listener_assumed_link(self):
        snapshot = make_snapshot(
            listeners=[Listener("tcp", "0.0.0.0", 80, "nginx")],
            services={"nginx.service": NetService("nginx.service", True, "running", "nginx")},
        )
        topology = self.engine().build(snapshot)
        listener = topology.nodes["listener:tcp:80"]
        self.assertEqual(listener.confidence, ASSUMED)
        self.assertIn("service:nginx.service", listener.edges)


if __name__ == "__main__":
    unittest.main()
