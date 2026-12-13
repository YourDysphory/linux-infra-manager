"""Тесты парсеров Network Discovery на реальных форматах вывода."""
from __future__ import annotations

import unittest

from core.network_discovery import (
    Interface,
    parse_addr_json,
    parse_link_json,
    parse_listeners,
    parse_neigh_json,
    parse_resolv_conf,
    parse_resolvectl_dns,
    parse_route_json,
    parse_services,
    enrich_interfaces,
)

ADDR_JSON = """[
 {"ifindex": 1, "ifname": "lo", "flags": ["LOOPBACK","UP"], "mtu": 65536,
  "operstate": "UNKNOWN", "link_type": "loopback", "address": "00:00:00:00:00:00",
  "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8, "scope": "host"}]},
 {"ifindex": 3, "ifname": "wlan0", "flags": ["UP"], "mtu": 1500,
  "operstate": "UP", "link_type": "ether", "address": "aa:bb:cc:dd:ee:ff",
  "addr_info": [
    {"family": "inet", "local": "192.168.0.101", "prefixlen": 24, "scope": "global", "dynamic": true},
    {"family": "inet6", "local": "fe80::1", "prefixlen": 64, "scope": "link"}
  ]}
]"""

LINK_JSON = """[
 {"ifname": "wlan0", "link_type": "ether", "flags": ["UP"]},
 {"ifname": "vlan100", "link_type": "vlan",
  "linkinfo": {"info_kind": "vlan", "info_data": {"id": 100, "parent": "eth0"}}},
 {"ifname": "br0", "link_type": "bridge"},
 {"ifname": "wg0", "link_type": "none", "linkinfo": {"info_kind": "wireguard"}},
 {"ifname": "veth1", "link_type": "ether", "master": "br0",
  "linkinfo": {"info_kind": "veth"}}
]"""

ROUTE_JSON = """[
 {"dst": "default", "gateway": "192.168.0.1", "dev": "wlan0", "protocol": "dhcp", "metric": 600},
 {"dst": "192.168.0.0/24", "dev": "wlan0", "protocol": "kernel", "scope": "link"}
]"""

NEIGH_JSON = """[
 {"dst": "192.168.0.1", "dev": "wlan0", "lladdr": "11:22:33:44:55:66", "state": ["REACHABLE"]},
 {"dst": "192.168.0.50", "dev": "wlan0", "state": ["STALE"]}
]"""

SS_OUTPUT = """udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=1,fd=12))
tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=2,fd=3))
tcp LISTEN 0 4096 [::]:80 [::]:* users:(("nginx",pid=3,fd=4))
udp UNCONN 0 0 0.0.0.0:67 0.0.0.0:* users:(("dnsmasq",pid=4,fd=5))
"""

SYSTEMCTL_OUTPUT = """  sshd.service      loaded active running OpenSSH server daemon
  firewalld.service loaded active running firewalld - dynamic firewall daemon
  nginx.service     loaded failed failed  nginx web server
"""


class DiscoveryParsersTest(unittest.TestCase):
    def test_addr_json(self):
        ifaces = parse_addr_json(ADDR_JSON)
        self.assertEqual([i.name for i in ifaces], ["lo", "wlan0"])
        wlan = ifaces[1]
        self.assertEqual(wlan.state, "UP")
        self.assertEqual(wlan.ipv4()[0].address, "192.168.0.101")
        self.assertTrue(wlan.dhcp)
        self.assertEqual(wlan.ipv6()[0].scope, "link")

    def test_link_json_and_kinds(self):
        info = parse_link_json(LINK_JSON)
        self.assertEqual(info["vlan100"]["vlan_id"], 100)
        self.assertEqual(info["vlan100"]["parent"], "eth0")
        self.assertEqual(info["veth1"]["master"], "br0")

        ifaces = {i.name: i for i in parse_addr_json(ADDR_JSON)}
        for name in info:
            ifaces.setdefault(name, Interface(name=name))
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "wlan0" / "wireless").mkdir(parents=True)
            (Path(tmp) / "wlan0" / "speed").write_text("1000\n")
            enriched = enrich_interfaces(list(ifaces.values()), info, sys_net=Path(tmp))
        self.assertEqual(enriched["wlan0"].kind, "wifi")
        self.assertEqual(enriched["wlan0"].speed, "1000 Мбит/с")
        self.assertEqual(enriched["vlan100"].kind, "vlan")
        self.assertEqual(enriched["br0"].kind, "bridge")
        self.assertEqual(enriched["wg0"].kind, "wireguard")

    def test_routes(self):
        routes = parse_route_json(ROUTE_JSON)
        self.assertEqual(len(routes), 2)
        self.assertTrue(routes[0].is_default)
        self.assertEqual(routes[0].gateway, "192.168.0.1")

    def test_neighbours(self):
        neighbours = parse_neigh_json(NEIGH_JSON)
        self.assertEqual(neighbours[0].mac, "11:22:33:44:55:66")
        self.assertEqual(neighbours[0].state, "REACHABLE")

    def test_listeners(self):
        listeners = parse_listeners(SS_OUTPUT)
        ports = {(l.proto, l.port): l.process for l in listeners}
        self.assertEqual(ports[("tcp", 22)], "sshd")
        self.assertEqual(ports[("tcp", 80)], "nginx")
        self.assertEqual(ports[("udp", 53)], "systemd-resolve")
        self.assertEqual(ports[("udp", 67)], "dnsmasq")

    def test_services(self):
        services = parse_services(SYSTEMCTL_OUTPUT)
        self.assertTrue(services["sshd.service"].active)
        self.assertFalse(services["nginx.service"].active)

    def test_dns_sources(self):
        self.assertEqual(parse_resolv_conf("nameserver 1.1.1.1\n# x\nnameserver 8.8.8.8\n"),
                         ["1.1.1.1", "8.8.8.8"])
        text = "Global: 9.9.9.9\nLink 3 (wlan0): 192.168.0.1\n"
        self.assertEqual(parse_resolvectl_dns(text), ["9.9.9.9", "192.168.0.1"])

    def test_broken_json_is_empty(self):
        self.assertEqual(parse_addr_json("не json"), [])
        self.assertEqual(parse_route_json(""), [])
        self.assertEqual(parse_listeners(""), [])


if __name__ == "__main__":
    unittest.main()
