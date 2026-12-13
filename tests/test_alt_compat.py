"""Тесты совместимости с ALT Linux и правок после теста 2026-12-13.

Проверяются места, где раньше падал стенд ДЭ 09.02.06:
  * путь конфига sshd на ALT (/etc/openssh/sshd_config);
  * диапазон DHCP в подсети с множеством занятых адресов;
  * выбор юнита по дистрибутиву (bind/node-exporter/docker);
  * DNAT-проброс в nat, basic auth и proxy в nginx;
  * выравнивание подсети WireGuard и mount-юнит NFS-клиента.
"""
from __future__ import annotations

import importlib
import ipaddress
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from modules.base import BaseModule, ModulePlan, find_free_range
from modules.nat.module import NatModule
from modules.nginx.module import NginxModule
from modules.sshd.module import get_sshd_config_path
from modules.wireguard.module import WireguardModule

nfs_client = importlib.import_module("modules.nfs-client.module")


class SshdConfigPathTest(unittest.TestCase):
    def _system(self, distro_id: str, family: str):
        return SimpleNamespace(distro_id=distro_id, distro_family=family)

    def test_alt_uses_openssh_dir(self):
        with patch("modules.sshd.module.detect_system",
                   return_value=self._system("alt", "alt")):
            self.assertEqual(get_sshd_config_path(), "/etc/openssh/sshd_config")

    def test_fedora_uses_drop_in(self):
        with patch("modules.sshd.module.detect_system",
                   return_value=self._system("fedora", "redhat")):
            self.assertEqual(get_sshd_config_path(), "/etc/ssh/sshd_config.d/ulim.conf")


class DhcpRangeFragmentedTest(unittest.TestCase):
    def test_range_in_gap_between_reserved(self):
        net = ipaddress.ip_network("10.0.0.0/24")
        reserved = {f"10.0.0.{i}" for i in range(1, 200)} | {"10.0.0.250", "10.0.0.254"}
        start, end = find_free_range(net, reserved, size=10)
        self.assertIn(start, net)
        self.assertIn(end, net)
        self.assertEqual(int(end) - int(start) + 1, 10)
        for addr in reserved:
            self.assertFalse(start <= ipaddress.ip_address(addr) <= end)


class ServiceNameTest(unittest.TestCase):
    def test_detect_service_prefers_distro_name_when_unit_missing(self):
        candidate = BaseModule.detect_service("named", "bind")
        self.assertIn(candidate, ("named", "bind"))
        with patch("modules.base.which", return_value=None):
            with patch("modules.base.run", return_value=SimpleNamespace(returncode=1, stdout="", stderr="")):
                with patch("core.system.detect_system",
                           return_value=SimpleNamespace(distro_id="alt", distro_family="alt")):
                    self.assertEqual(BaseModule.detect_service("named", "bind"), "bind")


class NatForwardTest(unittest.TestCase):
    def test_parse_forward(self):
        items = NatModule._parse_forward("8080:192.168.200.2:8080,2026:10.0.0.5:22:udp")
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["port"], 8080)
        self.assertEqual(items[0]["to_addr"], "192.168.200.2")
        self.assertEqual(items[0]["proto"], "tcp")
        self.assertEqual(items[1]["port"], 2026)
        self.assertEqual(items[1]["to_port"], 22)
        self.assertEqual(items[1]["proto"], "udp")

    def test_parse_forward_bad_values_are_skipped(self):
        self.assertEqual(NatModule._parse_forward("bad,8080"), [])
        self.assertEqual(NatModule._parse_forward(""), [])

    def test_nft_render_contains_dnat(self):
        module = NatModule()
        plan = ModulePlan("nat", "NAT")
        plan.settings.update({
            "networks": ["192.168.100.0/24"],
            "firewalld": False,
            "systemd_nat": False,
            "forward_ports": "8080:192.168.200.2:8080",
        })
        files = module.render(plan)
        nft = next(f for f in files if f.path.endswith(".nft"))
        self.assertIn("dnat to 192.168.200.2:8080", nft.content)


class NginxProxyAuthTest(unittest.TestCase):
    def test_render_proxy_and_basic_auth(self):
        module = NginxModule()
        plan = ModulePlan("nginx", "nginx")
        plan.settings.update({
            "port": 80,
            "server_name": "web.au-team.irpo",
            "root": "/tmp",
            "address": "",
            "proxy_pass": "http://192.168.100.2:80",
            "auth_user": "admin",
            "auth_password": "secret",
        })
        files = module.render(plan)
        site = next(f for f in files if f.path.endswith("ulim-nginx.conf"))
        self.assertIn("proxy_pass http://192.168.100.2:80;", site.content)
        self.assertIn("auth_basic", site.content)
        htpasswd = next(f for f in files if ".htpasswd" in f.path)
        self.assertTrue(htpasswd.content.startswith("admin:{SHA}"))


class WireguardAlignmentTest(unittest.TestCase):
    def test_reconfigure_aligns_addresses(self):
        module = WireguardModule()
        plan = ModulePlan("wireguard", "WireGuard")
        plan.settings.update({
            "hostname": "hq-rtr",
            "subnet": "10.66.0.0/24",
            "server_ip": "10.66.1.1",
            "client_ip": "10.66.1.2",
            "listen_port": 51820,
            "endpoint": "",
            "server_private": "priv",
            "server_public": "pub",
            "client_private": "priv2",
            "client_public": "pub2",
        })
        module.reconfigure(plan)
        self.assertEqual(plan.settings["server_ip"], "10.66.0.1")
        self.assertEqual(plan.settings["client_ip"], "10.66.0.2")


class NfsClientUnitTest(unittest.TestCase):
    def test_prepare_apply_sets_mount_unit(self):
        module = nfs_client.NfsClientModule()
        plan = ModulePlan("nfs-client", "NFS")
        plan.settings.update({
            "server": "192.168.100.2",
            "remote_path": "/srv/nfs/ulim",
            "mountpoint": "/mnt/nfs",
        })
        files = module.prepare_apply(plan)
        self.assertEqual(module.service, "mnt-nfs.mount")
        self.assertTrue(any(f.path == "/etc/systemd/system/mnt-nfs.mount" for f in files))


if __name__ == "__main__":
    unittest.main()
