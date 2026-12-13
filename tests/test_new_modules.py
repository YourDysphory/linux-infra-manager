"""Тесты новых модулей 0.4.0.EXP (учётки, маршруты, GRE, VLAN, домен, CA).

Проверяется чистая логика: разбор параметров и содержимое планов.
Живые проверки (health) выполняются на стенде, а не в unittest.
"""
from __future__ import annotations

import importlib
import unittest
from unittest.mock import patch

from core.topology import TopologyEngine, TopologyView
from modules.gre.module import GreModule
from modules.routes.module import RoutesModule, parse_routes
from modules.users.module import UsersModule, parse_accounts
from modules.vlan.module import VlanModule, parse_addresses, parse_ids
from tests.helpers import lan_iface, make_snapshot

domain_users = importlib.import_module("modules.domain-users.module")
ca_module = importlib.import_module("modules.ca.module")


def make_view(snapshot) -> TopologyView:
    return TopologyView(TopologyEngine().build(snapshot), snapshot)


def view():
    return make_view(make_snapshot(interfaces={"eth0": lan_iface("eth0", "192.168.10.10")}))


class UsersTest(unittest.TestCase):
    def test_parse_accounts_full(self):
        rows = parse_accounts({"accounts": "sshuser:P@ssw0rd:2026:sudo,net_admin:P@ssw0rd::sudo"})
        self.assertEqual(rows[0], {"name": "sshuser", "password": "P@ssw0rd", "uid": "2026", "sudo": True})
        self.assertEqual(rows[1]["name"], "net_admin")
        self.assertEqual(rows[1]["uid"], "")

    def test_single_name(self):
        rows = parse_accounts({"accounts": "", "name": "test1", "password": "x", "uid": "5", "sudo": False})
        self.assertEqual(rows, [{"name": "test1", "password": "x", "uid": "5", "sudo": False}])

    def test_sudoers_file_rendered(self):
        module = UsersModule()
        plan = module.analyze(view())
        plan.settings.update({"accounts": "sshuser:P@ssw0rd:2026:sudo"})
        files = module.render(plan)
        self.assertEqual(files[0].path, "/etc/sudoers.d/ulim-sshuser")
        self.assertIn("NOPASSWD", files[0].content)
        self.assertEqual(files[0].mode, 0o440)


class RoutesTest(unittest.TestCase):
    def test_parse_valid_and_invalid(self):
        rows = parse_routes("172.16.2.0/28 via 172.16.1.1, мусор, 10.9.0.0/24 via 10.9.0.1")
        self.assertEqual(rows, [("172.16.2.0/28", "172.16.1.1"), ("10.9.0.0/24", "10.9.0.1")])

    def test_script_contains_ip_route(self):
        module = RoutesModule()
        plan = module.analyze(view())
        plan.settings["add"] = "172.16.2.0/28 via 172.16.1.1"
        files = module.reconfigure(plan)
        script = next(f for f in files if f.path.endswith("ulim-routes.sh"))
        self.assertIn("ip route replace 172.16.2.0/28 via 172.16.1.1", script.content)


class GreTest(unittest.TestCase):
    def test_no_params_no_files(self):
        module = GreModule()
        plan = module.analyze(view())
        self.assertEqual(module.render(plan), [])

    def test_tunnel_files(self):
        module = GreModule()
        plan = module.analyze(view())
        plan.settings.update({"local": "172.16.1.2", "remote": "172.16.2.2",
                              "address": "10.10.0.1/30", "mode": "gre"})
        files = module.reconfigure(plan)
        script = next(f for f in files if f.path.endswith("ulim-tunnel.sh"))
        self.assertIn("ip tunnel add ulim-gre mode gre", script.content)
        self.assertIn("10.10.0.1/30", script.content)


class VlanTest(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse_ids("100, 200,999,0,5000,мусор"), [100, 200, 999])
        self.assertEqual(parse_addresses("100:192.168.100.1/24, 200:бред"),
                         {100: "192.168.100.1/24"})

    def test_script(self):
        module = VlanModule()
        plan = module.analyze(view())
        plan.settings.update({"parent": "eth0", "ids": "100,200",
                              "addresses": "100:192.168.100.1/24"})
        files = module.reconfigure(plan)
        script = next(f for f in files if f.path.endswith("ulim-vlan.sh"))
        self.assertIn("type vlan id 100", script.content)
        self.assertIn("ip addr replace 192.168.100.1/24 dev eth0.100", script.content)


class DomainUsersTest(unittest.TestCase):
    def test_parse_csv(self):
        rows = domain_users.parse_csv("# коммент\nhquser1,Parol1\ngivenName=Иван\n")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["login"], "hquser1")
        self.assertEqual(rows[0]["password"], "Parol1")

    def test_attrs_parsed(self):
        rows = domain_users.parse_csv("u1,p1,mail=u1@au-team.irpo\n")
        self.assertEqual(rows[0]["attrs"], ["--mail", "u1@au-team.irpo"])


class CaTest(unittest.TestCase):
    def test_rsa_fallback_commands(self):
        module = ca_module.CaModule()
        plan = module.analyze(view())
        plan.settings.update({"key": "rsa", "common_name": "hq-srv.au-team.irpo",
                              "dir": "/tmp/ulim-ca-test"})
        with patch.object(module, "_engine_available", return_value=False):
            module.prepare_apply(plan)
        descriptions = " ".join(c.description for c in plan.commands)
        self.assertIn("создать ключ CA", descriptions)
        self.assertIn("выпустить сертификат сервера", descriptions)
        genkey = next(c for c in plan.commands if c.description == "создать ключ CA")
        self.assertEqual(genkey.argv[:3], ["openssl", "genpkey", "-algorithm"])


if __name__ == "__main__":
    unittest.main()


class InvalidSettingsTest(unittest.TestCase):
    """Кривой --set не должен попадать в конфиги как есть."""

    def test_nginx_port_is_validated(self):
        from modules.nginx.module import NginxModule

        module = NginxModule()
        plan = module.analyze(view())
        plan.settings["port"] = "abc"
        files = module.render(plan)
        content = files[0].content
        self.assertIn("listen 80;", content)
        self.assertNotIn("listen abc", content)

    def test_chrony_stratum_is_validated(self):
        from modules.chrony.module import ChronyModule

        module = ChronyModule()
        plan = module.analyze(view())
        plan.settings["stratum"] = "abc"
        files = module.render(plan)
        self.assertNotIn("local stratum abc", files[0].content)
