"""Регрессии второй итерации после теста на стенде ДЭ (2026-12-13).

Проверяются исправления:
  * dnsmasq: выбор LAN-интерфейса (соседи/размер подсети), KeyError при
    неполном --set, пересчёт диапазона DHCP после смены подсети;
  * nfs-server: каталог экспорта из --set;
  * nfs-client: автоопределение сервера по открытому 2049 (без сети — пусто);
  * chrony: локальный stratum;
  * raid: устройство массива /dev/md0;
  * packaging: обновление индекса пакетов перед первой установкой.
"""
from __future__ import annotations

import importlib
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from core.network_discovery import Neighbour
from core.packaging import MANAGERS, _INDICES_UPDATED, install
from core.topology import TopologyEngine, TopologyView
from modules.chrony.module import ChronyModule
from modules.dnsmasq.module import DnsmasqModule
from modules.raid.module import MD_DEV
from tests.helpers import lan_iface, make_snapshot

nfs_server = importlib.import_module("modules.nfs-server.module")
nfs_client = importlib.import_module("modules.nfs-client.module")


def make_view(snapshot) -> TopologyView:
    return TopologyView(TopologyEngine().build(snapshot), snapshot)


class DnsmasqInterfaceChoiceTest(unittest.TestCase):
    def test_prefers_interface_with_arp_neighbours(self):
        snapshot = make_snapshot(
            interfaces={
                "eth0": lan_iface("eth0", "192.168.10.10", 24),
                "eth1": lan_iface("eth1", "172.16.1.2", 28),
            },
            neighbours=[Neighbour(address="172.16.1.1", dev="eth1", state="STALE")],
        )
        plan = DnsmasqModule().analyze(make_view(snapshot))
        self.assertEqual(plan.settings["interface"], "eth1")

    def test_without_neighbours_prefers_largest_subnet(self):
        snapshot = make_snapshot(interfaces={
            "eth1": lan_iface("eth1", "172.16.1.2", 28),
            "eth0": lan_iface("eth0", "192.168.10.10", 24),
        })
        plan = DnsmasqModule().analyze(make_view(snapshot))
        self.assertEqual(plan.settings["interface"], "eth0")


class DnsmasqSetOrderTest(unittest.TestCase):
    def _plan(self):
        snapshot = make_snapshot(interfaces={"eth0": lan_iface("eth0", "172.16.1.2", 28)})
        return DnsmasqModule(), DnsmasqModule().analyze(make_view(snapshot))

    def test_render_with_start_only_does_not_crash(self):
        module, plan = self._plan()
        plan.settings["dhcp_start"] = "172.16.1.10"
        files = module.render(plan)  # не должно быть KeyError: 'dhcp_end'
        self.assertNotIn("dhcp-range", files[0].content)

    def test_reconfigure_recomputes_range_for_new_subnet(self):
        module, plan = self._plan()
        plan.settings["subnet"] = "192.168.100.0/24"
        plan.settings["address"] = "192.168.100.1"
        files = module.reconfigure(plan)
        self.assertIn("dhcp-range=192.168.100.", files[0].content)


class NfsServerShareTest(unittest.TestCase):
    def test_share_override_changes_content_and_commands(self):
        module = nfs_server.NfsServerModule()
        snapshot = make_snapshot(interfaces={"eth0": lan_iface("eth0", "192.168.10.10")})
        plan = module.analyze(make_view(snapshot))
        plan.settings["share"] = "/raid/nfs"
        files = module.reconfigure(plan)
        self.assertIn("/raid/nfs", files[0].content)
        self.assertTrue(any("/raid/nfs" in " ".join(cmd.argv) for cmd in plan.commands))


class NfsClientDetectTest(unittest.TestCase):
    def test_no_neighbours_no_server(self):
        snapshot = make_snapshot(interfaces={"eth0": lan_iface("eth0", "192.168.10.10")})
        plan = nfs_client.NfsClientModule().analyze(make_view(snapshot))
        self.assertEqual(plan.settings["server"], "")
        self.assertTrue(plan.warnings)


class ChronyStratumTest(unittest.TestCase):
    def test_stratum_written_into_config(self):
        module = ChronyModule()
        snapshot = make_snapshot(interfaces={"eth0": lan_iface("eth0", "192.168.10.10")})
        plan = module.analyze(make_view(snapshot))
        plan.settings["stratum"] = 5
        files = module.render(plan)
        self.assertIn("local stratum 5", files[0].content)


class RaidDeviceTest(unittest.TestCase):
    def test_array_device_is_md0(self):
        self.assertEqual(MD_DEV, "/dev/md0")


class WireguardUpScriptTest(unittest.TestCase):
    def test_up_script_flushes_old_addresses(self):
        from modules.wireguard.module import WireguardModule

        files = WireguardModule._own_unit("ulim0")
        script = next(f for f in files if f.path.endswith("-up.sh"))
        self.assertIn("ip addr flush", script.content)


class NfsClientDetectWithNeighbourTest(unittest.TestCase):
    def test_neighbour_with_open_port_is_selected(self):
        snapshot = make_snapshot(
            interfaces={"eth0": lan_iface("eth0", "192.168.10.10")},
            neighbours=[Neighbour(address="192.168.10.5", dev="eth0")],
        )
        with patch("socket.create_connection") as conn:
            conn.return_value.__enter__.return_value = object()
            plan = nfs_client.NfsClientModule().analyze(make_view(snapshot))
        self.assertEqual(plan.settings["server"], "192.168.10.5")


class PackagingUpdateTest(unittest.TestCase):
    def test_update_runs_once_before_install(self):
        apt = next(m for m in MANAGERS if m.id == "apt")
        calls = []

        def fake_run(argv, timeout=None):
            calls.append(list(argv))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        _INDICES_UPDATED.clear()
        with patch("core.packaging._run", side_effect=fake_run):
            install(["tree"], manager=apt)
            install(["htop"], manager=apt)
        updates = [c for c in calls if c == ["apt-get", "update"]]
        self.assertEqual(len(updates), 1)
        self.assertEqual(calls[1], ["apt-get", "install", "-y", "tree"])
        self.assertIn(["apt-get", "install", "-y", "htop"], calls)


if __name__ == "__main__":
    unittest.main()
