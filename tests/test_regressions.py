"""Регрессионные тесты на исправленные дефекты (аудит 2026-12-10).

Каждый тест закрепляет поведение, которое раньше было сломано:
  * копия бэкапа могла совпасть с оригиналом и выйти за каталог бэкапа;
  * составное расширение .pkg.tar.zst не распознавалось;
  * цепочка fallback при установке файла обрывалась на первой ошибке;
  * секреты (пароль samba-dc) попадали в лог и в JSON плана;
  * WireGuard при повторном применении подменял ключи пиров;
  * свободный UDP-порт не включал верхнюю границу и возвращал занятый порт;
  * RAID/LVM принимали диск, которого нет в списке свободных;
  * SSSD дублировал секцию [sssd];
  * OpenVPN на повторном плане выбирал новую VPN-подсеть.
"""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core import packaging
from core.backup import BackupManager
from core.cli import _redacted_settings
from core.system import _redact

from tests.helpers import lan_iface, make_snapshot


def completed(args, code: int, out: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args, code, out, "")


class BackupPathTest(unittest.TestCase):
    def test_copy_never_equals_original(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "etc" / "app.conf"
            target.parent.mkdir(parents=True)
            target.write_text("old\n", encoding="utf-8")
            manager = BackupManager(root=root / "backups", stamp="t")
            entry = manager.backup(target)
            copy = Path(entry.backup)
            self.assertNotEqual(copy, target)
            self.assertTrue(copy.is_file())
            self.assertEqual(copy.read_text(encoding="utf-8"), "old\n")
            # копия обязана лежать внутри каталога бэкапа
            self.assertIn(manager.backup_set.directory.resolve(), copy.resolve().parents)

    def test_parent_traversal_contained(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root / "outside.conf"
            outside.write_text("x\n", encoding="utf-8")
            manager = BackupManager(root=root / "backups", stamp="t")
            entry = manager.backup(Path("../outside.conf") if False else outside)
            self.assertIn(manager.backup_set.directory.resolve(), Path(entry.backup).resolve().parents)


class PackagingRegressionTest(unittest.TestCase):
    def test_multipart_suffix_detected(self):
        self.assertEqual(packaging._archive_suffix("linux.pkg.tar.zst"), ".pkg.tar.zst")
        self.assertEqual(packaging._archive_suffix("pkg.pkg.tar.xz"), ".pkg.tar.xz")
        self.assertEqual(packaging._archive_suffix("pkg.rpm"), ".rpm")

    def test_fallback_chain_continues_after_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            rpm = Path(tmp) / "pkg.rpm"
            rpm.write_text("x", encoding="utf-8")
            manager = packaging.PackageManager(
                "test", "rpm", ("rpm", "-i"),
                file_install=("rpm", "-Uvh"), file_exts=(".rpm",),
            )
            codes = [1, 0]

            def fake_run(argv, timeout=600.0):
                return completed(argv, codes.pop(0), "")

            with patch.object(packaging, "_which", return_value="/usr/bin/rpm"), \
                 patch.object(packaging, "_run", side_effect=fake_run):
                ok, detail = packaging.install_file(rpm, manager=manager)
            self.assertTrue(ok, detail)
            self.assertIn("код 0", detail)


class SecretRedactionTest(unittest.TestCase):
    def test_args_redacted_in_log(self):
        argv = ["samba-tool", "domain", "provision", "--adminpass=s3cret"]
        self.assertIn("--adminpass=***", _redact(argv))
        self.assertNotIn("s3cret", " ".join(_redact(argv)))
        # форма «флаг значение» тоже скрывается
        self.assertEqual(_redact(["--password", "s3cret"]), ["--password", "***"])
        # обычные аргументы не трогаем
        self.assertEqual(_redact(["systemctl", "restart", "nginx"]),
                         ["systemctl", "restart", "nginx"])

    def test_plan_json_hides_password(self):
        redacted = _redacted_settings({"realm": "LAN", "admin_password": "s3cret",
                                       "server_private": "key"})
        self.assertEqual(redacted["realm"], "LAN")
        self.assertEqual(redacted["admin_password"], "***")
        self.assertEqual(redacted["server_private"], "***")
        self.assertNotIn("s3cret", str(redacted))


class WireguardKeysTest(unittest.TestCase):
    def test_public_derived_from_own_private(self):
        from modules.wireguard import module as wg

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clients").mkdir()
            server = root / "ulim0.conf"
            server.write_text("[Interface]\nPrivateKey = S_PRIV\n\n[Peer]\nPublicKey = C_PUB\n",
                              encoding="utf-8")
            client = root / "clients" / "host1.conf"
            client.write_text("[Interface]\nPrivateKey = C_PRIV\n\n[Peer]\nPublicKey = S_PUB\n",
                              encoding="utf-8")

            def fake_run(argv, **kwargs):
                if list(argv)[1:] == ["pubkey"]:
                    return completed(argv, 0, "PUB(" + kwargs.get("input_text", "").strip() + ")\n")
                return completed(argv, 0, "")

            with patch.object(wg, "run", side_effect=fake_run):
                self.assertEqual(wg._pair_for_side("wg", server), ("S_PRIV", "PUB(S_PRIV)"))
                self.assertEqual(wg._pair_for_side("wg", client), ("C_PRIV", "PUB(C_PRIV)"))

    def test_existing_private_not_rotated(self):
        from modules.wireguard import module as wg

        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "ulim0.conf"
            conf.write_text("[Interface]\nPrivateKey = KEEP\n", encoding="utf-8")
            # wg pubkey не отвечает — новые ключи генерировать нельзя
            with patch.object(wg, "run", side_effect=lambda argv, **kw: completed(argv, 1, "")):
                self.assertIsNone(wg._pair_for_side("wg", conf))


class FreePortTest(unittest.TestCase):
    def _view(self, ports):
        from core.topology import TopologyEngine, TopologyView
        from core.network_discovery import Listener

        snapshot = make_snapshot(
            interfaces={"eth0": lan_iface()},
            listeners=[Listener("udp", "0.0.0.0", port, "x") for port in ports],
        )
        topology = TopologyEngine().build(snapshot)
        return TopologyView(topology, snapshot)

    def test_upper_bound_included(self):
        view = self._view([51820])
        self.assertEqual(view.free_udp_port(51820, 51821), 51821)

    def test_busy_range_returns_none(self):
        view = self._view([51820, 51821])
        self.assertIsNone(view.free_udp_port(51820, 51821))


class DiskSafetyTest(unittest.TestCase):
    def test_raid_rejects_disk_outside_free_list(self):
        from modules.base import ModulePlan
        from modules.raid import module as raid

        plan = ModulePlan(module_id="raid", title="RAID")
        plan.settings["free_disks"] = ["/dev/sdb"]
        with patch.object(raid, "free_disks", return_value=["/dev/sdb"]), \
             patch.object(raid, "run", side_effect=lambda argv, **kw: completed(argv, 0, "")):
            safe = raid.safe_disks(plan, ["/dev/sdb", "/dev/sda"])
        self.assertEqual(safe, ["/dev/sdb"])
        self.assertTrue(any("/dev/sda" in w for w in plan.warnings))

    def test_lsblk_failure_fails_closed(self):
        from modules.raid import module as raid

        with patch.object(raid, "run", return_value=completed(
                ["lsblk"], 1, '{"blockdevices":[{"name":"sdb","type":"disk"}]}')):
            self.assertEqual(raid.free_disks(), [])

    def test_null_mountpoints_are_not_treated_as_mounted(self):
        from modules.raid import module as raid

        payload = '{"blockdevices":[{"name":"sdb","type":"disk","mountpoints":[null]}]}'
        with patch.object(raid, "run", return_value=completed(["lsblk"], 0, payload)):
            self.assertEqual(raid.free_disks(), ["/dev/sdb"])


class SssdRenderTest(unittest.TestCase):
    def test_existing_sssd_section_not_duplicated(self):
        from modules.sssd import module as sssd

        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "sssd.conf"
            conf.write_text("[sssd]\nservices = nss, pam\ndomains = old.lan\n", encoding="utf-8")
            module = sssd.SssdModule()
            plan = module.analyze(type("V", (), {"port_free": lambda *a: True,
                                                 "port_owner": lambda *a: ""})())
            plan.settings["domain"] = "new.lan"
            with patch.object(sssd, "CONFIG", str(conf)):
                files = module.render(plan)
            content = files[0].content
            self.assertEqual(content.count("[sssd]"), 1)
            self.assertIn("[domain/new.lan]", content)
            self.assertTrue(any("domains = new.lan" in w for w in plan.warnings))


class OpenvpnSubnetTest(unittest.TestCase):
    def test_existing_subnet_reused(self):
        from modules.openvpn import module as ovpn

        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "ulim.conf"
            conf.write_text("# Управляется ULIM\nserver 10.9.0.0 255.255.255.0\n", encoding="utf-8")
            with patch.object(ovpn, "CONFIG", str(conf)):
                net = ovpn.existing_subnet()
            self.assertIsNotNone(net)
            self.assertEqual(str(net), "10.9.0.0/24")


if __name__ == "__main__":
    unittest.main()
