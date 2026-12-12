"""Тесты обнаружения ресурсов Proxmox без обращения к реальному узлу."""
from __future__ import annotations

import unittest

from core.inventory import Node
from core.proxmox import ProxmoxVM, format_bytes, match_ssh_node, parse_resources


class ProxmoxParseTest(unittest.TestCase):
    def test_only_guest_resources_are_shown(self):
        rows = parse_resources([
            {"type": "node", "node": "pve1"},
            {"type": "qemu", "vmid": 104, "name": "db", "node": "pve1",
             "status": "running", "cpu": 0.25, "maxcpu": 4,
             "mem": 1024, "maxmem": 4096},
            {"type": "lxc", "vmid": 105, "node": "pve2", "status": "stopped"},
        ])
        self.assertEqual([vm.kind for vm in rows], ["qemu", "lxc"])
        self.assertEqual(rows[0].name, "db")
        self.assertEqual(rows[0].memory, 1024)
        self.assertEqual(rows[0].max_cpu, 4)
        self.assertEqual(rows[0].cpu_usage, 0.25)
        self.assertEqual(rows[1].name, "VM-105")

    def test_api_token_percent_is_not_interpolated(self):
        # ConfigParser по умолчанию трактует % в токене как interpolation.
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        from core.proxmox import discover_proxmox

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "proxmox.conf"
            path.write_text(
                "[proxmox]\nurl = https://pve.example:8006\n"
                "token_id = ulim@pam!read\ntoken_secret = p%secret\n",
                encoding="utf-8",
            )
            path.chmod(0o600)
            with patch("core.proxmox._discover_api", return_value=object()) as discover:
                discover_proxmox(path)
        self.assertEqual(discover.call_args.args[1:3], ("ulim@pam!read", "p%secret"))

    def test_malformed_entries_are_ignored_and_sorted(self):
        rows = parse_resources([
            {"type": "qemu", "vmid": "bad"},
            {"type": "qemu", "vmid": 2, "node": "b"},
            {"type": "lxc", "vmid": 1, "node": "a"},
        ])
        self.assertEqual([vm.vmid for vm in rows], [1, 2])

    def test_non_list_is_rejected(self):
        with self.assertRaises(ValueError):
            parse_resources({"data": []})

    def test_byte_formatting(self):
        self.assertEqual(format_bytes(None), "неизвестно")
        self.assertEqual(format_bytes(1024), "1.0 КиБ")

    def test_exact_vm_name_or_vmid_match_only(self):
        vm = ProxmoxVM(104, "DE-HQ-SRV", "pve1", "qemu", "running")
        node = Node("DE-HQ-SRV", "10.0.0.10")
        self.assertIs(match_ssh_node(vm, [node]), node)
        vmid_node = Node("104", "10.0.0.10")
        self.assertIs(match_ssh_node(vm, [vmid_node]), vmid_node)
        self.assertIsNone(match_ssh_node(vm, [node, Node("104", "10.0.0.11")]))


if __name__ == "__main__":
    unittest.main()
