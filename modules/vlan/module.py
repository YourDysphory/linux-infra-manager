"""VLAN-подынтерфейсы (router-on-a-stick и тегированные линки).

--set vlan:parent=enp0s9 --set vlan:ids=100,200,999 \
      [--set vlan:addresses=100:192.168.100.1/24,200:192.168.200.1/24,999:192.168.99.1/29]

На родительском интерфейсе создаются <parent>.<id> с 802.1Q-тегом;
адреса задаются, если указаны. Сохранение: ulim-vlan.service.
"""
from __future__ import annotations

import ipaddress

from modules.base import BaseModule, CheckResult, FileChange, ModulePlan

HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"
SCRIPT = "/usr/local/sbin/ulim-vlan.sh"
UNIT = "/etc/systemd/system/ulim-vlan.service"


def parse_ids(text: str) -> list[int]:
    result = []
    for chunk in str(text or "").split(","):
        chunk = chunk.strip()
        if chunk.isdigit() and 1 <= int(chunk) <= 4094:
            result.append(int(chunk))
    return result


def parse_addresses(text: str) -> dict[int, str]:
    result: dict[int, str] = {}
    for chunk in str(text or "").split(","):
        chunk = chunk.strip()
        if ":" not in chunk:
            continue
        vid, _, cidr = chunk.partition(":")
        if not vid.strip().isdigit() or not cidr.strip():
            continue
        try:
            result[int(vid)] = str(ipaddress.ip_interface(cidr.strip()))
        except ValueError:
            continue
    return result


class VlanModule(BaseModule):
    id = "vlan"
    title = "VLAN"
    description = "802.1Q подынтерфейсы"
    packages = {}
    provides = ["switching"]
    topology_keys = ["subnets"]

    def __init__(self):
        self.config_paths = [SCRIPT]
        self.service = "ulim-vlan"

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        plan.settings.update({"parent": "", "ids": "", "addresses": ""})
        plan.warnings.append(
            "Без параметров VLAN не создаются: --set vlan:parent=enp0s9 vlan:ids=100,200"
        )
        parents = [iface.name for iface in view.snapshot.interfaces.values()
                   if iface.up and iface.kind in ("ethernet", "bond", "bridge")]
        if parents:
            plan.notes.append("Родительские интерфейсы: " + ", ".join(parents))
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        parent = str(plan.settings.get("parent") or "")
        ids = parse_ids(plan.settings.get("ids", ""))
        addresses = parse_addresses(plan.settings.get("addresses", ""))
        if not parent or not ids:
            return []
        lines = []
        for vid in ids:
            iface = f"{parent}.{vid}"
            lines.append(f"ip link show {iface} >/dev/null 2>&1 || ip link add link {parent} name {iface} type vlan id {vid}")
            lines.append(f"ip link set {iface} up")
            if vid in addresses:
                lines.append(f"ip addr replace {addresses[vid]} dev {iface}")
        body = "\n".join("    " + line for line in lines)
        down_ids = " ".join(str(v) for v in ids)
        script = f"""#!/bin/sh
{HEADER}set -e
case "$1" in
up)
{body}
    ;;
down)
    for i in {down_ids}; do ip link del {parent}.$i 2>/dev/null || true; done
    ;;
esac
"""
        unit = f"""[Unit]
Description=ULIM VLAN interfaces on {parent}
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={SCRIPT} up
ExecStop={SCRIPT} down

[Install]
WantedBy=multi-user.target
"""
        return [
            FileChange(path=SCRIPT, content=script, mode=0o755, reason="скрипт VLAN"),
            FileChange(path=UNIT, content=unit, reason="юнит VLAN"),
        ]

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        plan.service_actions = ["enable", "restart"]
        return self.render(plan)

    def reconfigure(self, plan: ModulePlan) -> list[FileChange]:
        files = self.render(plan)
        plan.files = files
        return files

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        if plan is None:
            return []
        parent = str(plan.settings.get("parent") or "")
        results: list[CheckResult] = []
        for vid in parse_ids(plan.settings.get("ids", "")):
            iface = f"{parent}.{vid}"
            out = self.run(["ip", "-d", "link", "show", iface])
            ok = out.returncode == 0 and "vlan" in out.stdout.lower() and f"id {vid}" in out.stdout
            results.append(CheckResult(f"VLAN {vid} на {parent}", ok,
                                       f"{iface}" if ok else out.stderr.strip()))
        return results
