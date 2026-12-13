"""GRE / IP-in-IP туннель между узлами.

--set gre:local=172.16.1.2 --set gre:remote=172.16.2.2 \
      --set gre:address=10.10.0.1/30 [gre:mode=gre|ipip] [gre:name=ulim-gre]

Туннель поднимается скриптом и переживает перезагрузку через
ulim-tunnel.service (ip tunnel add + link up + адрес).
"""
from __future__ import annotations

import ipaddress

from modules.base import BaseModule, CheckResult, FileChange, ModulePlan

HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"
MODES = {"gre": "gre", "ipip": "ipip", "ip-in-ip": "ipip", "ipip6": "ipip"}


class GreModule(BaseModule):
    id = "gre"
    title = "Туннель GRE/IP-in-IP"
    description = "Инкапсуляция между двумя узлами"
    packages = {}
    provides = ["tunnel"]
    topology_keys = ["subnets"]

    def __init__(self):
        self.config_paths = ["/usr/local/sbin/ulim-tunnel.sh"]
        self.service = "ulim-tunnel"

    def _values(self, plan: ModulePlan) -> dict:
        s = plan.settings
        name = str(s.get("name") or "ulim-gre")
        mode = MODES.get(str(s.get("mode") or "gre").lower(), "gre")
        return {"name": name, "mode": mode,
                "local": str(s.get("local") or ""), "remote": str(s.get("remote") or ""),
                "address": str(s.get("address") or "")}

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        plan.settings.update({"name": "ulim-gre", "mode": "gre", "local": "", "remote": "", "address": ""})
        plan.warnings.append(
            "Без параметров туннель не создаётся: --set gre:local=... gre:remote=... gre:address=..."
        )
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        v = self._values(plan)
        if not (v["local"] and v["remote"] and v["address"]):
            return []
        try:
            ipaddress.ip_address(v["local"])
            ipaddress.ip_address(v["remote"])
            ipaddress.ip_interface(v["address"])
        except ValueError:
            return []
        script_path = "/usr/local/sbin/ulim-tunnel.sh"
        script = f"""#!/bin/sh
{HEADER}set -e
case "$1" in
up)
    ip link show {v['name']} >/dev/null 2>&1 && ip link del {v['name']}
    ip tunnel add {v['name']} mode {v['mode']} local {v['local']} remote {v['remote']} ttl 255
    ip link set {v['name']} up
    ip addr add {v['address']} dev {v['name']} || true
    ;;
down)
    ip link del {v['name']} 2>/dev/null || true
    ;;
esac
"""
        unit = f"""[Unit]
Description=ULIM tunnel {v['name']} ({v['mode']})
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={script_path} up
ExecStop={script_path} down

[Install]
WantedBy=multi-user.target
"""
        return [
            FileChange(path=script_path, content=script, mode=0o755, reason="скрипт туннеля"),
            FileChange(path="/etc/systemd/system/ulim-tunnel.service", content=unit,
                       reason="юнит туннеля"),
        ]

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        plan.service_actions = ["enable", "restart"]
        plan.packages = []
        return self.render(plan)

    def reconfigure(self, plan: ModulePlan) -> list[FileChange]:
        files = self.render(plan)
        plan.files = files
        return files

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        if plan is None:
            return []
        v = self._values(plan)
        if not v["name"]:
            return []
        results: list[CheckResult] = []
        out = self.run(["ip", "-d", "link", "show", v["name"]])
        text = out.stdout
        results.append(CheckResult(f"интерфейс {v['name']}", out.returncode == 0,
                                   text.splitlines()[0] if text else out.stderr.strip()))
        if out.returncode == 0:
            results.append(CheckResult(f"режим {v['mode']}", v["mode"] in text.splitlines()[0] if text else False,
                                       "mode " + v["mode"]))
        if v["address"]:
            addr = ipaddress.ip_interface(v["address"]).ip
            addr_out = self.run(["ip", "-4", "addr", "show", "dev", v["name"]])
            results.append(CheckResult(f"адрес {addr} на {v['name']}", str(addr) in addr_out.stdout,
                                       str(addr)))
        return results
