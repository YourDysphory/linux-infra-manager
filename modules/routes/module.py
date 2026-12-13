"""Статические маршруты (persist через systemd-юнит).

--set routes:add=172.16.2.0/28 via 172.16.1.1,10.9.0.0/24 via 10.9.0.1

Маршруты применяются сразу (`ip route replace`) и сохраняются скриптом
/usr/local/sbin/ulim-routes.sh + юнитом ulim-routes.service.
"""
from __future__ import annotations

import ipaddress

from modules.base import BaseModule, CheckResult, CommandAction, FileChange, ModulePlan

SCRIPT = "/usr/local/sbin/ulim-routes.sh"
UNIT = "/etc/systemd/system/ulim-routes.service"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


def parse_routes(text: str) -> list[tuple[str, str]]:
    """'CIDR via GW,...' → [(cidr, gw)]; неверные записи пропускаются."""
    result: list[tuple[str, str]] = []
    for chunk in str(text or "").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        parts = chunk.split()
        if len(parts) != 3 or parts[1].lower() != "via":
            continue
        try:
            network = ipaddress.ip_network(parts[0], strict=False)
            gateway = ipaddress.ip_address(parts[2])
        except ValueError:
            continue
        if network.version != 4 or gateway.version != 4:
            continue
        result.append((str(network), str(gateway)))
    return result


class RoutesModule(BaseModule):
    id = "routes"
    title = "Маршруты"
    description = "Статические маршруты с сохранением"
    packages = {}
    topology_keys = []

    def __init__(self):
        self.config_paths = [SCRIPT]
        self.service = "ulim-routes"

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        plan.settings["add"] = ""
        plan.warnings.append("Без параметров маршруты не добавляются: --set routes:add=CIDR via ШЛЮЗ,...")
        plan.notes.append("Сохранение: ulim-routes.service (ExecStart = скрипт с ip route)")
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        routes = parse_routes(plan.settings.get("add", ""))
        if not routes:
            return []
        lines = "\n".join(f"ip route replace {cidr} via {gw}" for cidr, gw in routes)
        script = f"""#!/bin/sh
{HEADER}set -e
{lines}
"""
        unit = f"""[Unit]
Description=ULIM static routes
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={SCRIPT}

[Install]
WantedBy=multi-user.target
"""
        return [
            FileChange(path=SCRIPT, content=script, mode=0o755, reason="маршруты"),
            FileChange(path=UNIT, content=unit, reason="юнит применения маршрутов"),
        ]

    def reconfigure(self, plan: ModulePlan) -> list[FileChange]:
        plan.commands[:] = self._commands(plan)
        files = self.render(plan)
        plan.files = files
        return files

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        plan.commands[:] = self._commands(plan)
        plan.service_actions = ["enable", "restart"]
        return self.render(plan)

    def _commands(self, plan: ModulePlan) -> list[CommandAction]:
        return [
            CommandAction(f"маршрут {cidr} через {gw}",
                          ["ip", "route", "replace", cidr, "via", gw],
                          rollback_argv=["ip", "route", "del", cidr])
            for cidr, gw in parse_routes(plan.settings.get("add", ""))
        ]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        results: list[CheckResult] = []
        for cidr, gw in parse_routes(plan.settings.get("add", "") if plan else ""):
            out = self.run(["ip", "route", "show", cidr])
            ok = out.returncode == 0 and f"via {gw}" in out.stdout
            results.append(CheckResult(f"маршрут {cidr} via {gw}", ok,
                                       out.stdout.strip().splitlines()[0] if out.stdout.strip() else out.stderr.strip()))
        return results
