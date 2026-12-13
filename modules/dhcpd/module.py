"""dhcpd (ISC DHCP): DHCP-сервер локальной сети.

Диапазон и шлюз считаются от реальной подсети интерфейса; занятые адреса
исключаются. Одновременно с dnsmasq не используется (конфликт в каталоге).
"""
from __future__ import annotations

import ipaddress
import tempfile
from pathlib import Path

from core.topology import Conflict
from modules.base import BaseModule, CheckResult, FileChange, ModulePlan, find_free_range

CONFIG = "/etc/dhcp/dhcpd.conf"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


class DhcpdModule(BaseModule):
    id = "dhcpd"
    title = "DHCP-сервер (ISC)"
    description = "DHCP-сервер dhcpd"
    packages = {
        "dnf": ["dhcp-server"],
        "apt": ["isc-dhcp-server"],
        "alt": ["dhcp-server"],
        "default": ["dhcp-server"],
    }
    service = "dhcpd"
    config_paths = [CONFIG]
    provides = ["dhcp"]
    ports = [(67, "udp")]
    conflicts = ["dnsmasq"]
    topology_keys = ["subnets", "gateways", "ports", "dhcp"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        candidates = view.lan_candidates()
        if not candidates:
            plan.conflicts.append(Conflict(
                "no-lan-interface", "critical", "Нет UP-интерфейса с IPv4 для DHCP",
            ))
            return plan
        iface = candidates[0]
        v4 = [a for a in iface.ipv4() if a.scope == "global"]
        if not v4:
            return plan
        address = v4[0]
        network = ipaddress.ip_network(address.cidr, strict=False)
        reserved = view.occupied_addresses(iface.name) | {address.address} | set(view.gateways())
        dhcp_range = find_free_range(network, reserved)
        if dhcp_range is None:
            plan.warnings.append("Не найден свободный диапазон адресов")
            return plan
        plan.settings.update({
            "interface": iface.name,
            "subnet": str(network),
            "netmask": str(network.netmask),
            "address": address.address,
            "range_start": str(dhcp_range[0]),
            "range_end": str(dhcp_range[1]),
            "gateway": address.address,
            "domain": (view.snapshot.system.hostname.split(".", 1)[1]
                       if "." in view.snapshot.system.hostname else "lan"),
        })
        # DNS клиентам: локальный DNS, если его готовит другой модуль плана
        if ("udp", 53) in view.planned_ports:
            plan.settings["dns"] = address.address
            plan.notes.append(f"DNS для клиентов: {address.address} (сервер из плана)")
        else:
            upstream = view.upstream_dns()
            plan.settings["dns"] = upstream[0] if upstream else address.address
            plan.notes.append(f"DNS для клиентов: {plan.settings['dns']} (внешний: локальный DNS не выбран)")
        if view.has_dhcp_server():
            plan.conflicts.append(Conflict(
                "dhcp-conflict", "warning",
                f"udp/67 уже слушает {view.dhcp_owner() or 'неизвестный процесс'}: второй DHCP на сеть не вешать",
            ))
        plan.notes.append(f"Диапазон: {dhcp_range[0]}–{dhcp_range[1]} в {network}")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "range_start" not in s:
            return []
        content = HEADER + f"""default-lease-time 600;
max-lease-time 7200;
authoritative;

subnet {s['subnet'].split('/')[0]} netmask {s['netmask']} {{
    range {s['range_start']} {s['range_end']};
    option routers {s['gateway']};
    option domain-name-servers {s['dns']};
    option domain-name "{s['domain']}";
}}
"""
        return [FileChange(path=CONFIG, content=content, reason="конфигурация dhcpd")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        binary = self.tool("dhcpd")
        if not binary:
            return [CheckResult("dhcpd -t", None, "dhcpd не установлен (проверка после установки)")]
        conf = next((f for f in files if f.path == CONFIG), None)
        if conf is None:
            return []
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write(conf.content)
            tmp = fh.name
        try:
            out = self.run([binary, "-t", "-cf", tmp])
        finally:
            Path(tmp).unlink(missing_ok=True)
        return [CheckResult("dhcpd -t", out.returncode == 0, (out.stdout + out.stderr).strip()[-400:])]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        return [validator.service("dhcpd"), validator.udp_listener(67)]
