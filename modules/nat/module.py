"""NAT и forwarding: сделать машину шлюзом для локальных сетей.

План:
  * включить net.ipv4.ip_forward через /etc/sysctl.d (файл, сохраняется);
  * если активен firewalld (Fedora/ALT) — masquerade через firewall-cmd;
    иначе правила nftables в отдельной таблице inet ulim_nat (её можно
    удалить целиком при откате);
  * ничего не меняет адреса и маршруты интерфейсов;
  * требует подтверждения (DeploymentEngine), как и любой сетевой конфиг.
"""
from __future__ import annotations

import ipaddress
import shutil

from core.system import run
from core.topology import Conflict
from modules.base import BaseModule, CommandAction, FileChange, ModulePlan

SYSCTL = "/etc/sysctl.d/99-ulim-forward.conf"
NFT = "/etc/nftables.d/ulim-nat.nft"
UNIT = "/etc/systemd/system/ulim-nat.service"
SERVICE = "ulim-nat"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


def _valid_zone_name(value: str) -> bool:
    return bool(value) and all(char.isalnum() or char in "_.:-" for char in value)


class NatModule(BaseModule):
    id = "nat"
    title = "NAT / forwarding"
    description = "Шлюз: ip_forward + masquerade для локальных сетей"
    packages = {"dnf": ["nftables"], "apt": ["nftables"], "default": ["nftables"]}
    provides = ["nat", "gateway"]
    topology_keys = ["subnets", "gateways", "services"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        plan.settings["forward_ports"] = ""
        primary = view.primary_interface()
        if primary is None:
            plan.conflicts.append(Conflict(
                "nat-egress-unknown", "critical",
                "Нельзя включить NAT: не удалось определить внешний интерфейс по маршруту по умолчанию",
            ))
        # Источниками NAT могут быть только активные внутренние L3-сети.
        # Не берём занятые VPN/туннельные подсети из общего графа топологии и
        # никогда не маскарадуем сам внешний интерфейс.
        excluded_kinds = {"loopback", "tun", "wireguard", "veth", "vxlan"}
        networks = sorted({
            str(ipaddress.ip_interface(f"{addr.address}/{addr.prefix}").network)
            for iface in view.lan_candidates()
            if primary is not None and iface.name != primary.name and iface.kind not in excluded_kinds
            for addr in iface.ips
            if addr.family == 4 and addr.scope == "global"
        })
        if primary is not None and not networks:
            plan.conflicts.append(Conflict(
                "nat-lan-unknown", "critical",
                "Нельзя включить NAT: не найдена активная внутренняя IPv4-сеть отдельно от внешнего интерфейса",
            ))
        plan.settings["networks"] = networks
        plan.settings["egress"] = primary.name if primary else ""
        plan.settings["firewalld"] = view.service_active("firewalld")
        systemd = bool(view.snapshot.system.initialized_systemd)
        plan.settings["systemd_nat"] = systemd and not plan.settings["firewalld"]
        forwarding = run(["sysctl", "-n", "net.ipv4.ip_forward"], timeout=5)
        previous_forwarding = forwarding.stdout.strip() if forwarding.returncode == 0 else ""
        plan.settings["previous_ip_forward"] = (
            previous_forwarding if previous_forwarding in ("0", "1") else None
        )
        if plan.settings["previous_ip_forward"] is None:
            plan.warnings.append("Не удалось определить исходное значение ip_forward; откат runtime может быть неполным")
        plan.notes.append("Внешний интерфейс: " + (primary.name if primary else "не определён"))
        plan.notes.append("Локальные сети для NAT: " + (", ".join(networks) or "нет"))
        if plan.settings["firewalld"]:
            self.service = ""
            zone = ""
            if primary:
                zone_out = run(
                    ["firewall-cmd", f"--get-zone-of-interface={primary.name}"], timeout=10
                )
                if zone_out.returncode == 0:
                    zone = zone_out.stdout.strip()
            if not _valid_zone_name(zone):
                zone_out = run(["firewall-cmd", "--get-default-zone"], timeout=10)
                if zone_out.returncode == 0:
                    zone = zone_out.stdout.strip()
            if not _valid_zone_name(zone):
                zone = "public"
            plan.settings["zone"] = zone or "public"
            runtime = run(["firewall-cmd", "--zone", plan.settings["zone"], "--query-masquerade"], timeout=10)
            permanent = run(["firewall-cmd", "--permanent", "--zone", plan.settings["zone"], "--query-masquerade"], timeout=10)
            plan.settings["masquerade_runtime"] = runtime.returncode == 0
            plan.settings["masquerade_permanent"] = permanent.returncode == 0
            plan.notes.append(
                f"firewalld активен: masquerade в зоне {plan.settings['zone']} "
                "будет включён без перезагрузки остальных правил"
            )
        else:
            if systemd:
                self.service = SERVICE
                plan.service_actions = ["enable", "restart"]
            else:
                self.service = ""
                plan.conflicts.append(Conflict(
                    "nat-persistence-unavailable", "critical",
                    "Для постоянной загрузки NAT через nftables требуется systemd",
                ))
            plan.notes.append(f"firewalld не активен: правила nftables в {NFT}")
        plan.warnings.append("Это меняет сетевую роль машины (включает forwarding) — подтвердите осознанно")
        if self._parse_forward(plan.settings.get("forward_ports")):
            plan.notes.append("Проброс портов (DNAT): " + ", ".join(
                f"{item['port']}→{item['to_addr']}:{item['to_port']}/{item['proto']}"
                for item in self._parse_forward(plan.settings.get("forward_ports"))
            ))
        plan.commands = self._commands(plan)
        return plan

    @staticmethod
    def _parse_forward(value) -> list[dict]:
        """Разобрать forward_ports: "8080:192.168.200.2:8080,2026:10.0.0.5[:22][:udp]"."""
        if not value:
            return []
        if isinstance(value, str):
            items = [part.strip() for part in value.split(",") if part.strip()]
        else:
            items = list(value)
        result = []
        for item in items:
            if isinstance(item, dict):
                result.append(item)
                continue
            parts = str(item).split(":")
            if len(parts) < 2:
                continue
            try:
                port = int(parts[0])
                to_addr = parts[1]
                to_port = int(parts[2]) if len(parts) > 2 and parts[2] else port
            except ValueError:
                continue
            proto = parts[3] if len(parts) > 3 and parts[3] in ("tcp", "udp") else "tcp"
            if not 0 < port < 65536 or not 0 < to_port < 65536 or not to_addr:
                continue
            result.append({"port": port, "to_addr": to_addr, "to_port": to_port, "proto": proto})
        return result

    def _commands(self, plan: ModulePlan) -> list[CommandAction]:
        if plan.has_blockers():
            return []
        commands = []
        if plan.settings.get("firewalld"):
            zone = str(plan.settings.get("zone", "public"))
            if not plan.settings.get("masquerade_runtime", False):
                commands.append(CommandAction(
                    "включить runtime masquerade",
                    ["firewall-cmd", "--zone", zone, "--add-masquerade"],
                    rollback_argv=["firewall-cmd", "--zone", zone, "--remove-masquerade"],
                ))
            if not plan.settings.get("masquerade_permanent", False):
                commands.append(CommandAction(
                    "сохранить masquerade постоянно",
                    ["firewall-cmd", "--permanent", "--zone", zone, "--add-masquerade"],
                    rollback_argv=["firewall-cmd", "--permanent", "--zone", zone, "--remove-masquerade"],
                ))
            for item in self._parse_forward(plan.settings.get("forward_ports")):
                spec = (f"port={item['port']}:proto={item['proto']}:"
                        f"toport={item['to_port']}:toaddr={item['to_addr']}")
                runtime = run(["firewall-cmd", "--zone", zone, f"--query-forward-port={spec}"], timeout=10)
                if runtime.returncode != 0:
                    commands.append(CommandAction(
                        f"проброс {item['port']}→{item['to_addr']}:{item['to_port']}/{item['proto']}",
                        ["firewall-cmd", "--zone", zone, f"--add-forward-port={spec}"],
                        rollback_argv=["firewall-cmd", "--zone", zone, f"--remove-forward-port={spec}"],
                    ))
                permanent = run(["firewall-cmd", "--permanent", "--zone", zone,
                                f"--query-forward-port={spec}"], timeout=10)
                if permanent.returncode != 0:
                    commands.append(CommandAction(
                        f"сохранить проброс {item['port']}→{item['to_addr']}:{item['to_port']}",
                        ["firewall-cmd", "--permanent", "--zone", zone,
                         f"--add-forward-port={spec}"],
                        rollback_argv=["firewall-cmd", "--permanent", "--zone", zone,
                                       f"--remove-forward-port={spec}"],
                    ))
        else:
            commands += [
                CommandAction("перечитать systemd-юниты", ["systemctl", "daemon-reload"],
                              rollback_argv=["systemctl", "daemon-reload"]),
            ]
        previous = plan.settings.get("previous_ip_forward")
        rollback = ["sysctl", "-w", f"net.ipv4.ip_forward={previous}"] if previous in ("0", "1") else []
        commands.append(CommandAction(
            "применить sysctl", ["sysctl", "-p", SYSCTL], rollback_argv=rollback
        ))
        return commands

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "networks" not in s or plan.has_blockers():
            return []
        files = [FileChange(
            path=SYSCTL,
            content=HEADER + "net.ipv4.ip_forward = 1\n",
            reason="включение forwarding",
        )]
        if not s.get("firewalld"):
            lines = [HEADER.rstrip(), "table inet ulim_nat {", "  chain postrouting {",
                     "    type nat hook postrouting priority srcnat; policy accept;"]
            for network in s["networks"]:
                lines.append(f"    ip saddr {network} masquerade")
            lines += ["  }"]
            forwards = self._parse_forward(s.get("forward_ports"))
            if forwards:
                lines += ["  chain prerouting {",
                          "    type nat hook prerouting priority dstnat; policy accept;"]
                for item in forwards:
                    lines.append(
                        f"    {item['proto']} dport {item['port']} dnat to "
                        f"{item['to_addr']}:{item['to_port']}"
                    )
                lines += ["  }"]
            lines += ["}"]
            files.append(FileChange(path=NFT, content="\n".join(lines) + "\n",
                                    reason="правила masquerade"))
            if s.get("systemd_nat"):
                nft = shutil.which("nft") or "/usr/sbin/nft"
                unit = (
                    "[Unit]\n"
                    "Description=ULIM NAT forwarding rules\n"
                    "Before=network-pre.target\n"
                    "Wants=network-pre.target\n\n"
                    "[Service]\n"
                    "Type=oneshot\n"
                    "RemainAfterExit=yes\n"
                    f"ExecStart={nft} -f {NFT}\n"
                    f"ExecStop=-{nft} delete table inet ulim_nat\n\n"
                    "[Install]\n"
                    "WantedBy=multi-user.target\n"
                )
                files.append(FileChange(path=UNIT, content=unit, mode=0o644,
                                        reason="автозагрузка NAT через systemd"))
        return files

    def reconfigure(self, plan: ModulePlan) -> list[FileChange]:
        plan.commands = self._commands(plan)
        return self.render(plan)

    def validate_static(self, files: list[FileChange]):
        from modules.base import CheckResult

        if not self.tool("nft") and any(f.path == NFT for f in files):
            return [CheckResult("nft -c", None, "nftables не установлен")]
        results = []
        nft = next((f for f in files if f.path == NFT), None)
        if nft is not None:
            import tempfile
            from pathlib import Path

            with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as fh:
                fh.write(nft.content)
                tmp = fh.name
            try:
                out = self.run(["nft", "-c", "-f", tmp])
            finally:
                Path(tmp).unlink(missing_ok=True)
            results.append(CheckResult("nft -c", out.returncode == 0,
                                       (out.stdout + out.stderr).strip()[-300:]))
        return results

    def health(self, plan: ModulePlan | None = None):
        from core.system import run
        from modules.base import CheckResult

        results = []
        out = run(["sysctl", "-n", "net.ipv4.ip_forward"], timeout=5)
        results.append(CheckResult("ip_forward", out.stdout.strip() == "1", out.stdout.strip()))
        if plan and plan.settings.get("firewalld"):
            zone = str(plan.settings.get("zone", "public"))
            runtime = run(["firewall-cmd", "--zone", zone, "--query-masquerade"], timeout=10)
            permanent = run(["firewall-cmd", "--permanent", "--zone", zone, "--query-masquerade"], timeout=10)
            results.append(CheckResult(
                "firewalld masquerade", runtime.returncode == 0 and permanent.returncode == 0,
                f"runtime={'да' if runtime.returncode == 0 else 'нет'}, "
                f"permanent={'да' if permanent.returncode == 0 else 'нет'}",
            ))
            for item in self._parse_forward(plan.settings.get("forward_ports")):
                spec = (f"port={item['port']}:proto={item['proto']}:"
                        f"toport={item['to_port']}:toaddr={item['to_addr']}")
                query = run(["firewall-cmd", "--zone", zone,
                             f"--query-forward-port={spec}"], timeout=10)
                results.append(CheckResult(
                    f"проброс {item['port']}→{item['to_addr']}:{item['to_port']}",
                    query.returncode == 0, spec))
        elif self.tool("nft"):
            out = run(["nft", "list", "table", "inet", "ulim_nat"], timeout=10)
            results.append(CheckResult("таблица ulim_nat", out.returncode == 0,
                                       out.stderr.strip()[:200]))
            forwards = self._parse_forward(plan.settings.get("forward_ports")) if plan else []
            if forwards:
                text = out.stdout or ""
                missing = [item for item in forwards
                           if f"dnat to {item['to_addr']}:{item['to_port']}" not in text]
                results.append(CheckResult("dnat-правила", not missing,
                                           "все на месте" if not missing
                                           else f"нет: {len(missing)}"))
        return results
