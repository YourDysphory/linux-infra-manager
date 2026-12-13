"""FRR: базовая маршрутизация и OSPF только по подтверждению.

Что делает модуль:
  * находит UP-интерфейсы с IPv4 и существующие маршруты;
  * пишет базовый /etc/frr/frr.conf (hostname, логирование, zebra/staticd);
  * предлагает сети для OSPF, но НЕ включает OSPF без явного подтверждения
    (enable_ospf=False по умолчанию; включается ключом --ospf в CLI);
  * не меняет ip_forward и не трогает существующие маршруты.
"""
from __future__ import annotations

import tempfile
from pathlib import Path

from core.topology import Conflict
from modules.base import BaseModule, CheckResult, FileChange, ModulePlan, read_text

CONFIG = "/etc/frr/frr.conf"
DAEMONS = "/etc/frr/daemons"
HEADER = "! Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


def ospf_candidates(view) -> list[str]:  # noqa: ANN001
    """Подсети, которые имеет смысл анонсировать по OSPF (все глобальные IPv4)."""
    nets = []
    for iface in view.interfaces():
        if iface.kind == "loopback" or not iface.up:
            continue
        for addr in iface.ipv4():
            if addr.scope == "global" and str(addr.network) not in nets:
                nets.append(str(addr.network))
    return nets


class FrrModule(BaseModule):
    id = "frr"
    title = "FRR"
    description = "Маршрутизация (zebra, staticd, OSPF по подтверждению)"
    packages = {"dnf": ["frr"], "apt": ["frr"], "default": ["frr"]}
    service = "frr"
    config_paths = [CONFIG]
    provides = ["routing"]
    ports: list[tuple[int, str]] = []
    topology_keys = ["subnets", "gateways", "routes"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        ifaces = [i for i in view.interfaces() if i.up and i.kind != "loopback"]
        if not ifaces:
            plan.conflicts.append(Conflict(
                "no-interfaces", "critical", "Нет UP-интерфейсов для маршрутизации",
            ))
            return plan
        plan.settings["interfaces"] = [i.name for i in ifaces]
        plan.settings["networks"] = ospf_candidates(view)
        addresses = [
            a.address for i in ifaces for a in i.ipv4() if a.scope == "global"
        ]
        plan.settings["router_id"] = addresses[0] if addresses else "0.0.0.0"
        plan.settings["enable_ospf"] = False
        plan.settings["hostname"] = view.snapshot.system.hostname
        plan.settings["default_gateway"] = view.default_gateway()
        plan.notes.append("Интерфейсы: " + ", ".join(plan.settings["interfaces"]))
        if plan.settings["networks"]:
            plan.notes.append(
                "OSPF предложен для сетей: " + ", ".join(plan.settings["networks"])
                + " (не включается без подтверждения: --set frr:enable_ospf=true)"
            )
        if plan.settings["default_gateway"]:
            plan.notes.append(f"Маршрут по умолчанию через {plan.settings['default_gateway']}")
        if not view.port_free(89, "tcp"):
            plan.notes.append(f"tcp/89 уже слушается ({view.port_owner(89, 'tcp')}): OSPF уже работает")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "interfaces" not in s:
            return []
        lines = [HEADER.rstrip(), "frr defaults traditional",
                 f"hostname {s.get('hostname') or 'ulim'}",
                 "log syslog informational",
                 "service integrated-vtysh-config",
                 "!", "! zebra: интерфейсы видны FRR, адреса не меняются"]
        for name in s["interfaces"]:
            lines += [f"interface {name}", "!", ]
        lines += ["! ip_forward не меняется: это отдельное решение админа", ""]
        if s.get("enable_ospf") and s.get("networks"):
            lines += ["router ospf", " ospf router-id " + str(s.get("router_id") or "0.0.0.0")]
            for net in s["networks"]:
                lines.append(f" network {net} area 0")
            lines.append("!")
        return [FileChange(path=CONFIG, content="\n".join(lines) + "\n",
                           reason="базовая конфигурация FRR")]

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        # Если OSPF включен, нужно включить ospfd в daemons
        if plan.settings.get("enable_ospf"):
            files = self.render(plan)
            # Проверяем, есть ли файл daemons и включен ли ospfd
            daemons_content = read_text(DAEMONS)
            if "ospfd=no" in daemons_content:
                # Заменяем ospfd=no на ospfd=yes
                new_content = daemons_content.replace("ospfd=no", "ospfd=yes")
                files.append(FileChange(
                    path=DAEMONS,
                    content=new_content,
                    reason="включение ospfd для OSPF"
                ))
            return files
        return self.render(plan)

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        vtysh = self.tool("vtysh")
        if not vtysh:
            return [CheckResult("vtysh --dryrun", None, "FRR не установлен (проверка после установки)")]
        conf = next((f for f in files if f.path == CONFIG), None)
        if conf is None:
            return []
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write(conf.content)
            tmp = fh.name
        try:
            out = self.run([vtysh, "--dryrun", "-f", tmp])
            if out.returncode == 127 or "invalid option" in (out.stderr or "").lower():
                return [CheckResult("vtysh --dryrun", None, "vtysh без поддержки --dryrun")]
        finally:
            Path(tmp).unlink(missing_ok=True)
        return [CheckResult("vtysh --dryrun", out.returncode == 0, (out.stdout + out.stderr).strip()[:500])]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service("frr")]
        if self.tool("vtysh"):
            out = self.run(["vtysh", "-c", "show version"])
            results.append(CheckResult("vtysh отвечает", out.returncode == 0,
                                       out.stdout.splitlines()[0] if out.stdout else out.stderr.strip()))
        if plan and plan.settings.get("enable_ospf"):
            results.append(CheckResult(
                "OSPF (proto 89)", None, "проверяется вручную: ip proto 89 не слушается как порт"))
        return results
