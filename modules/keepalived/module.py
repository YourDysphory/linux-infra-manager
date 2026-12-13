"""keepalived: плавающий IP (VIP) и VRRP для отказоустойчивости.

План:
  * VIP выбирается в LAN-подсети как свободный адрес (не занят соседями);
  * virtual_router_id выводится из VIP (одинаковый на узлах с тем же VIP);
  * state BACKUP + priority 100: на втором узле поставьте priority меньше;
  * блок vrrp_instance вставляется между маркерами ULIM, остальной
    keepalived.conf сохраняется.
"""
from __future__ import annotations

import ipaddress
import re
import time

from modules.base import BaseModule, CheckResult, FileChange, ModulePlan, merge_managed_block, read_text

CONFIG = "/etc/keepalived/keepalived.conf"
def comment_dead_instances(text: str, missing: set[str]) -> str:
    """Закомментировать vrrp_instance с интерфейсами, которых нет в системе.

    Дистрибутивы кладут в keepalived.conf образец (ALT: VI_1 на eth0), из-за
    которого служба не запускается вообще. Такой блок мёртвый: комментируем
    с пометкой ULIM, настоящие блоки не трогаем.
    """
    lines = text.splitlines()
    result: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if not re.match(r"\s*vrrp_instance\s+\S+\s*\{", line):
            result.append(line)
            i += 1
            continue
        depth = line.count("{") - line.count("}")
        block = [line]
        j = i + 1
        while j < len(lines) and depth > 0:
            depth += lines[j].count("{") - lines[j].count("}")
            block.append(lines[j])
            j += 1
        ifaces = {found for item in block
                  for found in re.findall(r"^\s*interface\s+(\S+)", item)}
        dead = ifaces & missing
        if dead:
            result.append(f"# ULIM: блок отключён - интерфейса {', '.join(sorted(dead))} нет")
            result.extend("# " + item for item in block)
        else:
            result.extend(block)
        i = j
    return "\n".join(result) + ("\n" if text.endswith("\n") else "")


HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


def choose_vip(network: ipaddress.IPv4Network, occupied: set[str]) -> ipaddress.IPv4Address | None:
    """Свободный адрес из верхней части подсети (для VIP)."""
    occupied_ips = set()
    for text in occupied:
        try:
            occupied_ips.add(ipaddress.ip_address(text))
        except ValueError:
            continue
    if network.prefixlen < 31:
        first = int(network.network_address) + 1
        last = int(network.broadcast_address) - 1
    else:
        first = int(network.network_address)
        last = int(network.broadcast_address)
    for value in range(last, max(first - 1, last - 50), -1):
        ip = ipaddress.IPv4Address(value)
        if ip not in occupied_ips:
            return ip
    return None


class KeepalivedModule(BaseModule):
    id = "keepalived"
    title = "Keepalived"
    description = "Отказоустойчивость: VIP и VRRP"
    packages = {"dnf": ["keepalived"], "apt": ["keepalived"], "default": ["keepalived"]}
    service = "keepalived"
    config_paths = [CONFIG]
    provides = ["ha"]
    ports: list[tuple[int, str]] = []
    topology_keys = ["subnets", "ports"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        candidates = view.lan_candidates()
        if not candidates:
            plan.warnings.append("Нет LAN-интерфейса с IPv4: VIP некуда назначить")
            return plan
        iface = candidates[0]
        v4 = [a for a in iface.ipv4() if a.scope == "global"]
        if not v4:
            return plan
        network = ipaddress.ip_network(v4[0].cidr, strict=False)
        vip = choose_vip(network, view.occupied_addresses(iface.name))
        if vip is None:
            plan.warnings.append("Нет свободного адреса для VIP")
            return plan
        plan.settings.update({
            "interface": iface.name,
            "vip": str(vip),
            "prefix": network.prefixlen,
            "router_id": int(str(vip).rsplit(".", 1)[-1]) or 1,
            "priority": 100,
        })
        plan.notes.append(f"VIP: {vip}/{network.prefixlen} на {iface.name} (свободен)")
        plan.notes.append(f"virtual_router_id {plan.settings['router_id']}: одинаковый на всех узлах с этим VIP")
        plan.notes.append("На втором узле: state BACKUP, priority меньше 100")
        existing = read_text(CONFIG)
        dead = sorted({name for name in re.findall(r"^\s*interface\s+(\S+)", existing, re.MULTILINE)
                       if name not in view.snapshot.interfaces})
        if dead:
            plan.settings["foreign_ifaces"] = dead
            plan.warnings.append(
                f"в существующем {CONFIG} есть блоки с несуществующими интерфейсами "
                f"({', '.join(dead)}): они будут закомментированы, иначе служба не запустится"
            )
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "vip" not in s:
            return []
        block = f"""vrrp_instance ULIM {{
    state BACKUP
    interface {s['interface']}
    virtual_router_id {s['router_id']}
    priority {s['priority']}
    advert_int 1
    virtual_ipaddress {{
        {s['vip']}/{s['prefix']}
    }}
}}"""
        original = read_text(CONFIG)
        # пакет ALT кладёт vrrp_garp_interval 0 / vrrp_gna_interval 0 -
        # keepalived новых версий их не принимает и не стартует.
        original = "\n".join(
            line for line in original.splitlines()
            if not re.match(r"\s*vrrp_(garp|gna)_interval\s+0\s*$", line)
        ) + "\n"
        if s.get("foreign_ifaces"):
            original = comment_dead_instances(original, set(s["foreign_ifaces"]))
        content = merge_managed_block(original, self.id, block)
        return [FileChange(path=CONFIG, content=content, mode=0o600, reason="VRRP-инстанс ULIM")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        binary = self.tool("keepalived")
        if not binary:
            return [CheckResult("keepalived -t", None, "keepalived не установлен")]
        conf = next((f for f in files if f.path == CONFIG), None)
        if conf is None:
            return []
        import tempfile
        from pathlib import Path

        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write(conf.content)
            tmp = fh.name
        try:
            out = self.run([binary, "-t", "-f", tmp])
        finally:
            Path(tmp).unlink(missing_ok=True)
        detail = (out.stdout + out.stderr).strip()
        if out.returncode != 0 and ("unknown option" in detail.lower() or "invalid option" in detail.lower()):
            return [CheckResult("keepalived -t", None, "keepalived без поддержки -t")]
        if out.returncode != 0:
            # чужой (дистрибутивный) keepalived.conf может содержать
            # vrrp_garp_interval 0, который новые версии отвергают: это не наш блок
            bad = [line for line in detail.splitlines() if "invalid" in line.lower()]
            foreign = [line for line in bad
                       if "vrrp_garp_interval" in line or "vrrp_gna_interval" in line]
            if bad and len(foreign) == len(bad):
                return [CheckResult("keepalived -t", None,
                                    "недопустимые значения (0) в существующем keepalived.conf, "
                                    "не блок ULIM: поправьте строки vrrp_garp_interval/vrrp_gna_interval")]
        return [CheckResult("keepalived -t", out.returncode == 0, detail[-300:])]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service("keepalived")]
        if plan and plan.settings.get("vip"):
            # BACKUP становится MASTER через несколько секунд (3×advert_int)
            out = None
            for _ in range(12):
                out = self.run(["ip", "addr", "show", "dev", plan.settings["interface"]])
                if plan.settings["vip"] in out.stdout:
                    break
                time.sleep(1)
            results.append(CheckResult(
                f"VIP {plan.settings['vip']}", plan.settings["vip"] in out.stdout,
                "назначен" if plan.settings["vip"] in out.stdout else "не назначен",
            ))
        return results
