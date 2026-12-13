"""BIND: DNS-сервер для локальной сети.

План:
  * зона берётся из FQDN машины (или lan), адрес — с LAN-интерфейса;
  * прямая зона + обратная (для /24) с A/PTR записями хоста;
  * конфиг-фрагмент зон пишется отдельно (include в named.conf делается
    администратором: путь основного конфига зависит от дистрибутива);
  * занятый udp/53 (кроме named) — предупреждение.
"""
from __future__ import annotations

import datetime
import ipaddress
import re
import tempfile
from pathlib import Path

from core.topology import Conflict
from modules.base import BaseModule, CheckResult, FileChange, ModulePlan, read_text

ZONE_CONF = "/etc/named/ulim-zone.conf"
ZONE_FILE = "/var/named/ulim.zone.db"
REV_FILE = "/var/named/ulim.zone.rev"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


def named_layout() -> dict[str, str]:
    """Пути named с учётом chroot.

    ALT запускает named в chroot /var/lib/bind: и named.conf, и файлы зон
    должны лежать внутри него, а include в конфиге указывает путь, видимый
    изнутри chroot. Ключи zone_*/named_conf - «внутренние» пути,
    prefix - корень chroot на хосте (хост-путь = prefix + внутренний).
    """
    chroot = Path("/var/lib/bind")
    if (chroot / "etc" / "named.conf").is_file():
        return {
            "prefix": str(chroot),
            "named_conf": "/etc/named.conf",
            "zone_conf": "/etc/bind/ulim-zone.conf",
            "zone_file": "/etc/bind/zone/ulim.zone.db",
            "rev_file": "/etc/bind/zone/ulim.zone.rev",
        }
    conf = next(
        (path for path in ("/etc/named.conf", "/etc/bind/named.conf.local", "/etc/named.conf.local")
         if Path(path).is_file()),
        "",
    )
    return {
        "prefix": "",
        "named_conf": conf,
        "zone_conf": ZONE_CONF,
        "zone_file": ZONE_FILE,
        "rev_file": REV_FILE,
    }


def reverse_zone(network: ipaddress.IPv4Network) -> str | None:
    """Обратная зона для /24 (класс C). Для других масок None."""
    if network.prefixlen != 24:
        return None
    octets = str(network.network_address).split(".")[:3]
    return ".".join(reversed(octets)) + ".in-addr.arpa"


def parse_records(text: str) -> list[tuple[str, str]]:
    """'имя:адрес,...' → [(имя, адрес)]; неверные записи пропускаются."""
    result: list[tuple[str, str]] = []
    for chunk in str(text or "").split(","):
        chunk = chunk.strip()
        if ":" not in chunk:
            continue
        name, _, address = chunk.partition(":")
        name, address = name.strip(), address.strip()
        if not name:
            continue
        try:
            ipaddress.ip_address(address)
        except ValueError:
            continue
        result.append((name, address))
    return result


def zone_records(domain: str, hostname: str, address: str, serial: int,
                 records: list[tuple[str, str]] | None = None) -> str:
    short = hostname.split(".", 1)[0] or hostname
    extra = "".join(f"{name:<8} IN A   {ip}\n" for name, ip in records or [])
    return f"""$TTL 3600
@   IN  SOA ns1.{domain}. root.{domain}. (
        {serial} ; serial
        3600       ; refresh
        900        ; retry
        604800     ; expire
        86400 )    ; minimum
@       IN  NS   ns1.{domain}.
ns1     IN  A    {address}
{short:<8} IN A   {address}
{extra}"""


def reverse_records(network: ipaddress.IPv4Network, hostname: str, address: str, serial: int,
                    records: list[tuple[str, str]] | None = None) -> str:
    zone = reverse_zone(network) or ""
    last = address.rsplit(".", 1)[-1]
    short = hostname.split(".", 1)[0] or hostname
    extra = ""
    for name, ip in records or []:
        try:
            ip_obj = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if ip_obj in network:
            extra += f"{ip.rsplit('.', 1)[-1]} IN PTR {name}.\n"
    return f"""$TTL 3600
@   IN  SOA ns1.{zone}. root.{zone}. (
        {serial} 3600 900 604800 86400 )
@   IN  NS   ns1.{zone}.
ns1 IN  A    {address}
{last} IN PTR {short}.
{extra}"""


def zone_from_soa(content: str) -> str:
    """Имя зоны из строки SOA (ns1.example.com. → example.com)."""
    for line in content.splitlines():
        if "SOA" in line:
            name = line.split("SOA", 1)[1].split()[0].strip(".")
            return ".".join(name.split(".")[1:])
    return ""


class BindModule(BaseModule):
    id = "bind"
    title = "BIND"
    description = "DNS-сервер (named)"
    packages = {
        "dnf": ["bind", "bind-utils"],
        "apt": ["bind9", "bind9-utils", "bind9-dnsutils"],
        "alt": ["bind"],
        "default": ["bind", "bind-utils"],
    }
    provides = ["dns"]
    ports = [(53, "udp"), (53, "tcp")]
    conflicts = ["dnsmasq"]
    topology_keys = ["subnets", "ports"]

    def __init__(self):
        # ALT: bind.service; Fedora/Debian: named
        self.service = self.detect_service("named", "bind")
        layout = named_layout()
        self.prefix = layout["prefix"]
        self.named_conf = layout["named_conf"]
        self.zone_conf = layout["zone_conf"]   # путь внутри named
        self.zone_file = layout["zone_file"]
        self.rev_file = layout["rev_file"]
        self.config_paths = [self.host(path) for path in
                             (self.zone_conf, self.zone_file, self.rev_file)]

    def host(self, inside: str) -> str:
        """Хост-путь для пути, видимого named (с учётом chroot)."""
        return f"{self.prefix}{inside}"

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        # пакет только что установлен: named.conf и chroot могли появиться
        self.service = self.detect_service("named", "bind")
        layout = named_layout()
        self.prefix = layout["prefix"]
        self.named_conf = layout["named_conf"]
        self.zone_conf = layout["zone_conf"]
        self.zone_file = layout["zone_file"]
        self.rev_file = layout["rev_file"]
        self.config_paths = [self.host(path) for path in
                             (self.zone_conf, self.zone_file, self.rev_file)]
        return super().prepare_apply(plan)

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        candidates = view.lan_candidates()
        if not candidates:
            plan.conflicts.append(Conflict(
                "no-lan-interface", "critical", "Нет UP-интерфейса с IPv4 для DNS-зоны",
            ))
            return plan
        iface = candidates[0]
        v4 = [a for a in iface.ipv4() if a.scope == "global"]
        if not v4:
            return plan
        address = v4[0]
        hostname = view.snapshot.system.hostname
        domain = hostname.split(".", 1)[1] if "." in hostname else "lan"
        plan.settings.update({
            "zone": domain,
            "hostname": hostname,
            "interface": iface.name,
            "address": address.address,
            "subnet": str(address.network),
            "reverse": reverse_zone(ipaddress.ip_network(address.cidr, strict=False)) or "",
            "records": "",
        })
        owner = view.port_owner(53, "udp")
        if owner and owner not in ("named", "bind"):
            plan.conflicts.append(Conflict(
                "dns-port-conflict", "warning",
                f"udp/53 занят ({owner}): named не сможет слушать 53, пока тот работает",
            ))
        plan.notes.append(f"Зона {domain}, сервер {address.address}")
        if plan.settings["reverse"]:
            plan.notes.append(f"Обратная зона: {plan.settings['reverse']}")
        if self.named_conf:
            plan.notes.append(f"include \"{self.zone_conf}\" будет добавлен в "
                              f"{self.host(self.named_conf)}")
        else:
            plan.warnings.append(
                f"named.conf не найден: подключите include \"{self.zone_conf}\" вручную")
        if self.prefix:
            plan.notes.append(f"named работает в chroot {self.prefix}: файлы пишутся внутрь")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "zone" not in s:
            return []
        serial = int(datetime.datetime.now().strftime("%Y%m%d%H"))
        network = ipaddress.ip_network(s["subnet"], strict=False)
        files = [
            FileChange(
                path=self.host(self.zone_conf),
                content=HEADER + f'''zone "{s['zone']}" {{
    type primary;
    file "{self.zone_file}";
    allow-update {{ none; }};
}};
''' + (f'''zone "{s['reverse']}" {{
    type primary;
    file "{self.rev_file}";
    allow-update {{ none; }};
}};
''' if s.get("reverse") else ""),
                reason="фрагмент зон BIND",
            ),
            FileChange(
                path=self.host(self.zone_file),
                content=zone_records(s["zone"], s["hostname"], s["address"], serial,
                                     parse_records(s.get("records", ""))),
                reason="прямая зона",
            ),
        ]
        if s.get("reverse"):
            files.append(FileChange(
                path=self.host(self.rev_file),
                content=reverse_records(network, s["hostname"], s["address"], serial,
                                        parse_records(s.get("records", ""))),
                reason="обратная зона",
            ))
        if self.named_conf:
            conf = self.host(self.named_conf)
            include = f'include "{self.zone_conf}";'
            current = read_text(conf)
            updated = current
            reasons = []
            if include not in updated:
                updated = updated.rstrip("\n") + f"\n\n// ULIM: зоны\n{include}\n"
                reasons.append("подключение зоны ULIM")
            if updated != current:
                files.append(FileChange(path=conf, content=updated,
                                        reason="named.conf: " + ", ".join(reasons)))
        address = str(s.get("address") or "")
        if address:
            # named по умолчанию слушает только 127.0.0.1. В ALT listen-on
            # лежит в options.conf (include из named.conf), в других
            # дистрибутивах - в самом named.conf: правим там, где он есть.
            candidates = [self.host("/etc/options.conf")] if self.prefix else []
            candidates.append(self.host(self.named_conf) if self.named_conf else "")
            for path in candidates:
                if not path or not Path(path).is_file():
                    continue
                text = read_text(path)
                match = re.search(r"listen-on\s*\{([^}]*)\};", text)
                if not match:
                    continue
                if address in match.group(1):
                    break
                updated = re.sub(
                    r"listen-on\s*\{([^}]*)\};",
                    lambda m: f"listen-on {{ {m.group(1).strip()} {address}; }};",
                    text, count=1,
                )
                files.append(FileChange(path=path, content=updated,
                                        reason=f"listen-on {address}"))
                break
        return files

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        tool = self.tool("named-checkzone")
        if not tool:
            return [CheckResult("named-checkzone", None, "bind-utils не установлены")]
        results = []
        zone_paths = (self.host(self.zone_file), self.host(self.rev_file))
        for change in files:
            if change.path not in zone_paths:
                continue
            domain = zone_from_soa(change.content)
            with tempfile.NamedTemporaryFile("w", suffix=".db", delete=False) as fh:
                fh.write(change.content)
                tmp = fh.name
            try:
                out = self.run([tool, domain or "lan", tmp])
            finally:
                Path(tmp).unlink(missing_ok=True)
            results.append(CheckResult(
                f"named-checkzone {change.path}", out.returncode == 0,
                (out.stdout + out.stderr).strip()[:400],
            ))
        return results

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service(self.service), validator.udp_listener(53)]
        if plan and plan.settings.get("address"):
            # named в ALT по умолчанию слушает только 127.0.0.1: спрашиваем его,
            # а не LAN-адрес (там ответит кто угодно другой, напр. dnsmasq).
            # Сама зона может не иметь A-записи: проверяем ns1.<зона>.
            zone = plan.settings.get("zone", "lan")
            results.append(validator.dns("127.0.0.1", f"ns1.{zone}"))
            if plan.settings.get("address"):
                results.append(validator.dns(plan.settings["address"], f"ns1.{zone}"))
        return results
