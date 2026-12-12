"""Network Discovery: реальное состояние сети и системы.

Источники (только фактические данные, без догадок):
  * iproute2: `ip -j addr`, `ip -d -j link`, `ip -j route`, `ip -j neigh`;
  * `ss -H -tulpn`         — слушающие порты и процессы;
  * `systemctl`           — запущенные службы;
  * `resolvectl dns` / /etc/resolv.conf — DNS-серверы;
  * /sys/class/net/<if>   — скорость, признак Wi-Fi, виртуальность;
  * /etc/os-release       — дистрибутив.

Чего нет в данных — того нет и в модели: пустое значение означает
«неизвестно», а не выдуманное. Парсеры вынесены в чистые функции,
их проверяют тесты на фикстурах.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from core.system import SystemInfo, detect_system, run, which

log = logging.getLogger("ulim.discovery")

SYS_NET = Path("/sys/class/net")


# ---------------------------------------------------------------- модели
@dataclass(frozen=True)
class IpAddr:
    """IP-адрес интерфейса."""

    address: str
    prefix: int
    family: int  # 4 или 6
    scope: str = "global"
    dynamic: bool = False  # адрес получен автоматически (DHCP/SLAAC)
    secondary: bool = False

    @property
    def cidr(self) -> str:
        return f"{self.address}/{self.prefix}"

    @property
    def network(self) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
        return ipaddress.ip_network(self.cidr, strict=False)


@dataclass
class Interface:
    """Сетевой интерфейс, как его видит ядро."""

    name: str
    kind: str = "unknown"  # ethernet|wifi|bridge|vlan|bond|wireguard|tun|veth|loopback|...
    state: str = "UNKNOWN"  # UP|DOWN|UNKNOWN
    mac: str = ""
    mtu: int = 0
    speed: str = ""
    ips: list[IpAddr] = field(default_factory=list)
    master: str | None = None
    parent: str | None = None
    vlan_id: int | None = None
    is_virtual: bool = False

    @property
    def up(self) -> bool:
        return self.state.upper() == "UP"

    @property
    def dhcp(self) -> bool:
        return any(a.dynamic for a in self.ips)

    def ipv4(self) -> list[IpAddr]:
        return [a for a in self.ips if a.family == 4]

    def ipv6(self) -> list[IpAddr]:
        return [a for a in self.ips if a.family == 6]

    def subnets(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        """Подсети адресов (без link-local/host-скоупа)."""
        result = []
        for a in self.ips:
            if a.scope in ("host", "link"):
                continue
            if a.family == 6 and a.address.lower().startswith("fe80"):
                continue
            result.append(a.network)
        return result


@dataclass
class Route:
    """Запись таблицы маршрутизации."""

    dst: str
    gateway: str | None = None
    dev: str | None = None
    metric: int | None = None
    protocol: str | None = None
    table: str = "main"
    prefsrc: str | None = None
    family: int = 4

    @property
    def is_default(self) -> bool:
        return self.dst in ("default", "0.0.0.0/0", "::/0")


@dataclass
class Neighbour:
    """Сосед из ARP/NDP-таблицы (занятые адреса в подсети)."""

    address: str
    dev: str
    mac: str = ""
    state: str = ""


@dataclass
class Listener:
    """Слушающий сокет."""

    proto: str  # tcp|udp
    address: str
    port: int
    process: str = ""


@dataclass
class NetService:
    """Служба systemd."""

    name: str
    active: bool
    state: str = ""
    description: str = ""


@dataclass
class Snapshot:
    """Полный снимок окружения на момент времени."""

    system: SystemInfo
    interfaces: dict[str, Interface]
    routes: list[Route]
    neighbours: list[Neighbour]
    dns_servers: list[str]
    dns_source: str
    listeners: list[Listener]
    services: dict[str, NetService]
    captured_at: str = ""
    warnings: list[str] = field(default_factory=list)

    def default_routes(self) -> list[Route]:
        return [r for r in self.routes if r.is_default and r.gateway]

    def gateways(self) -> list[str]:
        return sorted({r.gateway for r in self.default_routes() if r.gateway})

    def primary_interface(self) -> Interface | None:
        """Интерфейс, через который идёт маршрут по умолчанию."""
        for r in self.default_routes():
            if r.dev and r.dev in self.interfaces:
                return self.interfaces[r.dev]
        return None

    def subnets(self) -> list[tuple[str, str]]:
        """(подсеть, интерфейс) для всех глобальных адресов."""
        out = []
        for iface in self.interfaces.values():
            for net in iface.subnets():
                out.append((str(net), iface.name))
        return out

    def used_ports(self) -> dict[tuple[str, int], str]:
        """(proto, port) → процесс, который слушает."""
        return {(l.proto, l.port): l.process or "?" for l in self.listeners}

    def service_active(self, name: str) -> bool:
        base = name if name.endswith(".service") else f"{name}.service"
        svc = self.services.get(base) or self.services.get(name)
        return bool(svc and svc.active)

    def neighbours_for(self, iface: str) -> list[Neighbour]:
        return [n for n in self.neighbours if n.dev == iface]


# ---------------------------------------------------------------- парсеры
def parse_addr_json(text: str) -> list[Interface]:
    """`ip -j addr show` → интерфейсы с адресами."""
    try:
        data = json.loads(text or "[]")
    except json.JSONDecodeError:
        return []
    result = []
    for item in data:
        name = item.get("ifname", "")
        if not name:
            continue
        ips = []
        for a in item.get("addr_info", []):
            fam = a.get("family", "")
            if fam not in ("inet", "inet6"):
                continue
            ips.append(
                IpAddr(
                    address=a.get("local", ""),
                    prefix=int(a.get("prefixlen", 0)),
                    family=4 if fam == "inet" else 6,
                    scope=a.get("scope", "global"),
                    dynamic=bool(a.get("dynamic", False)),
                    secondary=bool(a.get("secondary", False)),
                )
            )
        result.append(
            Interface(
                name=name,
                state=item.get("operstate", "UNKNOWN"),
                mac=item.get("address", ""),
                mtu=int(item.get("mtu", 0) or 0),
                ips=ips,
            )
        )
    return result


def parse_link_json(text: str) -> dict[str, dict]:
    """`ip -d -j link show` → сведения о виде интерфейса по имени."""
    try:
        data = json.loads(text or "[]")
    except json.JSONDecodeError:
        return {}
    info = {}
    for item in data:
        name = item.get("ifname", "")
        if not name:
            continue
        linkinfo = item.get("linkinfo") or {}
        info_data = linkinfo.get("info_data") or {}
        info[name] = {
            "link_type": item.get("link_type", ""),
            "info_kind": linkinfo.get("info_kind", ""),
            "master": item.get("master", None),
            "vlan_id": info_data.get("id"),
            "parent": info_data.get("parent") or item.get("parentdev"),
            "flags": item.get("flags", []),
        }
    return info


def _interface_kind(name: str, link_type: str, info_kind: str, sys_net: Path = SYS_NET) -> str:
    if name == "lo" or link_type == "loopback":
        return "loopback"
    if info_kind == "wireguard":
        return "wireguard"
    if info_kind in ("tun", "tap"):
        return "tun"
    if link_type == "bridge" or info_kind == "bridge":
        return "bridge"
    if link_type == "vlan" or info_kind == "vlan":
        return "vlan"
    if link_type == "bond" or info_kind == "bond":
        return "bond"
    if info_kind in ("veth", "dummy", "vxlan", "macvlan", "ipvlan"):
        return info_kind
    if link_type == "wifi" or (sys_net / name / "wireless").exists():
        return "wifi"
    if link_type == "ether":
        return "ethernet"
    if link_type in ("tun", "none") and name.startswith(("tun", "tap", "wg")):
        return "tun" if name.startswith(("tun", "tap")) else "wireguard"
    return "unknown"


def _read_sys(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def enrich_interfaces(
    interfaces: list[Interface], link_info: dict[str, dict], sys_net: Path = SYS_NET
) -> dict[str, Interface]:
    """Дополнить адреса сведениями о виде интерфейса, скорости, виртуальности."""
    result: dict[str, Interface] = {}
    for iface in interfaces:
        info = link_info.get(iface.name, {})
        iface.kind = _interface_kind(
            iface.name, info.get("link_type", ""), info.get("info_kind", ""), sys_net
        )
        iface.master = info.get("master")
        iface.parent = info.get("parent")
        if info.get("vlan_id") is not None:
            iface.vlan_id = int(info["vlan_id"])
        speed = _read_sys(sys_net / iface.name / "speed")
        if speed and speed.lstrip("-").isdigit() and int(speed) > 0:
            iface.speed = f"{int(speed)} Мбит/с"
        iface.is_virtual = (Path("/sys/devices/virtual/net") / iface.name).exists()
        result[iface.name] = iface
    return result


def parse_route_json(text: str, family: int = 4) -> list[Route]:
    """`ip -j route show table all` → маршруты."""
    try:
        data = json.loads(text or "[]")
    except json.JSONDecodeError:
        return []
    routes = []
    for item in data:
        routes.append(
            Route(
                dst=item.get("dst", "default"),
                gateway=item.get("gateway"),
                dev=item.get("dev"),
                metric=item.get("metric"),
                protocol=item.get("protocol"),
                table=str(item.get("table", "main")),
                prefsrc=item.get("prefsrc"),
                family=family,
            )
        )
    return routes


def parse_neigh_json(text: str) -> list[Neighbour]:
    """`ip -j neigh show` → соседи."""
    try:
        data = json.loads(text or "[]")
    except json.JSONDecodeError:
        return []
    result = []
    for item in data:
        dst = item.get("dst", "")
        if not dst:
            continue
        states = item.get("state", [])
        state = ",".join(states) if isinstance(states, list) else str(states)
        result.append(
            Neighbour(
                address=dst,
                dev=item.get("dev", ""),
                mac=item.get("lladdr", ""),
                state=state,
            )
        )
    return result


_LISTENER_USERS = re.compile(r'users:\(\("([^"]+)"')


def _split_local(local: str) -> tuple[str, int]:
    """`0.0.0.0:22`, `[::]:22`, `127.0.0.53%lo:53` → (адрес, порт)."""
    addr, _, port = local.rpartition(":")
    addr = addr.split("%", 1)[0]
    if addr.startswith("[") and addr.endswith("]"):
        addr = addr[1:-1]
    try:
        return addr, int(port)
    except ValueError:
        return addr, 0


def parse_listeners(text: str) -> list[Listener]:
    """`ss -H -tulpn` → слушающие сокеты."""
    result = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        proto, _state = parts[0], parts[1]
        if proto not in ("tcp", "udp"):
            continue
        addr, port = _split_local(parts[4])
        if port <= 0:
            continue
        m = _LISTENER_USERS.search(line)
        result.append(Listener(proto=proto, address=addr, port=port, process=m.group(1) if m else ""))
    return result


def parse_services(text: str) -> dict[str, NetService]:
    """`systemctl list-units --type=service --state=running` → службы."""
    services = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("●"):
            line = line.lstrip("● ").strip()
        parts = line.split(None, 4)
        if len(parts) < 4 or not parts[0].endswith(".service"):
            continue
        name = parts[0]
        services[name] = NetService(
            name=name,
            active=parts[2] == "active",
            state=parts[3],
            description=parts[4] if len(parts) > 4 else "",
        )
    return services


def parse_resolv_conf(text: str) -> list[str]:
    """nameserver-строки /etc/resolv.conf (без комментариев)."""
    servers = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("nameserver"):
            parts = line.split()
            if len(parts) >= 2:
                servers.append(parts[1])
    return servers


def parse_resolvectl_dns(text: str) -> list[str]:
    """`resolvectl dns` → серверы (Global и Link).

    Формат строк: `Global: 1.1.1.1 8.8.8.8` или `Link 3 (wlp2s0): 192.168.0.1`.
    """
    servers: list[str] = []
    for line in text.splitlines():
        if ":" not in line:
            continue
        _head, _, tail = line.partition(":")
        for token in tail.split():
            try:
                ipaddress.ip_address(token)
            except ValueError:
                continue
            if token not in servers:
                servers.append(token)
    return servers


# ---------------------------------------------------------------- сбор
class NetworkDiscovery:
    """Собрать Snapshot реальными системными командами."""

    def __init__(self, sys_net: Path = SYS_NET, resolv_conf: Path = Path("/etc/resolv.conf")):
        self.sys_net = sys_net
        self.resolv_conf = resolv_conf

    def snapshot(self) -> Snapshot:
        warnings: list[str] = []
        system = detect_system()

        addr_out = run(["ip", "-j", "addr", "show"], timeout=10)
        link_out = run(["ip", "-d", "-j", "link", "show"], timeout=10)
        route_out = run(["ip", "-4", "-j", "route", "show", "table", "all"], timeout=10)
        route6_out = run(["ip", "-6", "-j", "route", "show", "table", "all"], timeout=10)
        neigh_out = run(["ip", "-j", "neigh", "show"], timeout=10)
        ss_out = run(["ss", "-H", "-tulpn"], timeout=10)
        svc_out = run(
            ["systemctl", "list-units", "--type=service", "--state=running",
             "--no-legend", "--plain", "--no-pager"],
            timeout=15,
        )

        if addr_out.returncode != 0:
            warnings.append("ip addr недоступен: сетевые данные пусты")
        interfaces = enrich_interfaces(
            parse_addr_json(addr_out.stdout), parse_link_json(link_out.stdout), self.sys_net
        )
        routes = parse_route_json(route_out.stdout, 4) + parse_route_json(route6_out.stdout, 6)
        neighbours = parse_neigh_json(neigh_out.stdout)
        listeners = parse_listeners(ss_out.stdout)
        services = parse_services(svc_out.stdout)
        dns_servers, dns_source = self._dns(warnings)

        return Snapshot(
            system=system,
            interfaces=interfaces,
            routes=routes,
            neighbours=neighbours,
            dns_servers=dns_servers,
            dns_source=dns_source,
            listeners=listeners,
            services=services,
            captured_at=datetime.now().isoformat(timespec="seconds"),
            warnings=warnings,
        )

    def _dns(self, warnings: list[str]) -> tuple[list[str], str]:
        """DNS-серверы: сначала resolvectl (реальные uplink), затем resolv.conf."""
        if which("resolvectl"):
            out = run(["resolvectl", "dns"], timeout=5)
            servers = parse_resolvectl_dns(out.stdout)
            if servers:
                return servers, "resolvectl"
        try:
            servers = parse_resolv_conf(self.resolv_conf.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            servers = []
            warnings.append("resolv.conf недоступен")
        return servers, "resolv.conf"
