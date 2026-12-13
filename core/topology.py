"""Topology Engine: модель сетевой инфраструктуры и её анализ.

Строится только на реальных данных Snapshot (iproute2, systemctl, ss,
resolv.conf) и конфигураций на диске (/etc/wireguard, /etc/network/interfaces
не читаем: для ALT/Fedora сведения даёт iproute2).

Каждый объект модели:
  * id      — уникальный идентификатор;
  * params  — фактические параметры;
  * source  — откуда получено;
  * confidence: confirmed (прямо из команды), assumed (из конфига/эвристики),
    unknown (данных нет);
  * state   — current/stale.

Конфликты (пересечения подсетей, дубли IP, DHCP, VPN, маршруты) считаются
по модели и показываются пользователю до любых изменений.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from core.network_discovery import Snapshot

log = logging.getLogger("ulim.topology")

CONFIRMED = "confirmed"
ASSUMED = "assumed"
UNKNOWN = "unknown"

WG_DIR = Path("/etc/wireguard")


@dataclass
class TopoNode:
    """Один объект инфраструктуры."""

    id: str
    kind: str  # interface|address|subnet|route|gateway|dns|service|listener|vlan|bridge|vpn|component
    label: str
    params: dict = field(default_factory=dict)
    source: str = ""
    confidence: str = CONFIRMED
    state: str = "current"
    edges: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "kind": self.kind,
            "label": self.label,
            "params": self.params,
            "source": self.source,
            "confidence": self.confidence,
            "state": self.state,
            "edges": self.edges,
        }


@dataclass
class Conflict:
    """Обнаруженный конфликт или риск."""

    kind: str  # subnet-overlap|ip-duplicate|dhcp-conflict|vpn-overlap|route-conflict|port-conflict
    severity: str  # info|warning|critical
    message: str
    nodes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"kind": self.kind, "severity": self.severity, "message": self.message, "nodes": self.nodes}


@dataclass
class Topology:
    """Модель инфраструктуры на момент времени."""

    nodes: dict[str, TopoNode]
    conflicts: list[Conflict]
    generated_at: str
    fingerprint: str

    def node_list(self) -> list[TopoNode]:
        return sorted(self.nodes.values(), key=lambda n: (n.kind, n.id))

    def by_kind(self, kind: str) -> list[TopoNode]:
        return [n for n in self.nodes.values() if n.kind == kind]

    def to_dict(self) -> dict:
        return {
            "generated_at": self.generated_at,
            "fingerprint": self.fingerprint,
            "nodes": [n.to_dict() for n in self.node_list()],
            "conflicts": [c.to_dict() for c in self.conflicts],
        }


def _norm_net(cidr: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return None


def _is_ignored(net: ipaddress._BaseNetwork) -> bool:
    """Служебные подсети не считаем конфликтом: loopback и link-local."""
    return net.is_loopback or net.is_link_local


def parse_wireguard_configs(directory: Path = WG_DIR) -> list[dict]:
    """Прочитать /etc/wireguard/*.conf: имя, Address, ListenPort.

    Это конфиги, а не факт поднятого туннеля: confidence таких узлов assumed,
    если интерфейса нет в системе.
    """
    result = []
    if not directory.is_dir():
        return result
    for path in sorted(directory.glob("*.conf")):
        entry = {"name": path.stem, "file": str(path), "addresses": [], "listen_port": None}
        try:
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                key = key.strip().lower()
                if key == "address":
                    entry["addresses"].extend(v.strip() for v in value.split(",") if v.strip())
                elif key == "listenport":
                    try:
                        entry["listen_port"] = int(value.strip())
                    except ValueError:
                        pass
        except OSError:
            continue
        result.append(entry)
    return result


def fingerprint_nodes(nodes: dict[str, TopoNode]) -> str:
    """Отпечаток модели: меняется при любом изменении объектов."""
    digest = hashlib.sha256()
    for node in sorted(nodes.values(), key=lambda n: n.id):
        digest.update(node.id.encode())
        digest.update(node.confidence.encode())
        digest.update(json.dumps(node.params, sort_keys=True, ensure_ascii=False).encode())
    return digest.hexdigest()


class TopologyEngine:
    """Построение модели, анализ конфликтов и обновление."""

    def __init__(self, wireguard_dir: Path = WG_DIR):
        self.wireguard_dir = wireguard_dir
        self.topology: Topology | None = None
        self.snapshot: Snapshot | None = None

    # -- построение ---------------------------------------------------
    def build(self, snapshot: Snapshot) -> Topology:
        self.snapshot = snapshot
        nodes: dict[str, TopoNode] = {}

        def add(node: TopoNode) -> None:
            nodes[node.id] = node

        def link(src: str, dst: str) -> None:
            if src in nodes and dst in nodes and dst not in nodes[src].edges:
                nodes[src].edges.append(dst)

        # интерфейсы
        for iface in snapshot.interfaces.values():
            params = {
                "kind": iface.kind,
                "state": iface.state,
                "mac": iface.mac,
                "mtu": iface.mtu,
                "speed": iface.speed,
                "master": iface.master,
                "parent": iface.parent,
                "vlan_id": iface.vlan_id,
                "virtual": iface.is_virtual,
            }
            add(TopoNode(
                id=f"iface:{iface.name}",
                kind="interface",
                label=f"{iface.name} ({iface.kind}, {iface.state})",
                params=params,
                source="iproute2",
            ))

        # адреса и подсети
        for iface in snapshot.interfaces.values():
            for ip in iface.ips:
                if ip.scope in ("host",):
                    continue
                addr_id = f"addr:{iface.name}:{ip.cidr}"
                add(TopoNode(
                    id=addr_id,
                    kind="address",
                    label=ip.cidr,
                    params={
                        "iface": iface.name,
                        "family": ip.family,
                        "scope": ip.scope,
                        "dynamic": ip.dynamic,
                    },
                    source="iproute2",
                ))
                link(f"iface:{iface.name}", addr_id)
                net = ip.network
                if not _is_ignored(net):
                    net_id = f"subnet:{net}"
                    if net_id not in nodes:
                        add(TopoNode(
                            id=net_id,
                            kind="subnet",
                            label=str(net),
                            params={"network": str(net), "prefix": net.prefixlen, "interfaces": []},
                            source="iproute2",
                        ))
                    if iface.name not in nodes[net_id].params["interfaces"]:
                        nodes[net_id].params["interfaces"].append(iface.name)
                    link(addr_id, net_id)

        # маршруты и шлюзы
        for route in snapshot.routes:
            route_id = (
                f"route:{route.family}:{route.table}:{route.dst}"
                f":{route.gateway or '-'}:{route.dev or '-'}"
                f":{route.metric if route.metric is not None else '-'}"
                f":{route.prefsrc or '-'}:{route.protocol or '-'}"
            )
            if route_id in nodes:
                continue
            add(TopoNode(
                id=route_id,
                kind="route",
                label=f"{route.dst} via {route.gateway or '-'} dev {route.dev or '-'}",
                params={
                    "dst": route.dst,
                    "gateway": route.gateway,
                    "dev": route.dev,
                    "metric": route.metric,
                    "protocol": route.protocol,
                    "table": route.table,
                    "family": route.family,
                    "prefsrc": route.prefsrc,
                },
                source="iproute2",
            ))
            if route.dev:
                link(route_id, f"iface:{route.dev}")
            if route.gateway:
                gw_id = f"gateway:{route.gateway}"
                if gw_id not in nodes:
                    add(TopoNode(
                        id=gw_id,
                        kind="gateway",
                        label=route.gateway,
                        params={"address": route.gateway},
                        source="iproute2",
                    ))
                link(route_id, gw_id)

        # DNS
        for server in snapshot.dns_servers:
            dns_id = f"dns:{server}"
            if dns_id in nodes:
                continue
            add(TopoNode(
                id=dns_id,
                kind="dns",
                label=server,
                params={"address": server, "source": snapshot.dns_source},
                source=snapshot.dns_source,
            ))

        # службы и слушающие порты
        for name, svc in snapshot.services.items():
            if not svc.active:
                continue
            add(TopoNode(
                id=f"service:{name}",
                kind="service",
                label=name.removesuffix(".service"),
                params={"unit": name, "description": svc.description},
                source="systemctl",
            ))
        for listener in snapshot.listeners:
            node_id = f"listener:{listener.proto}:{listener.port}"
            if node_id in nodes:
                nodes[node_id].params.setdefault("addresses", []).append(listener.address)
                continue
            add(TopoNode(
                id=node_id,
                kind="listener",
                label=f"{listener.proto}/{listener.port} {listener.process or ''}".strip(),
                params={
                    "proto": listener.proto,
                    "port": listener.port,
                    "addresses": [listener.address],
                    "process": listener.process,
                },
                source="ss",
            ))
            # связь со службой по имени процесса — это предположение, помечаем
            if listener.process:
                unit = f"service:{listener.process}.service"
                if unit in nodes:
                    nodes[node_id].edges.append(unit)
                    nodes[node_id].confidence = ASSUMED

        # VLAN/bridge-связи
        for iface in snapshot.interfaces.values():
            if iface.master:
                link(f"iface:{iface.name}", f"iface:{iface.master}")
            if iface.kind == "vlan" and iface.parent:
                link(f"iface:{iface.name}", f"iface:{iface.parent}")

        # VPN из конфигов WireGuard
        for wg in parse_wireguard_configs(self.wireguard_dir):
            wg_id = f"vpn:{wg['name']}"
            exists = f"iface:{wg['name']}" in nodes
            add(TopoNode(
                id=wg_id,
                kind="vpn",
                label=f"wireguard {wg['name']}" + (" (поднят)" if exists else " (конфиг)"),
                params={"name": wg["name"], "file": wg["file"], "addresses": wg["addresses"],
                        "listen_port": wg["listen_port"]},
                source=f"конфиг {wg['file']}",
                confidence=CONFIRMED if exists else ASSUMED,
            ))
            if exists:
                link(wg_id, f"iface:{wg['name']}")
            for addr in wg["addresses"]:
                net = _norm_net(addr)
                if net is not None and not _is_ignored(net):
                    net_id = f"subnet:{net}"
                    if net_id not in nodes:
                        add(TopoNode(
                            id=net_id,
                            kind="subnet",
                            label=str(net),
                            params={"network": str(net), "prefix": net.prefixlen,
                                    "interfaces": [wg["name"]]},
                            source=f"конфиг {wg['file']}",
                            confidence=ASSUMED,
                        ))
                    link(wg_id, net_id)

        conflicts = self._conflicts(nodes)
        topology = Topology(
            nodes=nodes,
            conflicts=conflicts,
            generated_at=datetime.now().isoformat(timespec="seconds"),
            fingerprint=fingerprint_nodes(nodes),
        )
        self.topology = topology
        return topology

    # -- конфликты ----------------------------------------------------
    def _conflicts(self, nodes: dict[str, TopoNode]) -> list[Conflict]:
        conflicts: list[Conflict] = []

        # 1. пересечение подсетей
        subnets = [n for n in nodes.values() if n.kind == "subnet"]
        for i, a in enumerate(subnets):
            net_a = _norm_net(a.params["network"])
            if net_a is None or _is_ignored(net_a):
                continue
            for b in subnets[i + 1:]:
                net_b = _norm_net(b.params["network"])
                if net_b is None or _is_ignored(net_b):
                    continue
                if net_a.version != net_b.version or not net_a.overlaps(net_b):
                    continue
                same = net_a == net_b
                ifaces_a = set(a.params.get("interfaces", []))
                ifaces_b = set(b.params.get("interfaces", []))
                # одна и та же подсеть на одном интерфейсе (primary+secondary)
                # — не конфликт; на разных интерфейсах — конфликт
                if same and len(ifaces_a) == 1 and ifaces_a == ifaces_b:
                    continue
                conflicts.append(Conflict(
                    kind="subnet-overlap",
                    severity="warning" if net_a != net_b else "critical",
                    message=(
                        f"Подсети пересекаются: {net_a} ({', '.join(sorted(ifaces_a)) or a.source}) "
                        f"и {net_b} ({', '.join(sorted(ifaces_b)) or b.source})"
                    ),
                    nodes=[a.id, b.id],
                ))

        # одна и та же подсеть на разных интерфейсах (один узел на несколько)
        for node in subnets:
            ifaces = set(node.params.get("interfaces", []))
            if len(ifaces) > 1:
                conflicts.append(Conflict(
                    kind="subnet-overlap",
                    severity="critical",
                    message=(
                        f"Подсеть {node.params['network']} одновременно на интерфейсах: "
                        f"{', '.join(sorted(ifaces))}"
                    ),
                    nodes=[node.id],
                ))

        # 2. дубли IP на разных интерфейсах
        seen: dict[str, TopoNode] = {}
        for node in nodes.values():
            if node.kind != "address":
                continue
            ip = node.params.get("iface", "") + "|" + node.label.split("/")[0]
            _iface, address = ip.split("|", 1)
            if address in seen and seen[address].params.get("iface") != node.params.get("iface"):
                conflicts.append(Conflict(
                    kind="ip-duplicate",
                    severity="critical",
                    message=f"IP {address} назначен нескольким интерфейсам",
                    nodes=[seen[address].id, node.id],
                ))
            else:
                seen[address] = node

        # 3. DHCP-конфликт: на машине уже работает DHCP-сервер
        for node in nodes.values():
            if node.kind == "listener" and node.params.get("proto") == "udp" and node.params.get("port") == 67:
                conflicts.append(Conflict(
                    kind="dhcp-conflict",
                    severity="warning",
                    message=(
                        "На машине уже слушает DHCP-сервер (udp/67): "
                        + (node.params.get("process") or "неизвестный процесс")
                        + " — второй DHCP на той же сети не запускать"
                    ),
                    nodes=[node.id],
                ))

        # 4. VPN-подсеть пересекается с локальной сетью
        vpn_nets = []
        for node in nodes.values():
            if node.kind == "vpn":
                for addr in node.params.get("addresses", []):
                    net = _norm_net(addr)
                    if net is not None:
                        vpn_nets.append((net, node.id))
        local_nets = [( _norm_net(n.params["network"]), n.id) for n in subnets]
        for vpn_net, vpn_id in vpn_nets:
            if vpn_net is None or _is_ignored(vpn_net):
                continue
            for local_net, local_id in local_nets:
                if local_net is None or local_id == vpn_id or _is_ignored(local_net):
                    continue
                if vpn_net.version == local_net.version and vpn_net.overlaps(local_net):
                    conflicts.append(Conflict(
                        kind="vpn-overlap",
                        severity="critical",
                        message=f"VPN-подсеть {vpn_net} пересекается с {local_net}",
                        nodes=[vpn_id, local_id],
                    ))

        # 5. маршруты: одинаково приоритетные default и точные дубликаты.
        # IPv4/IPv6 и разные routing tables имеют независимый выбор маршрута;
        # multicast- и прочие маршруты на разных интерфейсах тоже не дубли.
        defaults: dict[tuple, list[TopoNode]] = {}
        for node in nodes.values():
            if node.kind != "route" or node.params.get("dst") not in (
                    "default", "0.0.0.0/0", "::/0"):
                continue
            key = (node.params.get("family"), node.params.get("table"),
                   node.params.get("metric"))
            defaults.setdefault(key, []).append(node)
        for (family, table, metric), routes in defaults.items():
            if len(routes) > 1:
                family_label = f"IPv{family}" if family in (4, 6) else "IP"
                conflicts.append(Conflict(
                    kind="route-conflict",
                    severity="warning",
                    message=(f"Несколько маршрутов по умолчанию {family_label} "
                             f"с одинаковой метрикой в таблице {table} "
                             f"(метрика {metric}): проверьте next-hop"),
                    nodes=[node.id for node in routes],
                ))
        seen_routes: dict[tuple, str] = {}
        for node in nodes.values():
            if node.kind != "route":
                continue
            key = (
                node.params.get("family"), node.params.get("dst"),
                node.params.get("table"), node.params.get("metric"),
                node.params.get("dev"), node.params.get("gateway"),
                node.params.get("prefsrc"), node.params.get("protocol"),
            )
            if key in seen_routes:
                conflicts.append(Conflict(
                    kind="route-conflict",
                    severity="warning",
                    message=(f"Повторяющийся маршрут: {node.params.get('dst')} "
                             f"table={node.params.get('table')} dev={node.params.get('dev') or '-'}"),
                    nodes=[seen_routes[key], node.id],
                ))
            seen_routes[key] = node.id

        # 6. шлюз вне подсети своего интерфейса (возможно onlink)
        for node in nodes.values():
            if node.kind != "route" or not node.params.get("gateway") or not node.params.get("dev"):
                continue
            gw = node.params["gateway"]
            iface = node.params["dev"]
            try:
                gw_ip = ipaddress.ip_address(gw)
            except ValueError:
                continue
            ifaces_nodes = [n for n in subnets if iface in n.params.get("interfaces", [])]
            nets = [_norm_net(n.params["network"]) for n in ifaces_nodes]
            if nets and not any(n and gw_ip in n for n in nets):
                conflicts.append(Conflict(
                    kind="route-conflict",
                    severity="info",
                    message=f"Шлюз {gw} вне подсети интерфейса {iface} (возможно onlink)",
                    nodes=[node.id],
                ))
        return conflicts

    # -- обновление ---------------------------------------------------
    def refresh(self, snapshot: Snapshot | None = None) -> tuple[Topology, list[str]]:
        """Перестроить модель; вернуть изменившиеся id объектов.

        Так система узнаёт, какие компоненты могли устареть после смены
        сети, и не перестраивает их без согласования.
        """
        old = self.topology
        new = self.build(snapshot or self.snapshot)
        if old is None:
            return new, []
        changed = []
        for node_id in sorted(set(old.nodes) | set(new.nodes)):
            a, b = old.nodes.get(node_id), new.nodes.get(node_id)
            if a is None or b is None or a.params != b.params or a.confidence != b.confidence:
                changed.append(node_id)
        return new, changed

    def view(self) -> "TopologyView":
        if self.topology is None or self.snapshot is None:
            raise RuntimeError("топология ещё не построена")
        return TopologyView(self.topology, self.snapshot)


class SubnetInfo:
    """Подсеть с источником и интерфейсом."""

    def __init__(self, network: ipaddress._BaseNetwork, interfaces: list[str], source: str, confidence: str = CONFIRMED):
        self.network = network
        self.interfaces = interfaces
        self.source = source
        self.confidence = confidence

    def __str__(self) -> str:
        return f"{self.network} ({', '.join(self.interfaces)})"


class TopologyView:
    """API ядра для модулей: удобные ответы на частые вопросы о сети."""

    def __init__(self, topology: Topology, snapshot: Snapshot):
        self.topology = topology
        self.snapshot = snapshot
        # заполняется ConfigurationEngine перед анализом ufw и подобных:
        # (proto, port) → «кто откроет»
        self.planned_ports: dict[tuple[str, int], str] = {}

    # -- интерфейсы --
    def interfaces(self) -> list:
        return list(self.snapshot.interfaces.values())

    def interface(self, name: str):
        return self.snapshot.interfaces.get(name)

    def primary_interface(self):
        return self.snapshot.primary_interface()

    def lan_candidates(self) -> list:
        """UP-интерфейсы с глобальным IPv4; сначала без маршрута по умолчанию."""
        default_dev = ""
        primary = self.snapshot.primary_interface()
        if primary:
            default_dev = primary.name
        result = []
        for iface in self.snapshot.interfaces.values():
            if iface.kind == "loopback" or not iface.up:
                continue
            if not any(a.family == 4 and a.scope == "global" for a in iface.ips):
                continue
            result.append(iface)
        result.sort(key=lambda i: (i.name == default_dev, i.is_virtual, i.name))
        return result

    # -- подсети --
    def subnets(self) -> list[SubnetInfo]:
        result = []
        for node in self.topology.by_kind("subnet"):
            net = _norm_net(node.params["network"])
            if net is None:
                continue
            result.append(SubnetInfo(
                network=net,
                interfaces=list(node.params.get("interfaces", [])),
                source=node.source,
                confidence=node.confidence,
            ))
        return result

    def used_networks(self) -> list[ipaddress._BaseNetwork]:
        """Все занятые подсети (интерфейсы, VPN-конфиги, туннели)."""
        nets = []
        for info in self.subnets():
            if not _is_ignored(info.network):
                nets.append(info.network)
        return nets

    def overlap(self, cidr: str) -> list[ipaddress._BaseNetwork]:
        """С чем пересекается запрошенная подсеть."""
        net = _norm_net(cidr)
        if net is None:
            return []
        return [n for n in self.used_networks() if n.version == net.version and n.overlaps(net)]

    def free_subnet(
        self,
        base: str = "10.66.0.0/16",
        prefix: int = 24,
        avoid: list[str] | None = None,
    ) -> ipaddress.IPv4Network | None:
        """Первая свободная подсеть /prefix внутри base, не пересекающаяся с занятыми."""
        base_net = _norm_net(base)
        if base_net is None:
            return None
        avoid_nets = [n for a in (avoid or []) if (n := _norm_net(a)) is not None]
        used = self.used_networks() + avoid_nets
        for candidate in base_net.subnets(new_prefix=prefix):
            if not any(c.version == candidate.version and c.overlaps(candidate) for c in used):
                return candidate
        return None

    # -- шлюзы/DNS --
    def gateways(self) -> list[str]:
        return self.snapshot.gateways()

    def default_gateway(self) -> str | None:
        routes = self.snapshot.default_routes()
        return routes[0].gateway if routes else None

    def dns_servers(self) -> list[str]:
        return list(self.snapshot.dns_servers)

    def upstream_dns(self) -> list[str]:
        """DNS без локальных stub-адресов (127.0.0.0/8, ::1)."""
        result = []
        for server in self.snapshot.dns_servers:
            try:
                ip = ipaddress.ip_address(server)
            except ValueError:
                continue
            if ip.is_loopback or ip.is_unspecified:
                continue
            result.append(server)
        return result

    # -- порты/службы --
    def used_ports(self) -> dict[tuple[str, int], str]:
        return self.snapshot.used_ports()

    def port_free(self, port: int, proto: str = "tcp") -> bool:
        return (proto, port) not in self.used_ports()

    def port_owner(self, port: int, proto: str = "tcp") -> str:
        return self.used_ports().get((proto, port), "")

    def free_udp_port(self, start: int = 51820, end: int = 51900) -> int | None:
        """Первый свободный UDP-порт в диапазоне [start, end] или None.

        Диапазон в документации «51820..51900» включает обе границы (раньше
        end не проверялся). Возвращать занятый порт нельзя: модуль записал бы
        в конфиг порт, который уже слушает другая служба, и провал выяснился
        бы только после правки файлов.
        """
        used = {p for (proto, p) in self.used_ports() if proto == "udp"}
        for port in range(start, end + 1):
            if port not in used:
                return port
        return None

    def has_dhcp_server(self) -> bool:
        return ("udp", 67) in self.used_ports()

    def dhcp_owner(self) -> str:
        return self.port_owner(67, "udp")

    def ssh_port(self) -> int:
        """Порт SSH-сервера: сначала sshd из слушателей, потом 22."""
        for (proto, port), owner in self.used_ports().items():
            if proto == "tcp" and owner == "sshd":
                return port
        return 22

    def occupied_addresses(self, iface: str) -> set[str]:
        """Адреса, которые уже заняты: свои, шлюзы, соседи по ARP."""
        result: set[str] = set()
        interface = self.snapshot.interfaces.get(iface)
        if interface:
            result.update(a.address for a in interface.ips if a.family == 4)
        result.update(self.gateways())
        for neighbour in self.snapshot.neighbours_for(iface):
            result.add(neighbour.address)
        return result

    def http_port_free(self, port: int) -> bool:
        return self.port_free(port, "tcp")

    # -- службы --
    def service_active(self, name: str) -> bool:
        return self.snapshot.service_active(name)

    def active_services(self) -> dict[str, bool]:
        return {name: svc.active for name, svc in self.snapshot.services.items()}

    def listeners(self) -> list:
        return list(self.snapshot.listeners)
