"""Активное обнаружение узлов в непосредственно подключённых подсетях.

Показывает только ответы сканирования или реальные записи ARP/NDP. Тип ОС и
физический/виртуальный статус обычным сетевым сканированием не угадываются.
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import socket
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from core.network_discovery import Snapshot
from core.system import run, which


@dataclass(frozen=True)
class NetworkHost:
    address: str
    mac: str = ""
    state: str = "visible"  # up по активному скану или visible только в ARP/NDP
    method: str = ""
    open_ports: tuple[int, ...] = ()


@dataclass
class NetworkScan:
    hosts: list[NetworkHost] = field(default_factory=list)
    networks: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    method: str = ""


def _scan_targets(snapshot: Snapshot, max_hosts: int,
                  extra_networks: list[str] | tuple[str, ...] = ()) -> tuple[list[str], list[str], list[str]]:
    """Вернуть IP-цели, подсети и сообщения о подсетях за пределом лимита."""
    primary = snapshot.primary_interface()
    subnets: list[ipaddress.IPv4Network] = []
    for iface in snapshot.interfaces.values():
        if not iface.up:
            continue
        for network in iface.subnets():
            if network.version == 4 and network.prefixlen < 31 and network not in subnets:
                subnets.append(network)
    warnings: list[str] = []
    for value in extra_networks:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            warnings.append(f"подсеть {value!r} пропущена: неверный CIDR")
            continue
        if network.version != 4:
            warnings.append(f"подсеть {network}: активное сканирование поддерживает IPv4")
        elif network.prefixlen < 31 and network not in subnets:
            subnets.append(network)
    if primary:
        subnets.sort(key=lambda net: (0 if any(n.version == net.version and net.subnet_of(n)
                                               for n in primary.subnets()) else 1,
                                      int(net.network_address)))

    targets: list[str] = []
    accepted: list[str] = []
    remaining = max(0, max_hosts)
    for network in subnets:
        size = network.num_addresses - 2
        if size > remaining:
            warnings.append(f"{network}: пропущена целиком (нужно {size} адресов, лимит {max_hosts})")
            continue
        accepted.append(str(network))
        targets.extend(str(address) for address in network.hosts())
        remaining -= size
    return targets, accepted, warnings


def _parse_nmap_xml(text: str) -> list[NetworkHost]:
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return []
    result: list[NetworkHost] = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue
        address = ""
        mac = ""
        for item in host.findall("address"):
            if item.get("addrtype") == "ipv4":
                address = item.get("addr", "")
            elif item.get("addrtype") == "mac":
                mac = item.get("addr", "")
        if address:
            result.append(NetworkHost(address, mac, "up", "nmap"))
    return result


def _nmap_scan(networks: list[str], timeout: float) -> tuple[list[NetworkHost], str, bool]:
    out = run(["nmap", "-sn", "-n", "-oX", "-", *networks], timeout=timeout)
    if out.returncode != 0:
        return [], (out.stderr or out.stdout).strip()[-300:], out.returncode == 124
    hosts = _parse_nmap_xml(out.stdout)
    if not hosts and "<nmaprun" not in out.stdout:
        return [], "nmap не вернул XML-результат", False
    return hosts, "", False


_PROBE_PORTS = (22, 80, 443, 445, 3389, 8006, 8080, 2049)


def _probe_one(address: str, ping_available: bool) -> NetworkHost | None:
    methods: list[str] = []
    if ping_available:
        out = run(["ping", "-n", "-c", "1", "-W", "1", address], timeout=1.5)
        if out.returncode == 0:
            methods.append("ICMP")
    open_ports: list[int] = []
    for port in _PROBE_PORTS:
        try:
            with socket.create_connection((address, port), timeout=0.16):
                open_ports.append(port)
        except OSError:
            continue
    if open_ports:
        methods.append("TCP")
    if not methods:
        return None
    return NetworkHost(address, state="up", method="+".join(methods), open_ports=tuple(open_ports))


def discover_network(snapshot: Snapshot, *, max_hosts: int = 4096,
                     timeout: float = 180.0, workers: int = 64,
                     extra_networks: list[str] | tuple[str, ...] = ()) -> NetworkScan:
    """Просканировать IPv4-подсети локальных интерфейсов, не меняя узлы.

    При наличии nmap используется его обнаружение хостов; иначе доступны
    ICMP и TCP-проверки распространённых портов из стандартной библиотеки.
    Сканирование запускается только по явному действию пользователя.
    """
    timeout = max(0.1, float(timeout))
    targets, networks, warnings = _scan_targets(snapshot, max_hosts, extra_networks)
    result = NetworkScan(networks=networks, warnings=warnings)
    observed: dict[str, NetworkHost] = {}

    if targets:
        nmap_timed_out = False
        if which("nmap"):
            hosts, error, nmap_timed_out = _nmap_scan(networks, timeout)
            if error:
                fallback = "; проверка ICMP/TCP пропущена из-за таймаута" if nmap_timed_out else "; выполнена проверка ICMP/TCP"
                warnings.append(f"nmap: {error}{fallback}")
            if nmap_timed_out:
                result.method = "nmap (таймаут)"
            else:
                if not error:
                    result.method = "nmap"
                    for host in hosts:
                        observed[host.address] = host
        if not result.method:
            result.method = "ICMP + TCP"
            pool = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers))
            ping_available = bool(which("ping"))
            futures = {
                pool.submit(_probe_one, address, ping_available): address
                for address in targets
            }
            done, pending = concurrent.futures.wait(futures, timeout=max(0.1, timeout))
            for future in done:
                try:
                    host = future.result()
                except Exception:
                    host = None
                if host:
                    observed[host.address] = host
            if pending:
                result.warnings.append(
                    f"сканирование прервано по таймауту; не завершено целей: {len(pending)}"
                )
                for future in pending:
                    future.cancel()
            pool.shutdown(wait=False, cancel_futures=True)

    # Устройства из ARP/NDP добавляем отдельно и не объявляем доступными,
    # если активные проверки не получили на них ответ.
    for neighbour in snapshot.neighbours:
        try:
            address = str(ipaddress.ip_address(neighbour.address))
        except ValueError:
            continue
        state = neighbour.state.lower()
        if state in {"failed", "incomplete"}:
            continue
        current = observed.get(address)
        if current:
            if not current.mac and neighbour.mac:
                observed[address] = NetworkHost(
                    current.address, neighbour.mac, current.state, current.method,
                    current.open_ports,
                )
        else:
            observed[address] = NetworkHost(address, neighbour.mac, "visible",
                                            f"ARP/NDP {neighbour.state or 'без статуса'}")

    result.hosts = sorted(
        observed.values(),
        key=lambda host: (ipaddress.ip_address(host.address).version,
                          int(ipaddress.ip_address(host.address))),
    )
    result.warnings = warnings
    if not networks:
        result.warnings.append("не найдены активные IPv4-подсети для сканирования")
    has_ipv6 = any(addr.family == 6 for iface in snapshot.interfaces.values() for addr in iface.ips)
    if has_ipv6 or any(":" in neighbour.address for neighbour in snapshot.neighbours):
        result.warnings.append("IPv6 не сканируется по всем адресам; показаны только реальные записи NDP")
    return result
