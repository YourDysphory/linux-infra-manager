"""Общие фикстуры тестов: синтетический Snapshot без реальной системы."""
from __future__ import annotations

from core.network_discovery import (
    Interface,
    IpAddr,
    Listener,
    NetService,
    Neighbour,
    Route,
    Snapshot,
)
from core.system import SystemInfo


def make_system(hostname: str = "test-host.lan") -> SystemInfo:
    return SystemInfo(
        hostname=hostname,
        distro_id="testos",
        distro_name="TestOS",
        version="1",
        kernel="6.0-test",
        arch="x86_64",
        package_manager="dnf",
        initialized_systemd=True,
    )


def make_snapshot(
    *,
    interfaces: dict[str, Interface] | None = None,
    routes: list[Route] | None = None,
    listeners: list[Listener] | None = None,
    services: dict[str, NetService] | None = None,
    dns_servers: list[str] | None = None,
    neighbours: list[Neighbour] | None = None,
) -> Snapshot:
    return Snapshot(
        system=make_system(),
        interfaces=interfaces or {},
        routes=routes or [],
        neighbours=neighbours or [],
        dns_servers=dns_servers if dns_servers is not None else ["8.8.8.8"],
        dns_source="resolvectl",
        listeners=listeners or [],
        services=services or {},
        captured_at="2026-01-01T00:00:00",
    )


def lan_iface(
    name: str = "eth0",
    address: str = "192.168.10.10",
    prefix: int = 24,
    *,
    state: str = "UP",
    kind: str = "ethernet",
    dhcp: bool = False,
) -> Interface:
    return Interface(
        name=name,
        kind=kind,
        state=state,
        mac="aa:bb:cc:dd:ee:ff",
        mtu=1500,
        ips=[IpAddr(address=address, prefix=prefix, family=4, dynamic=dhcp)],
    )


def default_route(gateway: str = "192.168.10.1", dev: str = "eth0") -> Route:
    return Route(dst="default", gateway=gateway, dev=dev, protocol="static", family=4)
