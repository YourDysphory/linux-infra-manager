"""Стенд из нескольких машин: обнаружение по SSH и удалённое применение.

Идея: ULIM на «главной» машине ходит по SSH на узлы стенда, собирает те же
данные, что и локально (iproute2, ss, systemctl, resolvectl), и строит общую
картину. Настройка выполняется НА УЗЛЕ: проект копируется в /tmp, и там
запускается `ulim apply <модуль>` со своим бэкапом, проверками и откатом.

Никакого агента на узлах не нужно: только SSH и python3.
"""
from __future__ import annotations

import ipaddress
import re
import shlex
import socket
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from core.inventory import Node
from core.network_discovery import (
    Snapshot,
    enrich_interfaces,
    parse_addr_json,
    parse_link_json,
    parse_listeners,
    parse_neigh_json,
    parse_resolv_conf,
    parse_resolvectl_dns,
    parse_route_json,
    parse_services,
)
from core.remote import RemoteHost
from core.system import SystemInfo, run
from core.packaging import detect_manager

# Один SSH-сеанс: все команды discovery с маркерами разделов.
REMOTE_SCRIPT = r"""
echo "===os"; cat /etc/os-release 2>/dev/null
echo "===hostname"; hostname 2>/dev/null
echo "===kernel"; uname -r 2>/dev/null
echo "===arch"; uname -m 2>/dev/null
echo "===pm"; for p in apt-get dnf yum pacman zypper apk xbps-install eopkg emerge; do command -v "$p" 2>/dev/null; done
echo "===systemd"; test -d /run/systemd/system && echo true || echo false
echo "===addr"; ip -j addr show 2>/dev/null
echo "===link"; ip -d -j link show 2>/dev/null
echo "===route4"; ip -4 -j route show table all 2>/dev/null
echo "===route6"; ip -6 -j route show table all 2>/dev/null
echo "===neigh"; ip -j neigh show 2>/dev/null
echo "===ss"; ss -H -tulpn 2>/dev/null
echo "===svc"; systemctl list-units --type=service --state=running --no-legend --plain --no-pager 2>/dev/null
echo "===dns"; (resolvectl dns 2>/dev/null || cat /etc/resolv.conf 2>/dev/null)
echo "===wifi"; ls -d /sys/class/net/*/wireless 2>/dev/null | cut -d/ -f5
echo "===speed"; for i in /sys/class/net/*/speed; do echo "$(basename "$(dirname "$i")") $(cat "$i" 2>/dev/null)"; done
"""


# ------------------------------------------------------------------ разбор
def split_bundle(text: str) -> dict[str, str]:
    """Разбить общий вывод на части по маркерам «===имя»."""
    parts: dict[str, list[str]] = {}
    current: str | None = None
    for line in text.splitlines():
        if line.startswith("===") and not line.startswith("====="):
            current = line[3:].strip()
            parts[current] = []
        elif current is not None:
            parts[current].append(line)
    return {name: "\n".join(lines) for name, lines in parts.items()}


def parse_os_release_text(text: str) -> dict[str, str]:
    data = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        data[key] = value.strip().strip('"').strip("'")
    return data


def _package_manager(text: str, distro_id: str = "", distro_like: tuple[str, ...] = ()) -> str:
    available = [Path(line.strip()).name for line in text.splitlines() if line.strip()]
    manager = detect_manager(
        distro_id=distro_id, distro_like=distro_like, available=available,
    )
    return manager.id if manager else ""


def parse_remote_bundle(text: str) -> Snapshot:
    """Собрать Snapshot удалённой машины из вывода REMOTE_SCRIPT."""
    parts = split_bundle(text)
    osrel = parse_os_release_text(parts.get("os", ""))
    distro_id = osrel.get("ID", "")
    distro_like = tuple(osrel.get("ID_LIKE", "").split())
    from core.system import distro_family

    system = SystemInfo(
        hostname=parts.get("hostname", "").strip(),
        distro_id=distro_id,
        distro_name=osrel.get("NAME", ""),
        version=osrel.get("VERSION_ID", ""),
        kernel=parts.get("kernel", "").strip(),
        arch=parts.get("arch", "").strip(),
        package_manager=_package_manager(parts.get("pm", ""), distro_id, distro_like),
        initialized_systemd=parts.get("systemd", "").strip().lower() == "true",
        distro_like=distro_like,
        distro_family=distro_family(distro_id, distro_like),
    )
    interfaces = enrich_interfaces(
        parse_addr_json(parts.get("addr", "")),
        parse_link_json(parts.get("link", "")),
        sys_net=Path("/nonexistent-remote"),  # /sys удалённой машины недоступен
    )
    for name in parts.get("wifi", "").split():
        if name in interfaces:
            interfaces[name].kind = "wifi"
    for line in parts.get("speed", "").splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[0] in interfaces and fields[1].isdigit():
            interfaces[fields[0]].speed = f"{fields[1]} Мбит/с"
    dns_text = parts.get("dns", "")
    if "nameserver" in dns_text:
        dns_servers, dns_source = parse_resolv_conf(dns_text), "resolv.conf"
    else:
        dns_servers, dns_source = parse_resolvectl_dns(dns_text), "resolvectl"
    return Snapshot(
        system=system,
        interfaces=interfaces,
        routes=parse_route_json(parts.get("route4", ""), 4)
        + parse_route_json(parts.get("route6", ""), 6),
        neighbours=parse_neigh_json(parts.get("neigh", "")),
        dns_servers=dns_servers,
        dns_source=dns_source,
        listeners=parse_listeners(parts.get("ss", "")),
        services=parse_services(parts.get("svc", "")),
        captured_at=datetime.now().isoformat(timespec="seconds"),
    )


# ------------------------------------------------------------------ скан
@dataclass
class HostScan:
    """Результат обнаружения одного узла."""

    node: Node
    ok: bool
    error: str = ""
    snapshot: Snapshot | None = None


def collect_remote(node: Node, timeout: float = 45.0) -> HostScan:
    """Собрать Snapshot узла по SSH (без изменений на узле)."""
    out = RemoteHost(node).run(REMOTE_SCRIPT, timeout=timeout)
    if out.returncode != 0:
        detail = (out.stderr or out.stdout).strip().splitlines()
        return HostScan(node, False, detail[-1] if detail else f"код {out.returncode}")
    try:
        return HostScan(node, True, snapshot=parse_remote_bundle(out.stdout))
    except Exception as exc:  # разбор не должен ронять скан
        return HostScan(node, False, f"разбор: {type(exc).__name__}: {exc}")


# ------------------------------------------------------------------ анализ
@dataclass
class FleetIssue:
    """Замечание по стенду целиком."""

    kind: str  # ip-duplicate|mask-mismatch|gateway-outside|subnet-shared
    severity: str  # info|warning|critical
    message: str


def shared_subnets(scans: list[HostScan]) -> dict[str, list[str]]:
    """Подсети, которые видны у нескольких машин (это связи стенда, не ошибка)."""
    result: dict[str, list[str]] = {}
    for scan in scans:
        if not scan.snapshot:
            continue
        for subnet, _iface in scan.snapshot.subnets():
            hosts = result.setdefault(subnet, [])
            if scan.node.name not in hosts:
                hosts.append(scan.node.name)
    return {subnet: hosts for subnet, hosts in result.items() if len(hosts) > 1}


def fleet_issues(scans: list[HostScan]) -> list[FleetIssue]:
    """Реальные проблемы: одинаковый IP на разных машинах, разные маски, шлюз вне подсети."""
    issues: list[FleetIssue] = []
    seen_ips: dict[str, str] = {}
    subnet_prefixes: dict[str, dict[int, list[str]]] = {}

    for scan in scans:
        if not scan.snapshot:
            continue
        host = scan.node.name
        for iface in scan.snapshot.interfaces.values():
            if iface.kind == "loopback":
                continue
            for ip in iface.ips:
                if ip.family != 4 or ip.scope != "global":
                    continue
                if ip.address in seen_ips and seen_ips[ip.address] != host:
                    issues.append(FleetIssue(
                        "ip-duplicate", "critical",
                        f"Адрес {ip.address} назначен и на {seen_ips[ip.address]}, и на {host}",
                    ))
                seen_ips[ip.address] = host
                net = ip.network
                subnet_prefixes.setdefault(str(net.network_address), {}).setdefault(
                    net.prefixlen, []
                ).append(host)
        # шлюз по умолчанию должен быть в подсети того же интерфейса
        for route in scan.snapshot.default_routes():
            if not route.gateway or not route.dev:
                continue
            iface = scan.snapshot.interfaces.get(route.dev)
            if iface is None:
                continue
            try:
                gw = ipaddress.ip_address(route.gateway)
            except ValueError:
                continue
            if gw.version == 6 and gw.is_link_local:
                continue  # link-local next-hop (fe80::) нормален для интерфейса
            if not any(gw in net for net in iface.subnets() if net.version == gw.version):
                issues.append(FleetIssue(
                    "gateway-outside", "warning",
                    f"{host}: шлюз {gw} не входит ни в одну подсеть {iface.name}",
                ))

    for network, prefixes in subnet_prefixes.items():
        if len(prefixes) > 1:
            masks = ", ".join(f"/{prefix} ({', '.join(sorted(set(hosts)))})"
                              for prefix, hosts in sorted(prefixes.items()))
            issues.append(FleetIssue(
                "mask-mismatch", "warning",
                f"Одна сеть {network} с разными масками: {masks}",
            ))
    return issues


def fleet_lines(scans: list[HostScan]) -> list[str]:
    """Краткая сводка стенда для CLI/TUI."""
    lines: list[str] = []
    for scan in scans:
        if not scan.ok or scan.snapshot is None:
            lines.append(f"[!] {scan.node.name:12} {scan.node.target:26} недоступен: {scan.error}")
            continue
        system = scan.snapshot.system
        gateways = ", ".join(scan.snapshot.gateways()) or "нет"
        ifaces = ", ".join(
            f"{i.name}({', '.join(a.cidr for a in i.ips if a.scope == 'global') or 'без адреса'})"
            for i in scan.snapshot.interfaces.values() if i.kind != "loopback"
        )
        lines.append(
            f"[ok] {scan.node.name:12} {system.label[:30]:30} шлюз: {gateways}"
        )
        lines.append(f"     интерфейсы: {ifaces or 'нет'}")
        lines.append(f"     DNS: {', '.join(scan.snapshot.dns_servers) or 'нет'}")
    shared = shared_subnets(scans)
    if shared:
        lines.append("")
        lines.append("Общие подсети (связи стенда):")
        lines += [f"  {subnet}: {', '.join(hosts)}" for subnet, hosts in sorted(shared.items())]
    issues = fleet_issues(scans)
    lines.append("")
    if issues:
        lines.append("Проблемы:")
        for issue in issues:
            mark = {"critical": "[C]", "warning": "[!]", "info": "[i]"}[issue.severity]
            lines.append(f"  {mark} {issue.message}")
    else:
        lines.append("Проблем между узлами не обнаружено.")
    return lines


# ------------------------------------------------------------------ деплой
PROJECT_FILES = ["bin", "core", "modules", "ui", "conf", "README.md", "AGENTS.md"]


def deploy_module(
    node: Node,
    project_root: Path,
    module_id: str,
    *,
    dry_run: bool = False,
    timeout: float = 900.0,
):
    """Скопировать проект на узел и применить модуль там (локально для узла).

    Возвращает CompletedProcess последней команды (код и вывод для отчёта).
    """
    remote = RemoteHost(node)
    check = remote.run("command -v python3", timeout=15)
    if check.returncode != 0:
        return subprocess.CompletedProcess([], 127, "", "python3 не найден на узле")

    with tempfile.TemporaryDirectory(prefix="ulim-pack-") as tmp:
        archive = Path(tmp) / "ulim.tar.gz"
        # Через core.system.run: правило «внешние команды только там», к тому же
        # появляется таймаут и код 127 вместо необработанного FileNotFoundError,
        # если tar в системе нет.
        # conf/inventory.conf исключаем: в нём пароли узлов, а копия проекта
        # уезжает в /tmp на каждой машине (секреты не должны покидать хост).
        tar = run(
            ["tar", "-C", str(project_root), "--exclude=.git", "--exclude=__pycache__",
             "--exclude=*.pyc", "--exclude=conf/*.conf",
             "-czf", str(archive), *PROJECT_FILES],
            timeout=120,
        )
        if tar.returncode != 0:
            return subprocess.CompletedProcess(tar.args, tar.returncode, tar.stdout, tar.stderr)
        made = remote.run("mktemp -d /tmp/ulim-deploy.XXXXXX", timeout=15)
        if made.returncode != 0:
            return made
        remote_dir = made.stdout.strip().splitlines()[-1] if made.stdout.strip() else ""
        if not re.fullmatch(r"/tmp/ulim-deploy\.[A-Za-z0-9]{6}", remote_dir):
            return subprocess.CompletedProcess(made.args, 1, made.stdout,
                                                "узел вернул некорректный временный каталог")
        result = subprocess.CompletedProcess([], 1, "", "развёртывание не запущено")
        try:
            copied = remote.copy(archive, remote_dir, timeout=120)
            if copied.returncode != 0:
                result = copied
            else:
                unpack = remote.run(
                    f"cd {shlex.quote(remote_dir)} && tar xzf ulim.tar.gz && rm -f ulim.tar.gz",
                    timeout=60,
                )
                if unpack.returncode != 0:
                    result = unpack
                elif dry_run:
                    command = (
                        f"cd {shlex.quote(remote_dir)} && "
                        f"python3 bin/ulim apply {shlex.quote(module_id)} --yes --dry-run"
                    )
                    result = remote.run(command, timeout=timeout)
                else:
                    prefix = remote.sudo_prefix()
                    command = (
                        f"cd {shlex.quote(remote_dir)} && "
                        f"{prefix}python3 bin/ulim apply {shlex.quote(module_id)} --yes"
                    )
                    result = remote.run(command, timeout=timeout, input_text=remote.sudo_input())
        finally:
            cleanup = remote.run(f"rm -rf -- {shlex.quote(remote_dir)}", timeout=30)
            if cleanup.returncode != 0:
                detail = (cleanup.stderr or cleanup.stdout).strip()[:300]
                if result.returncode == 0:
                    result = subprocess.CompletedProcess(result.args, cleanup.returncode,
                                                        result.stdout, detail or "не удалось удалить временный каталог")
                else:
                    result.stderr = (result.stderr + "\n" + (detail or "не удалось удалить временный каталог")).strip()
        return result
