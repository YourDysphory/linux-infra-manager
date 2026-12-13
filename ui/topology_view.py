"""Экран «Сетевая топология» с цветовой легендой достоверности.

Показываются только объекты, которые действительно обнаружены.
Предположения помечаются «[P]» и жёлтым, неизвестные параметры не рисуются
как обнаруженные устройства (никаких выдуманных узлов).
"""
from __future__ import annotations

from core.topology import Topology
from ui.widgets import Line, pager

LEGEND: list[Line] = [
    ("Легенда:", "accent"),
    ("  [D] обнаружено (confirmed)", "ok"),
    ("  [P] предполагается (assumed)", "warn"),
    ("  [C] конфликт", "err"),
    ("  [!] требует внимания", "warn"),
]


def topology_lines(topology: Topology) -> list[Line]:
    lines: list[Line] = [
        (f"Модель на {topology.generated_at}", "title"),
        (f"Отпечаток: {topology.fingerprint}", "dim"),
        "",
        *LEGEND,
        "",
    ]
    sections = [
        ("interface", "Интерфейсы"),
        ("vpn", "VPN"),
        ("address", "Адреса"),
        ("subnet", "Подсети"),
        ("gateway", "Шлюзы"),
        ("route", "Маршруты"),
        ("dns", "DNS"),
        ("service", "Службы"),
        ("listener", "Слушатели портов"),
    ]
    for kind, title in sections:
        nodes = topology.by_kind(kind)
        if not nodes:
            continue
        lines.append((f"▌ {title} ({len(nodes)})", "accent"))
        for node in nodes:
            if node.confidence == "confirmed":
                lines.append((f"  [D] {node.label}", ""))
            else:
                lines.append((f"  [P] {node.label}", "warn"))
            if node.edges:
                targets = ", ".join(edge.split(":", 1)[1] for edge in node.edges[:4])
                lines.append((f"        связи: {targets}", "dim"))
        lines.append("")
    if topology.conflicts:
        lines.append((f"▌ Конфликты ({len(topology.conflicts)})", "err"))
        for conflict in topology.conflicts:
            if conflict.severity == "critical":
                lines.append((f"  [C] {conflict.message}", "err"))
            elif conflict.severity == "warning":
                lines.append((f"  [!] {conflict.message}", "warn"))
            else:
                lines.append((f"  [i] {conflict.message}", "dim"))
    else:
        lines.append(("✓ Конфликтов не обнаружено.", "ok"))
    return lines


def draw_topology(win, topology: Topology) -> None:
    pager(win, "Сетевая топология", topology_lines(topology), "↑/↓ прокрутка, q выход")
