"""Экран активного обнаружения узлов сети и локальных виртуальных машин."""
from __future__ import annotations

import curses
import concurrent.futures
import ipaddress
from pathlib import Path

from core.fleet import collect_remote
from core.host_discovery import NetworkScan, discover_network
from core.inventory import Node, load_inventory
from core.network_discovery import Snapshot
from core.proxmox import ProxmoxResult, discover_proxmox
from core.virtualization_discovery import VirtualizationResult, discover_local_virtual_machines
from ui.widgets import attr, draw_footer, draw_frame, progress_text, safe_addstr, window_offset


def _ssh_facts(scan: NetworkScan, inventory_path: Path) -> dict[str, str]:
    """Считать ОС по SSH только для точных совпадений с настроенным инвентарём."""
    by_address: dict[str, list[Node]] = {}
    for node in load_inventory(inventory_path):
        try:
            address = str(ipaddress.ip_address(node.host.split("%", 1)[0]))
        except ValueError:
            continue
        by_address.setdefault(address, []).append(node)

    work = []
    for host in scan.hosts:
        matches = by_address.get(host.address, [])
        if host.state == "up" and len(matches) == 1:
            work.append((host.address, matches[0]))
    facts: dict[str, str] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        pending = {pool.submit(collect_remote, node, 15): address for address, node in work}
        for future in concurrent.futures.as_completed(pending):
            address = pending[future]
            try:
                result = future.result()
            except Exception:
                continue
            if result.ok and result.snapshot:
                system = result.snapshot.system
                facts[address] = " · ".join(filter(None, (
                    system.hostname, system.label, system.distro_family,
                    system.package_manager,
                )))
            else:
                facts[address] = "SSH настроен, факты недоступны"
    return facts


def _refresh(snapshot: Snapshot, inventory_path: Path):
    curses.def_prog_mode()
    curses.endwin()
    try:
        print("ULIM: сканирую сеть и гипервизоры; опрашиваю узлы с SSH из инвентаря…")
        result = discover_network(snapshot)
        facts = _ssh_facts(result, inventory_path)
        virtual_machines = discover_local_virtual_machines()
        proxmox = discover_proxmox(timeout=10)
    finally:
        curses.reset_prog_mode()
    return result, virtual_machines, proxmox, facts


def _vm_rows(local: VirtualizationResult, proxmox: ProxmoxResult) -> list[tuple[str, str, str, str, str]]:
    rows = [
        (vm.provider, vm.name, vm.state, ", ".join(vm.addresses) or "не обнаружен", vm.guest_os or "не определена")
        for vm in local.vms
    ]
    rows.extend(
        ("Proxmox " + vm.kind.upper(), vm.name, vm.status, f"VMID {vm.vmid}", "не определена")
        for vm in proxmox.vms
    )
    return rows


def draw_discovery_view(win, snapshot: Snapshot, inventory_path: Path):
    """Обновить инвентарь сети и гипервизоров и показать результаты в TUI."""
    scan, local, proxmox, facts = _refresh(snapshot, inventory_path)
    tab = "hosts"
    index = 0
    while True:
        if tab == "hosts":
            rows = [
                (host.address, host.state, host.mac or "—", host.method,
                 facts.get(host.address, "ОС не определена"))
                for host in scan.hosts
            ]
            title = "Узлы локально подключённых сетей"
            right = f"{len(scan.hosts)} узлов · " + (scan.method or "ARP/NDP")
            height, width = draw_frame(win, title, right)
            safe_addstr(win, 1, 2,
                        f"{'АДРЕС':16} {'СТАТУС':11} {'MAC':18} {'ИСТОЧНИК':12} ФАКТЫ ИЗ SSH",
                        attr("accent", curses.A_BOLD))
            body = max(1, height - 7)
            offset = window_offset(index, body, len(rows))
            for row in range(body):
                i = offset + row
                if i >= len(rows):
                    break
                address, state, mac, method, remote = rows[i]
                text = (f"{address:16} {('доступен' if state == 'up' else 'в ARP/NDP'):11} "
                        f"{mac:18} {method[:12]:12} {remote}")
                style = "ok" if state == "up" else "dim"
                safe_addstr(win, 2 + row, 2, text[:max(0, width - 4)],
                            attr("sel", curses.A_BOLD) if i == index else attr(style))
            note_y = min(height - 4, 2 + body)
            safe_addstr(win, note_y, 2,
                        ("Подсети: " + (", ".join(scan.networks) or "не найдены"))[:max(0, width - 4)],
                        attr("dim"))
            for warning_index, warning in enumerate(scan.warnings[:2], start=1):
                if note_y + warning_index < height - 2:
                    safe_addstr(win, note_y + warning_index, 2, warning[:max(0, width - 4)], attr("warn"))
            if not rows:
                safe_addstr(win, 2, 2, "Ответивших узлов и записей ARP/NDP не найдено.", attr("dim"))
            footer = "Tab/v виртуальные машины  r повторить сканирование  q выход"
        else:
            rows = _vm_rows(local, proxmox)
            title = "Обнаруженные виртуальные машины"
            sources = [*local.sources, *([proxmox.source] if proxmox.available else [])]
            height, width = draw_frame(win, title, f"{len(rows)} машин · {', '.join(sources) or 'источники не найдены'}")
            safe_addstr(win, 1, 2,
                        f"{'ГИПЕРВИЗОР':17} {'ИМЯ':24} {'СОСТОЯНИЕ':14} {'АДРЕС / ID':20} ГОСТЕВАЯ ОС",
                        attr("accent", curses.A_BOLD))
            body = max(1, height - 5)
            offset = window_offset(index, body, len(rows))
            for row in range(body):
                i = offset + row
                if i >= len(rows):
                    break
                provider, name, state, address, guest_os = rows[i]
                line = f"{provider[:17]:17} {name[:24]:24} {state[:14]:14} {address[:20]:20} {guest_os}"
                style = "ok" if state.lower() in ("running", "активна") else "dim"
                safe_addstr(win, 2 + row, 2, line[:max(0, width - 4)],
                            attr("sel", curses.A_BOLD) if i == index else attr(style))
            if not rows:
                safe_addstr(win, 2, 2, "Гипервизоры не обнаружены или список ВМ пуст.", attr("dim"))
            warning = " · ".join(item for item in (*local.warnings, proxmox.error) if item)
            if warning and height > 4:
                safe_addstr(win, height - 3, 2, warning[:max(0, width - 4)], attr("warn"))
            footer = "Tab/n узлы сети  r обновить  q выход"

        draw_footer(win, footer, progress_text(window_offset(index, body, len(rows)), body, len(rows)))
        win.refresh()
        key = win.getch()
        if key in (curses.KEY_UP, ord("k")):
            index = max(0, index - 1)
        elif key in (curses.KEY_DOWN, ord("j")):
            index = min(max(0, len(rows) - 1), index + 1)
        elif key in (9, ord("v"), ord("V")):
            tab = "vms" if tab == "hosts" else "hosts"
            index = 0
        elif key in (ord("n"), ord("N")):
            tab, index = "hosts", 0
        elif key in (ord("r"), ord("R")):
            scan, local, proxmox, facts = _refresh(snapshot, inventory_path)
            index = 0
        elif key in (ord("q"), 27):
            return scan, local, proxmox
