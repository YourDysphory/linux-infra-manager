"""Экран списка виртуальных машин из Proxmox VE."""
from __future__ import annotations

import curses
from pathlib import Path

from core.fleet import collect_remote, deploy_module
from core.inventory import load_inventory
from core.proxmox import ProxmoxResult, discover_proxmox, format_bytes, match_ssh_node
from ui.module_menu import draw_module_menu
from ui.widgets import ask, attr, draw_footer, draw_frame, message, pager, progress_text, safe_addstr, window_offset


def _memory(vm) -> str:
    if vm.memory is None or vm.max_memory is None:
        return "?"
    return f"{format_bytes(vm.memory)} / {format_bytes(vm.max_memory)}"


def draw_proxmox_view(win, modules: list, dry_run: bool, inventory_path: Path,
                      project_root: Path) -> ProxmoxResult:
    """Выбрать гостя Proxmox и передать его существующему SSH deploy."""
    while True:
        result = discover_proxmox()
        if result.error:
            message(win, result.error)
            return result
        index = 0
        while True:
            height, width = draw_frame(
                win, "Виртуальные машины Proxmox",
                f"{result.source} · {len(result.vms)} машин",
            )
            header = f"{'VMID':>6} {'ТИП':5} {'ИМЯ':22} {'УЗЕЛ':14} {'СОСТОЯНИЕ':12} {'RAM':23} vCPU"
            safe_addstr(win, 1, 2, header[:max(0, width - 4)], attr("head", curses.A_BOLD))
            body = max(1, height - 5)
            offset = window_offset(index, body, len(result.vms))
            for row in range(body):
                i = offset + row
                if i >= len(result.vms):
                    break
                vm = result.vms[i]
                kind = "QEMU" if vm.kind == "qemu" else "LXC"
                vcpu = str(vm.max_cpu) if vm.max_cpu is not None else "?"
                cpu = f" CPU {vm.cpu_usage:.0%}" if vm.cpu_usage is not None else ""
                line = (f"{vm.vmid:>6} {kind:5} {vm.name[:22]:22} {vm.node[:14]:14} "
                        f"{vm.status[:12]:12} {_memory(vm):23} {vcpu}{cpu}")
                style = "ok" if vm.status == "running" else "dim"
                safe_addstr(win, 2 + row, 2, line[:max(0, width - 4)],
                            attr("sel", curses.A_BOLD) if i == index else attr(style))
            if not result.vms:
                safe_addstr(win, 2, 2, "Proxmox доступен; виртуальных машин не найдено.", attr("dim"))
            draw_footer(win, "↑/↓ выбор  d настройка по SSH  r обновить  q выход",
                        progress_text(offset, body, len(result.vms)))
            win.refresh()
            key = win.getch()
            if key in (curses.KEY_UP, ord("k")):
                index = max(0, index - 1)
            elif key in (curses.KEY_DOWN, ord("j")):
                index = min(max(0, len(result.vms) - 1), index + 1)
            elif key in (ord("q"), 27):
                return result
            elif key in (ord("r"), ord("R")):
                break
            elif key in (ord("d"), ord("D")) and result.vms:
                vm = result.vms[index]
                if vm.kind != "qemu" or vm.status != "running":
                    message(win, "Настройка доступна только для работающей QEMU ВМ.")
                    continue
                node = match_ssh_node(vm, load_inventory(inventory_path))
                if node is None:
                    message(win, (
                        f"Для ВМ {vm.name} не найдена однозначная SSH-запись.\n\n"
                        f"Добавьте в {inventory_path} секцию [node:{vm.name}] "
                        "с адресом гостя и SSH-доступом."
                    ))
                    continue
                curses.def_prog_mode()
                curses.endwin()
                scan = collect_remote(node)
                curses.reset_prog_mode()
                win.refresh()
                if not scan.ok or scan.snapshot is None:
                    message(win, f"Не удалось точно обнаружить гостевую систему по SSH:\n\n{scan.error}")
                    continue
                system = scan.snapshot.system
                if not system.distro_id or not system.package_manager:
                    message(win, "Гостевая ОС или менеджер пакетов не определены; настройка остановлена.")
                    continue
                selected = draw_module_menu(
                    win, modules,
                    f"Модули для {vm.name} · {system.label} · {node.host}",
                )
                if not selected:
                    continue
                if not dry_run and not ask(win, f"Применить {', '.join(selected)} на {vm.name}?"):
                    continue
                results = []
                for module_id in selected:
                    curses.def_prog_mode()
                    curses.endwin()
                    deployed = deploy_module(
                        node, project_root, module_id, dry_run=dry_run,
                    )
                    curses.reset_prog_mode()
                    win.refresh()
                    results.append((module_id, deployed))
                    if deployed.returncode != 0:
                        break
                lines = [(f"Гость: {vm.name} · {system.label} · {node.host}", "title")]
                for module_id, deployed in results:
                    lines.append((f"{module_id}: код {deployed.returncode}",
                                  "ok" if deployed.returncode == 0 else "err"))
                    lines += [(line, "") for line in (deployed.stdout or "").splitlines()]
                    lines += [(line, "err") for line in (deployed.stderr or "").splitlines()]
                pager(win, "Настройка Proxmox ВМ", lines)
