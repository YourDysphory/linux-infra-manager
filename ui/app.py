"""TUI ULIM на curses: рабочая панель и экраны управления.

Запуск:
    ulim          (или ulim tui)

Все данные берутся из реального обнаружения; действия, меняющие систему,
выполняются только после подтверждения и с бэкапом (DeploymentEngine).
Оформление: цветовая тема в ui/widgets.py (256 цветов, если терминал умеет).

Главный экран показывает навигацию и живую сводку инфраструктуры в двух
колонках; остальные экраны используют общий заголовок и подсказки клавиш.
"""
from __future__ import annotations

import curses
import os
from pathlib import Path

from core import __version__
from core.backup import BackupManager
from core.configuration_engine import ConfigurationEngine
from core.context import load_context
from core.deployment_engine import DeploymentEngine
from core.logger import tail_log
from core.proxmox import ProxmoxResult, discover_proxmox
from core.state import StateStore
from core.system import is_root, run
from core.validation_engine import ValidationEngine
from core.host_discovery import NetworkScan
from core.virtualization_discovery import VirtualizationResult, discover_local_virtual_machines
from ui.configuration_view import draw_configure, draw_deployment_result
from ui.dashboard import draw_dashboard
from ui.fleet_view import draw_fleet_menu
from ui.module_menu import draw_module_menu
from ui.network_view import draw_network_view
from ui.proxmox_view import draw_proxmox_view
from ui.discovery_view import draw_discovery_view
from ui.topology_view import draw_topology
from ui.widgets import (
    attr,
    draw_footer,
    draw_frame,
    init_theme,
    message,
    ask,
    pager,
    progress_text,
    safe_addstr,
    window_offset,
)

# (иконка, пункт меню, строка-описание под списком)
MENU_ITEMS = [
    ("▣", "Обзор системы", "интерфейсы, адреса, шлюзы, статусы модулей"),
    ("◈", "Сетевая топология", "обнаруженные объекты сети и конфликты"),
    ("⌘", "Задать сеть", "топология поверх обнаруженной: адреса интерфейсов"),
    ("⇄", "Узлы стенда (SSH)", "инвентарь узлов, обнаружение, deploy"),
    ("⚙", "Управление компонентами", "статусы модулей, конфиги, службы"),
    ("⇩", "Установка компонентов", "пакеты и зависимости (pkg)"),
    ("✦", "Автоматическая настройка", "план модуля, diff, применение"),
    ("⚑", "Управление службами", "старт, стоп, перезапуск, автозапуск"),
    ("✓", "Проверка инфраструктуры", "health всех установленных компонентов"),
    ("≣", "Логи и диагностика", "последний журнал ULIM"),
    ("☰", "Настройки системы", "dry-run, каталоги бэкапов и состояния"),
    ("▤", "Виртуальные машины Proxmox", "гости из локального PVE или настроенного API"),
    ("⌕", "Обнаружение сети и ВМ", "активный поиск узлов и локальных виртуальных машин"),
]

# заголовки групп перед пунктом с указанным индексом
MENU_GROUPS = {0: "ОБЗОР", 4: "КОМПОНЕНТЫ", 7: "ОБСЛУЖИВАНИЕ"}


class App:
    def __init__(self, win):
        self.win = win
        self.dry_run = True
        self.project_root = Path(__file__).resolve().parent.parent
        self.inventory = Path(os.environ.get("ULIM_INVENTORY", self.project_root / "conf" / "inventory.conf"))
        self.log_file = self._find_log()
        self.proxmox_result: ProxmoxResult = discover_proxmox(timeout=2)
        self.virtualization_result: VirtualizationResult = discover_local_virtual_machines()
        self.network_scan: NetworkScan | None = None
        self.refresh()

    # -- контекст -----------------------------------------------------
    def refresh(self) -> None:
        self.snapshot, self.topology, self.modules, self.view = load_context()

    @staticmethod
    def _find_log() -> Path | None:
        directory = Path(os.environ.get("ULIM_LOG_DIR", "/var/log/ulim"))
        files = sorted(directory.glob("*.log")) if directory.is_dir() else []
        return files[-1] if files else None

    # -- главное меню -------------------------------------------------
    def _panel_row(self, y: int, left: int, width: int, text: str,
                   style: str = "") -> None:
        """Вывести строку внутри правой информационной карточки."""
        if width < 4:
            return
        border = attr("border")
        safe_addstr(self.win, y, left, "│", border)
        safe_addstr(self.win, y, left + 2, text[:max(0, width - 4)], attr(style))
        safe_addstr(self.win, y, left + width - 1, "│", border)

    def _draw_vm_card(self, top: int, left: int, width: int) -> int:
        """Показать число реально обнаруженных ВМ и вернуть следующую строку."""
        if width < 22:
            return top
        border = attr("border")
        safe_addstr(self.win, top, left, "┌" + "─" * (width - 2) + "┐", border)
        self._panel_row(top + 1, left, width, "ВИРТУАЛЬНЫЕ МАШИНЫ", "accent")

        if self.network_scan is None:
            hosts = len({item.address for item in self.snapshot.neighbours
                         if item.state.lower() not in {"failed", "incomplete"}})
            host_text = f"Узлы сети: {hosts} в ARP/NDP-кэше"
            host_style = "dim"
        else:
            hosts = len(self.network_scan.hosts)
            host_text = f"Узлы сети: {hosts} обнаружено"
            host_style = "title"
        self._panel_row(top + 2, left, width, host_text, host_style)

        result = self.proxmox_result
        local = self.virtualization_result
        vm_count = len(result.vms) + len(local.vms)
        vm_known = result.available or bool(local.sources)
        vm_text = f"Виртуальные машины: {vm_count}" if vm_known else "Виртуальные машины: неизвестно"
        self._panel_row(top + 3, left, width, vm_text,
                        "ok" if vm_known else "warn")
        providers = list(local.sources)
        if result.available:
            providers.append(result.source)
        if not providers:
            providers = ["гипервизор не найден"]
        self._panel_row(top + 4, left, width, "Источники: " + ", ".join(providers), "dim")
        safe_addstr(self.win, top + 5, left,
                    "└" + "─" * (width - 2) + "┘", border)
        return top + 6

    def _draw_infrastructure_panel(self, top: int, left: int, width: int) -> None:
        """Правая колонка: Proxmox, сведения о хосте и состояние системы."""
        if width < 22:
            return
        height, _ = self.win.getmaxyx()
        next_y = self._draw_vm_card(top, left, width)
        if self.proxmox_result.error and next_y < height - 3:
            safe_addstr(self.win, next_y, left + 1,
                        self.proxmox_result.error[:max(0, width - 3)], attr("warn"))
        y = max(top + 7, next_y + 1)

        def section(title: str) -> None:
            nonlocal y
            if y < height - 3:
                safe_addstr(self.win, y, left, f"▌ {title}",
                            attr("accent", curses.A_BOLD))
            y += 1

        def row(label: str, value: str, style: str = "") -> None:
            nonlocal y
            if y < height - 3:
                available = max(0, width - 14)
                safe_addstr(self.win, y, left + 1, f"{label:<11}", attr("dim"))
                safe_addstr(self.win, y, left + 13, value[:available], attr(style))
            y += 1

        system = self.snapshot.system
        addresses = []
        for iface in self.snapshot.interfaces.values():
            if not iface.up:
                continue
            for address in iface.ipv4():
                if address.scope == "global":
                    addresses.append(address.cidr)
        gateways = self.snapshot.gateways()
        section("ТЕКУЩИЙ УЗЕЛ")
        row("Хост", system.hostname, "title")
        os_details = f"{system.label} · {system.arch}"
        if system.distro_family != "unknown":
            os_details += f" · {system.distro_family}"
        row("ОС", os_details)
        row("Ядро", system.kernel)
        row("Адрес", addresses[0] if addresses else "не обнаружен",
            "ok" if addresses else "dim")
        row("Шлюз", gateways[0] if gateways else "не обнаружен",
            "" if gateways else "dim")

        section("СОСТОЯНИЕ")
        row("Модули", str(len(self.modules.all())), "accent")
        row("Объекты", str(len(self.topology.nodes)), "accent")
        conflicts = len(self.topology.conflicts)
        row("Конфликты", str(conflicts), "err" if conflicts else "ok")

    def _menu_rows(self) -> list[tuple[str, str, int]]:
        """Строки меню: («group»|«item», текст, индекс пункта или -1)."""
        rows: list[tuple[str, str, int]] = []
        for i, (icon, title, _desc) in enumerate(MENU_ITEMS):
            if i in MENU_GROUPS:
                rows.append(("group", MENU_GROUPS[i], -1))
            number = str(i + 1) if i < 9 else ("0" if i == 9 else " ")
            rows.append(("item", f"{number}  {icon}  {title}", i))
        return rows

    def main_menu(self) -> int:
        index = 0
        rows = self._menu_rows()
        row_of = {item: row for row, (kind, _text, item) in enumerate(rows) if kind == "item"}
        while True:
            right = (f"{self.snapshot.system.hostname} · "
                     f"dry-run: {'да' if self.dry_run else 'НЕТ'}")
            height, width = draw_frame(self.win, f"ULIM {__version__}", right)
            show_panel = width >= 78
            panel_left = (43 if width >= 94 else 40) if show_panel else width
            panel_width = width - panel_left - 3 if show_panel else 0
            nav_width = panel_left - 4 if show_panel else width - 6
            safe_addstr(self.win, 2, 3, "НАВИГАЦИЯ", attr("accent", curses.A_BOLD))
            if show_panel:
                self._draw_infrastructure_panel(2, panel_left, panel_width)
            top = 3
            body = max(1, height - top - 5)
            offset = window_offset(row_of[index], body, len(rows))
            for row in range(body):
                position = offset + row
                if position >= len(rows):
                    break
                kind, text, item = rows[position]
                y = top + row
                if kind == "group":
                    safe_addstr(self.win, y, 3, f"▌ {text}", attr("accent", curses.A_BOLD))
                elif item == index:
                    safe_addstr(self.win, y, 3,
                                f" ▸ {text[:max(0, nav_width - 5)]} ",
                                attr("sel", curses.A_BOLD))
                else:
                    safe_addstr(self.win, y, 5, text[:max(0, nav_width - 2)])
            safe_addstr(self.win, height - 3, 3,
                        MENU_ITEMS[index][2][:max(0, nav_width - 2)],
                        attr("dim"))
            hint = ("↑/↓ выбор  Enter открыть  1–9 переход  q выход" if width >= 60
                    else "↑/↓ Enter  q выход")
            draw_footer(self.win, hint)
            self.win.refresh()
            key = self.win.getch()
            if key in (curses.KEY_UP, ord("k")):
                index = max(0, index - 1)
            elif key in (curses.KEY_DOWN, ord("j")):
                index = min(len(MENU_ITEMS) - 1, index + 1)
            elif key == curses.KEY_HOME:
                index = 0
            elif key == curses.KEY_END:
                index = len(MENU_ITEMS) - 1
            elif ord("1") <= key <= ord("9"):
                index = key - ord("1")
            elif key == ord("0"):
                index = 9
            elif key in (10, 13, curses.KEY_ENTER):
                return index
            elif key in (ord("q"), 27):
                return -1

    # -- главный цикл ------------------------------------------------
    def run(self) -> int:
        while True:
            choice = self.main_menu()
            if choice < 0:
                return 0
            try:
                self.dispatch(choice)
            except Exception as exc:  # TUI не должен падать от ошибки экрана
                message(self.win, f"Ошибка: {type(exc).__name__}: {exc}")
            self.refresh()

    def dispatch(self, choice: int) -> None:
        if choice == 0:
            draw_dashboard(self.win, self.snapshot, self.topology, self.modules.all())
        elif choice == 1:
            draw_topology(self.win, self.topology)
        elif choice == 2:
            if draw_network_view(self.win, self.snapshot, self.project_root):
                message(self.win, "Сеть сохранена: модули увидят её при следующем плане")
        elif choice == 3:
            draw_fleet_menu(
                self.win, self.modules.all(), self.dry_run,
                self.inventory, self.project_root,
            )
        elif choice in (4, 5, 6):
            self.modules_flow(MENU_ITEMS[choice][1])
        elif choice == 7:
            self.services_flow()
        elif choice == 8:
            self.validate_flow()
        elif choice == 9:
            self.logs_flow()
        elif choice == 10:
            self.settings_flow()
        elif choice == 11:
            result = draw_proxmox_view(
                self.win, self.modules.all(), self.dry_run,
                self.inventory, self.project_root,
            )
            if result is not None:
                self.proxmox_result = result
        elif choice == 12:
            scan, virtual_machines, proxmox = draw_discovery_view(
                self.win, self.snapshot, self.inventory,
            )
            self.network_scan = scan
            self.virtualization_result = virtual_machines
            self.proxmox_result = proxmox

    # -- компоненты ---------------------------------------------------
    def modules_flow(self, title: str) -> None:
        selected = draw_module_menu(self.win, self.modules.all(), title)
        if not selected:
            return
        engine = ConfigurationEngine(self.modules, self.view)
        changesets = engine.build(selected)
        if not draw_configure(self.win, changesets, self.dry_run):
            return
        blockers = [
            f"{cs.module_id}: {c.message}"
            for cs in changesets for c in cs.plan.conflicts if c.severity == "critical"
        ]
        if blockers:
            message(self.win, "Критические конфликты, применение отменено:\n\n" + "\n".join(blockers))
            return
        self.apply_changesets(changesets)

    def apply_changesets(self, changesets) -> None:
        curses.def_prog_mode()
        curses.endwin()
        result = None
        try:
            engine = DeploymentEngine(
                BackupManager(),
                ValidationEngine(),
                StateStore().load(),
                dry_run=self.dry_run,
            )
            result = engine.apply(changesets, confirm=lambda text: True)
        finally:
            curses.reset_prog_mode()
            self.win.refresh()
        # При исключении внутри apply() result не определён: раньше это давало
        # UnboundLocalError, который прятал настоящую ошибку.
        if result is not None:
            draw_deployment_result(self.win, result)

    # -- службы --------------------------------------------------------
    def services_flow(self) -> None:
        modules = [m for m in self.modules.all() if m.service]
        index = 0
        while True:
            height, _width = draw_frame(
                self.win, "Управление службами",
                f"{len(modules)} с службой",
            )
            win = self.win
            safe_addstr(win, 1, 2,
                        f"{'ID':14} {'СЛУЖБА':22} {'СОСТОЯНИЕ':14} ПАКЕТ",
                        attr("head", curses.A_BOLD))
            body = max(1, height - 5)
            offset = window_offset(index, body, len(modules))
            for row in range(body):
                i = offset + row
                if i >= len(modules):
                    break
                module = modules[i]
                status = module.status()
                y = 2 + row
                if i == index:
                    safe_addstr(win, y, 2,
                                f"{module.id:14} {module.service:22} {status.service:14} "
                                f"{'да' if status.installed else 'нет'}",
                                attr("sel", curses.A_BOLD))
                    continue
                service_style = {"active": "ok", "failed": "err", "inactive": "warn"}.get(
                    status.service, "dim"
                )
                x = 2
                for text, style in [
                    (f"{module.id:14} ", "accent"),
                    (f"{module.service:22} ", ""),
                    (f"{status.service:14} ", service_style),
                    (("да" if status.installed else "нет"), "ok" if status.installed else "dim"),
                ]:
                    safe_addstr(win, y, x, text, attr(style))
                    x += len(text)
            draw_footer(
                win,
                "↑/↓ выбор  s старт  x стоп  r перезапуск  e автозапуск  q выход",
                progress_text(offset, body, len(modules)),
            )
            win.refresh()
            key = win.getch()
            if key in (curses.KEY_UP, ord("k")):
                index = max(0, index - 1)
                continue
            if key in (curses.KEY_DOWN, ord("j")):
                index = min(len(modules) - 1, index + 1)
                continue
            if key in (ord("q"), 27):
                return
            actions = {ord("s"): "start", ord("x"): "stop", ord("r"): "restart", ord("e"): "enable"}
            if key in actions and modules:
                module = modules[index]
                action = actions[key]
                if not is_root():
                    message(self.win, "Для управления службами нужен root: запустите ulim через sudo")
                    continue
                if not ask(self.win, f"systemctl {action} {module.service}?"):
                    continue
                curses.def_prog_mode()
                curses.endwin()
                out = run(["systemctl", action, module.service], timeout=120)
                module.invalidate_status()  # состояние службы изменилось
                curses.reset_prog_mode()
                self.win.refresh()
                message(
                    self.win,
                    f"systemctl {action} {module.service}\nкод: {out.returncode}\n"
                    f"{(out.stdout + out.stderr).strip()[:500]}",
                )

    # -- проверки ------------------------------------------------------
    def validate_flow(self) -> None:
        validator = ValidationEngine()
        lines: list = []
        for module in self.modules.all():
            status = module.status()
            if not status.installed and status.config_state == "absent":
                continue
            lines.append((f"▌ {module.id}", "accent"))
            checks = validator.module_health(module)
            if not checks:
                lines.append(("  нет проверок", "dim"))
            for check in checks:
                style = {"ok": "ok", "fail": "err", "skip": "warn"}[check.status]
                mark = {"ok": "ok  ", "fail": "FAIL", "skip": "skip"}[check.status]
                lines.append((f"  [{mark}] {check.name}  {check.detail}", style))
            lines.append("")
        pager(self.win, "Проверка инфраструктуры", lines or
              [("Нет установленных компонентов для проверки.", "dim")])

    # -- логи ----------------------------------------------------------
    def logs_flow(self) -> None:
        if self.log_file is None:
            message(self.win, "Лог не найден. Запустите ulim с правами или проверьте ULIM_LOG_DIR.")
            return
        lines = [(line, "err" if "ERROR" in line else ("warn" if "WARNING" in line else ""))
                 for line in tail_log(self.log_file, 500)]
        pager(self.win, f"Логи: {self.log_file}", lines)

    # -- настройки -----------------------------------------------------
    def settings_flow(self) -> None:
        while True:
            draw_frame(self.win, "Настройки системы", "d переключить  q выход")
            rows = [
                ("dry-run", "ВКЛ — изменения только показываются" if self.dry_run
                 else "ВЫКЛ — изменения применяются", "ok" if self.dry_run else "warn"),
                ("бэкапы", os.environ.get("ULIM_BACKUP_DIR", "/var/backups/ulim"), ""),
                ("состояние", os.environ.get("ULIM_STATE_FILE", "/var/lib/ulim/state.json"), ""),
                ("лог", str(self.log_file or "нет"), ""),
                ("root", "да" if is_root() else "нет (применение изменений недоступно)",
                 "ok" if is_root() else "warn"),
            ]
            for i, (key, value, style) in enumerate(rows):
                safe_addstr(self.win, 2 + i, 2, f"{key + ':':12}", attr("accent", curses.A_BOLD))
                safe_addstr(self.win, 2 + i, 14, value, attr(style))
            draw_footer(self.win, "d переключить dry-run  q выход")
            self.win.refresh()
            key = self.win.getch()
            if key == ord("d"):
                self.dry_run = not self.dry_run
            elif key in (ord("q"), 27):
                return


def _main(win) -> int:
    init_theme()
    return App(win).run()


def run_app() -> int:
    return curses.wrapper(_main)
