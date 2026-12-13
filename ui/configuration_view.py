"""Экран «Автоматическая настройка»: план, diff и подтверждение."""
from __future__ import annotations

import curses

from core.configuration_engine import ChangeSet
from core.deployment_engine import DeploymentResult
from modules.base import FileChange
from ui.widgets import Line, attr, draw_footer, draw_frame, pager, put_line


def _diff_lines(change: FileChange) -> list[Line]:
    lines: list[Line] = []
    for line in change.diff().splitlines():
        if line.startswith(("+++", "---")):
            style = "dim"
        elif line.startswith("@@"):
            style = "accent"
        elif line.startswith("+"):
            style = "ok"
        elif line.startswith("-"):
            style = "err"
        else:
            style = ""
        lines.append((line, style))
    return lines


def changeset_lines(cs: ChangeSet) -> list[Line]:
    lines: list[Line] = [(f"▌ {cs.module.title} ({cs.module_id})", "title")]
    lines += [(f"  • {note}", "dim") for note in cs.plan.notes]
    lines += [(f"  ~ допущение: {item}", "mark") for item in cs.plan.assumptions]
    lines += [(f"  ! {item}", "warn") for item in cs.plan.warnings]
    for conflict in cs.plan.conflicts:
        lines.append((f"  ✗ [{conflict.severity}] {conflict.message}",
                      "err" if conflict.severity == "critical" else "warn"))
    if cs.module.service:
        lines.append((f"  служба: {cs.module.service} (enable + restart)", "accent"))
    for command in cs.commands:
        lines.append((f"  $ {command.description}", "dim"))
    for change in cs.files:
        lines.append((f"  файл: {change.path}", "accent"))
        lines.extend(_diff_lines(change))
    lines.append("")
    return lines


def configure_lines(changesets: list[ChangeSet]) -> list[Line]:
    files = sum(len(cs.files) for cs in changesets)
    commands = sum(len(cs.commands) for cs in changesets)
    critical = sum(
        1 for cs in changesets for c in cs.plan.conflicts if c.severity == "critical"
    )
    lines: list[Line] = [
        (f"▌ Модулей: {len(changesets)}   файлов: {files}   команд: {commands}"
         f"   критических конфликтов: {critical}",
         "err" if critical else "accent"),
        "",
    ]
    for cs in changesets:
        lines.extend(changeset_lines(cs))
    return lines


def draw_configure(win, changesets: list[ChangeSet], dry_run: bool) -> bool:
    """Показать план; True = пользователь подтвердил применение."""
    lines = configure_lines(changesets)
    offset = 0
    title = "Автоматическая настройка" + (" (DRY-RUN: ничего не изменится)" if dry_run else "")
    while True:
        height, _width = draw_frame(win, title)
        body = height - 3
        for i in range(body):
            index = offset + i
            if index >= len(lines):
                break
            put_line(win, 1 + i, 2, lines[index])
        draw_footer(win, "↑/↓ прокрутка   y применить   n отмена")
        win.refresh()
        key = win.getch()
        if key in (curses.KEY_DOWN, ord("j")):
            offset = min(max(0, len(lines) - body), offset + 1)
        elif key in (curses.KEY_UP, ord("k")):
            offset = max(0, offset - 1)
        elif key == curses.KEY_NPAGE:
            offset = min(max(0, len(lines) - body), offset + body)
        elif key == curses.KEY_PPAGE:
            offset = max(0, offset - body)
        elif key in (ord("y"), ord("Y"), ord("д"), ord("Д")):
            return True
        elif key in (ord("n"), ord("N"), ord("q"), 27):
            return False


def deployment_lines(result: DeploymentResult) -> list[Line]:
    lines: list[Line] = []
    for step in result.steps:
        if step.ok:
            lines.append((f"[ok  ] {step.module_id:12} {step.action:9} {step.target}  {step.detail[:120]}", "ok"))
        else:
            lines.append((f"[FAIL] {step.module_id:12} {step.action:9} {step.target}  {step.detail[:120]}", "err"))
    lines += [(f"  {message}", "warn") for message in result.messages]
    if result.rolled_back:
        lines.append(("ВНИМАНИЕ: изменения откачены (см. шаг rollback).", "err"))
    if result.backup_dir:
        lines.append((f"Бэкап: {result.backup_dir}", "dim"))
    lines.append("")
    lines.append(("Итог: OK" if result.ok else "Итог: FAIL", "ok" if result.ok else "err"))
    return lines


def draw_deployment_result(win, result: DeploymentResult) -> None:
    pager(win, "Результат применения", deployment_lines(result), "↑/↓ прокрутка, q выход")
