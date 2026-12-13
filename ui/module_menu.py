"""Экран «Управление компонентами»: список модулей с многоселектом."""
from __future__ import annotations

import curses

from ui.widgets import (
    attr,
    draw_footer,
    draw_frame,
    progress_text,
    safe_addstr,
    window_offset,
)

HEADER_ID = 5
HEADER = f"{'ID':15} {'НАЗВАНИЕ':29} {'ПАКЕТ':4} {'СЛУЖБА':12} {'ВЕРСИЯ':10} КОНФИГ"


def _service_style(service: str) -> str:
    return {"active": "ok", "failed": "err", "inactive": "warn"}.get(service, "dim")


def _config_style(state: str) -> str:
    return {"managed": "ok", "present": "warn"}.get(state, "dim")


def _row_segments(module, marked: bool) -> list[tuple[str, str]]:
    status = module.status()
    return [
        ("[x] " if marked else "[ ] ", "mark" if marked else "dim"),
        (f"{module.id:15} ", "accent"),
        (f"{module.title[:28]:29} ", ""),
        (f"{('да' if status.installed else 'нет'):4} ", "ok" if status.installed else "dim"),
        (f"{status.service:12} ", _service_style(status.service)),
        (f"{(status.version or '-')[:9]:10} ", "dim"),
        (status.config_state, _config_style(status.config_state)),
    ]


def draw_module_menu(win, modules: list, title: str = "Управление компонентами") -> list[str] | None:
    """Выбрать модули: Space отметить, Enter подтвердить, q отмена."""
    if not modules:
        return None
    index = 0
    marked: set[str] = set()
    while True:
        height, _width = draw_frame(win, title)
        safe_addstr(win, 1, 2, f"     {HEADER}", attr("accent", curses.A_BOLD))
        body = height - 4
        offset = max(0, index - body + 1) if index >= body else 0
        for row in range(body):
            i = offset + row
            if i >= len(modules):
                break
            module = modules[i]
            y = 2 + row
            if i == index:
                plain = (
                    f"{'[x]' if module.id in marked else '[ ]'} {module.id:15} "
                    f"{module.title[:28]:29}"
                )
                safe_addstr(win, y, 2, plain + " " * 40, attr("sel", curses.A_BOLD))
            else:
                x = 2
                for text, style in _row_segments(module, module.id in marked):
                    safe_addstr(win, y, x, text, attr(style))
                    x += len(text)
        safe_addstr(
            win, height - 3, 2,
            f" Отмечено: {len(marked)} из {len(modules)}",
            attr("mark", curses.A_BOLD),
        )
        draw_footer(
            win,
            "↑/↓ выбор  Space отметить  a все  n ненастроенные  Enter продолжить  q отмена",
            progress_text(offset, body, len(modules)),
        )
        win.refresh()
        key = win.getch()
        if key in (curses.KEY_UP, ord("k")):
            index = max(0, index - 1)
        elif key in (curses.KEY_DOWN, ord("j")):
            index = min(len(modules) - 1, index + 1)
        elif key == curses.KEY_NPAGE:
            index = min(len(modules) - 1, index + 10)
        elif key == curses.KEY_PPAGE:
            index = max(0, index - 10)
        elif key == ord(" "):
            module_id = modules[index].id
            marked.symmetric_difference_update({module_id})
        elif key in (ord("a"), ord("A")):
            marked = {m.id for m in modules}
        elif key in (ord("n"), ord("N")):
            marked = {m.id for m in modules if not m.status().installed}
        elif key in (10, 13, curses.KEY_ENTER):
            if marked:
                return [m.id for m in modules if m.id in marked]
            return [modules[index].id]
        elif key in (ord("q"), 27):
            return None
