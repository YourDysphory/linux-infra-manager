"""Экран «Задать сеть»: пользовательская топология поверх обнаруженной.

Показывает интерфейсы с действующими IPv4-адресами (уже с наложенными
переопределениями). Enter на строке — задать адрес/маску, Del/d — сбросить
переопределение интерфейса, r — сбросить всё. Файл: conf/network.json.
"""
from __future__ import annotations

import curses

from core.network_override import (
    load_overrides, normalize_cidr, override_path, save_overrides,
)
from ui.widgets import attr, draw_footer, draw_frame, message, safe_addstr, window_offset


def _ask_text(win, prompt: str, default: str = "") -> str | None:
    """Строка ввода в нижней части экрана (Esc — отмена)."""
    height, width = win.getmaxyx()
    y = height - 2
    text = list(default)
    while True:
        safe_addstr(win, y, 2, " " * max(0, width - 4))
        safe_addstr(win, y, 2, f"{prompt}: {''.join(text)}",
                    attr("accent", curses.A_BOLD))
        win.refresh()
        key = win.getch()
        if key in (10, 13, curses.KEY_ENTER):
            return "".join(text)
        if key == 27:
            return None
        if key in (curses.KEY_BACKSPACE, 127, 8):
            if text:
                text.pop()
        elif 32 <= key < 127:
            text.append(chr(key))


def draw_network_view(win, snapshot, project_root) -> bool:
    """Экран заданной сети. True, если что-то изменилось."""
    path = override_path(project_root)
    index = 0
    changed = False
    interfaces = sorted(snapshot.interfaces.values(), key=lambda item: item.name)
    while interfaces:
        overrides = load_overrides(path)
        height, _width = draw_frame(
            win, "Задать сеть",
            f"{len(overrides)} переопределено · {path.name}",
        )
        safe_addstr(win, 1, 2,
                    f"{'ИНТЕРФЕЙС':12} {'ДЕЙСТВУЮЩИЙ АДРЕС':22} ЗАДАНО",
                    attr("head", curses.A_BOLD))
        body = max(1, height - 5)
        offset = window_offset(index, body, len(interfaces))
        for row in range(body):
            i = offset + row
            if i >= len(interfaces):
                break
            iface = interfaces[i]
            address = next((a.cidr for a in iface.ipv4() if a.scope == "global"), "-")
            given = overrides.get(iface.name, "")
            line = f"{iface.name:12} {address:22} {given or '-'}"
            safe_addstr(win, 2 + row, 2, line,
                        attr("sel", curses.A_BOLD) if i == index else attr(""))
        draw_footer(win, "↑/↓ выбор  Enter задать  d сбросить  r сбросить всё  q назад")
        win.refresh()
        key = win.getch()
        if key in (curses.KEY_UP, ord("k")):
            index = max(0, index - 1)
        elif key in (curses.KEY_DOWN, ord("j")):
            index = min(len(interfaces) - 1, index + 1)
        elif key in (10, 13, curses.KEY_ENTER):
            iface = interfaces[index]
            current = overrides.get(iface.name, "")
            text = _ask_text(win, iface.name, current)
            if text:
                try:
                    overrides[iface.name] = normalize_cidr(text)
                except ValueError as exc:
                    message(win, str(exc))
                    continue
                save_overrides(path, overrides)
                changed = True
        elif key in (ord("d"), curses.KEY_DC):
            iface = interfaces[index]
            if iface.name in overrides:
                overrides.pop(iface.name)
                save_overrides(path, overrides)
                changed = True
        elif key == ord("r"):
            save_overrides(path, {})
            changed = True
        elif key in (ord("q"), 27):
            return changed
    return changed
