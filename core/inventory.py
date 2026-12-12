"""Инвентарь узлов стенда.

Формат conf/inventory.conf (INI):

    [node:DE-ISP]
    host = 192.168.100.254
    user = sshuser
    port = 22
    # ключ (предпочтительно) или пароль для sshpass:
    # key = ~/.ssh/id_ed25519
    # password = учебный-пароль
    become = true

Файл с паролями в git не попадает (.gitignore); в репозитории только
inventory.example. Пароль используется через переменную окружения SSHPASS,
а не аргумент командной строки.
"""
from __future__ import annotations

import configparser
import logging
import os
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger("ulim.inventory")


@dataclass
class Node:
    """Одна удалённая машина стенда."""

    name: str
    host: str
    user: str = "root"
    port: int = 22
    key: str = ""
    password: str = ""
    become: bool = False

    @property
    def target(self) -> str:
        return f"{self.user}@{self.host}"

    def describe(self) -> str:
        return f"{self.name:12} {self.target:28} порт {self.port}"


def load_inventory(path: str | Path) -> list[Node]:
    """Прочитать узлы из INI-файла (пустой список, если файла нет)."""
    path = Path(path)
    if not path.is_file():
        return []
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read(path, encoding="utf-8")
    except (configparser.Error, UnicodeDecodeError) as exc:
        # битый INI раньше давал traceback; теперь — понятный пустой список
        log.error("инвентарь %s не разобран: %s", path, exc)
        return []
    nodes: list[Node] = []
    secrets_found = False
    for section in parser.sections():
        if not section.startswith("node:"):
            continue
        data = parser[section]
        host = data.get("host", "").strip()
        if not host:
            continue
        password = data.get("password", "").strip()
        if password:
            secrets_found = True
        try:
            port = int(data.get("port", "22") or 22)
            if not 1 <= port <= 65535:
                raise ValueError("порт должен быть в диапазоне 1..65535")
        except ValueError as exc:
            log.warning("некорректный порт в %s [%s]: %s; используется 22", path, section, exc)
            port = 22
        try:
            become = data.getboolean("become", fallback=False)
        except ValueError:
            log.warning("некорректное значение become в %s [%s]; используется false", path, section)
            become = False
        nodes.append(Node(
            name=section.split(":", 1)[1].strip(),
            host=host,
            user=data.get("user", "root").strip() or "root",
            port=port,
            key=data.get("key", "").strip(),
            password=password,
            become=become,
        ))
    _check_permissions(path, secrets_found)
    return nodes


def _check_permissions(path: Path, has_passwords: bool) -> None:
    """Файл с паролями должен быть 600 (правило AGENTS: секреты).

    Это предупреждение, а не отказ: разбирать стенд можно и с 640, но пароль
    в читаемом всеми файле — риск, о котором пользователь обязан узнать.
    """
    if not has_passwords or not hasattr(os, "geteuid"):
        return  # на не-POSIX системах права не проверить
    try:
        mode = path.stat().st_mode & 0o777
    except OSError:
        return
    if mode & 0o077:
        log.warning(
            "в %s есть пароли, но права %04o: выполните chmod 600 %s", path, mode, path
        )
