"""SSH-транспорт для удалённых узлов стенда.

Работает без агента: ssh/scp на удалённую машину.
  * ключ SSH (предпочтительно) — BatchMode=yes, без запросов пароля;
  * пароль — через sshpass и переменную SSHPASS (не в аргументах, не в логах);
  * sudo на удалённой: `sudo -n` (NOPASSWD) или `sudo -S` с паролем в stdin.

Все команды идут через core.system.run (без shell на локальной стороне);
удалённая команда передаётся ssh одной строкой — это осознанно: нам нужен
shell на удалённой стороне для перенаправлений.
"""
from __future__ import annotations

import os
import ipaddress
import shlex
import subprocess
from pathlib import Path

from core.inventory import Node
from core.system import run


class RemoteHost:
    """Удалённая машина: выполнение команд и копирование файлов."""

    def __init__(self, node: Node):
        self.node = node

    # -- сборка команд ----------------------------------------------
    def _ssh_base(self) -> list[str]:
        argv = [
            "ssh",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "ConnectTimeout=7",
            "-p", str(self.node.port),
        ]
        if self.node.key:
            argv += ["-i", os.path.expanduser(self.node.key)]
        if not self.node.password:
            argv += ["-o", "BatchMode=yes"]
        return argv

    def ssh_argv(self, command: str) -> list[str]:
        base = self._ssh_base()
        if self.node.password:
            return ["sshpass", "-e", *base, self.node.target, command]
        return [*base, self.node.target, command]

    def scp_argv(self, local: Path, remote_dir: str) -> list[str]:
        argv = ["scp", "-r", "-P", str(self.node.port),
                "-o", "StrictHostKeyChecking=accept-new",
                "-o", "ConnectTimeout=7"]
        if self.node.key:
            argv += ["-i", os.path.expanduser(self.node.key)]
        if not self.node.password:
            argv += ["-o", "BatchMode=yes"]
        target = self.node.target
        try:
            if ipaddress.ip_address(self.node.host.split("%", 1)[0]).version == 6:
                target = f"{self.node.user}@[{self.node.host}]"
        except ValueError:
            pass
        argv += [str(local), f"{target}:{remote_dir}/"]
        if self.node.password:
            return ["sshpass", "-e", *argv]
        return argv

    def _env(self) -> dict[str, str] | None:
        if self.node.password:
            return {"SSHPASS": self.node.password}
        return None

    # -- действия ----------------------------------------------------
    def run(self, command: str, timeout: float = 60.0, input_text: str | None = None):
        """Выполнить команду на удалённой машине (shell там)."""
        return run(self.ssh_argv(command), timeout=timeout, input_text=input_text, env=self._env())

    def copy(self, local: Path, remote_dir: str, timeout: float = 120.0):
        """Скопировать файл/каталог в каталог на удалённой машине."""
        return run(self.scp_argv(local, remote_dir), timeout=timeout, env=self._env())

    def probe(self) -> tuple[bool, str]:
        """Доступность узла и наличие python3 (без изменений системы)."""
        out = self.run(
            "uname -s 2>/dev/null; "
            "python3 --version 2>/dev/null || echo 'python3: нет'; "
            "id -un 2>/dev/null",
            timeout=15,
        )
        if out.returncode != 0:
            detail = (out.stderr or out.stdout).strip().splitlines()
            return False, detail[-1] if detail else f"код {out.returncode}"
        lines = [line for line in out.stdout.strip().splitlines() if line]
        has_python = any(line.startswith("Python") for line in lines)
        detail = "; ".join(lines) or "ok"
        return has_python, detail

    def sudo_prefix(self) -> str:
        """Префикс для команд, требующих root на удалённой машине."""
        if self.node.user == "root" or not self.node.become:
            return ""
        # become разрешает повышение привилегий, но пароль sudo известен
        # только если задан пароль узла. Без него sudo -S немедленно получал
        # EOF и срывал деплой; для ключевого входа используем NOPASSWD-проверку.
        if self.node.password:
            return "sudo -S -p '' "
        return "sudo -n "

    def sudo_input(self) -> str | None:
        prefix = self.sudo_prefix()
        if prefix.startswith("sudo -S") and self.node.password:
            return self.node.password + "\n"
        return None

    def quoted(self, *parts: str) -> str:
        return " ".join(shlex.quote(part) for part in parts)
