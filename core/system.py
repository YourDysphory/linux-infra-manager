"""Системные сведения и запуск внешних команд.

Правила:
  * команды запускаются без shell (список аргументов), с таймаутом;
  * отсутствие инструмента — не исключение, а пустой результат;
  * каждая выполненная команда попадает в лог (logging.getLogger("ulim.cmd")).
"""
from __future__ import annotations

import functools
import logging
import os
import platform
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger("ulim.cmd")

# аргументы, значение которых нельзя писать в лог
_SECRET_MARKS = ("password", "passwd", "secret", "token", "privatekey", "adminpass")


def _redact(args: list[str] | tuple[str, ...]) -> list[str]:
    """Скрыть значения секретных аргументов (`--adminpass=...` и т.п.).

    samba-tool принимает пароль аргументом, а run() пишет всю команду в
    DEBUG-лог, который файловый обработчик складывает в /var/log/ulim:
    без этой замены пароль администратора домена оказывался в открытом логе.
    """
    result: list[str] = []
    hide_next = False
    for arg in args:
        if hide_next:
            result.append("***")
            hide_next = False
            continue
        name, sep, _value = arg.partition("=")
        if any(mark in name.lower() for mark in _SECRET_MARKS):
            if sep:
                result.append(f"{name}=***")
            else:
                result.append(arg)
                hide_next = True
            continue
        result.append(arg)
    return result


@dataclass(frozen=True)
class SystemInfo:
    """Что известно о текущей системе."""

    hostname: str
    distro_id: str
    distro_name: str
    version: str
    kernel: str
    arch: str
    package_manager: str
    initialized_systemd: bool = False
    distro_like: tuple[str, ...] = ()
    distro_family: str = "unknown"

    @property
    def label(self) -> str:
        name = self.distro_name or self.distro_id or "Linux"
        return f"{name} {self.version}".strip()


def _os_release(path: Path = Path("/etc/os-release")) -> dict[str, str]:
    data: dict[str, str] = {}
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            data[key] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    return data


def detect_package_manager() -> str:
    """Основной менеджер пакетов (см. core/packaging.py): apt, dnf, ..."""
    from core.packaging import detect_manager  # без цикла импорта

    rel = _os_release()
    manager = detect_manager(
        distro_id=rel.get("ID", ""),
        distro_like=rel.get("ID_LIKE", "").split(),
    )
    return manager.id if manager else ""


_DISTRO_FAMILIES = {
    "alt": {"alt", "altlinux"},
    "debian": {"debian", "ubuntu", "linuxmint", "astra", "pop", "raspbian", "devuan", "kali", "elementary", "zorin"},
    "redhat": {"fedora", "rhel", "redhat", "centos", "rocky", "almalinux", "ol", "oracle", "scientific"},
    "suse": {"suse", "opensuse", "opensuse-leap", "opensuse-tumbleweed", "sled", "sles"},
    "arch": {"arch", "archlinux", "manjaro", "endeavouros", "artix"},
    "alpine": {"alpine"},
    "void": {"void"},
    "solus": {"solus"},
    "gentoo": {"gentoo", "funtoo"},
}


def distro_family(distro_id: str, distro_like: tuple[str, ...] | list[str] = ()) -> str:
    """Определить семейство по ID и ID_LIKE, не выводя его из менеджера пакетов."""
    candidates = [distro_id.strip().lower(), *(item.strip().lower() for item in distro_like)]
    for candidate in candidates:
        for family, ids in _DISTRO_FAMILIES.items():
            if candidate in ids:
                return family
    return "unknown"


def detect_system() -> SystemInfo:
    rel = _os_release()
    distro_id = rel.get("ID", "")
    distro_like = tuple(rel.get("ID_LIKE", "").split())
    return SystemInfo(
        hostname=platform.node(),
        distro_id=distro_id,
        distro_name=rel.get("NAME", ""),
        version=rel.get("VERSION_ID", ""),
        kernel=platform.release(),
        arch=platform.machine(),
        package_manager=detect_package_manager(),
        initialized_systemd=Path("/run/systemd/system").is_dir(),
        distro_like=distro_like,
        distro_family=distro_family(distro_id, distro_like),
    )


def is_root() -> bool:
    return os.geteuid() == 0


# Debian/Ubuntu и производные. Отдельная проверка нужна потому, что в ALT Linux
# тоже есть apt-get: судить о дистрибутиве по менеджеру пакетов нельзя.
DEBIAN_FAMILY = frozenset({
    "debian", "ubuntu", "linuxmint", "astra", "pop", "raspbian", "devuan", "kali",
})


@functools.lru_cache(maxsize=1)
def _distro_id_cached() -> str:
    return _os_release().get("ID", "").strip().lower()


def is_debian_family() -> bool:
    """Дистрибутив из семейства Debian (там другие имена systemd-юнитов)."""
    rel = _os_release()
    return distro_family(rel.get("ID", ""), rel.get("ID_LIKE", "").split()) == "debian"


def which(name: str) -> str | None:
    return shutil.which(name)


def run(
    args: list[str] | tuple[str, ...],
    *,
    timeout: float = 30.0,
    check: bool = False,
    input_text: str | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Выполнить команду и вернуть результат (текстом).

    FileNotFoundError превращается в код 127: так «инструмента нет»
    обрабатывается как обычный неуспех, а не как падение.
    """
    log.debug("run: %s", " ".join(_redact(args)))
    try:
        return subprocess.run(
            list(args),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=check,
            input=input_text,
            env={**os.environ, **(env or {})},
        )
    except FileNotFoundError:
        return subprocess.CompletedProcess(list(args), 127, "", f"не найдено: {args[0]}")
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or ""
        err = exc.stderr or ""
        if isinstance(out, bytes):
            out = out.decode(errors="replace")
        if isinstance(err, bytes):
            err = err.decode(errors="replace")
        return subprocess.CompletedProcess(list(args), 124, out, f"таймаут {timeout}с")


def run_ok(*args: str, **kwargs) -> bool:
    """Успешно ли выполнилась команда (без вывода)."""
    return run(list(args), **kwargs).returncode == 0
