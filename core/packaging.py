"""Универсальный пакетный слой ULIM.

Поддерживаются менеджеры пакетов:
    apt (Debian/Ubuntu/ALT), dnf, yum, pacman, zypper, apk, xbps, eopkg, emerge.

Установка файлов:
    *.rpm  → dnf/yum/zypper/apt (ALT понимает rpm) или rpm -Uvh;
    *.deb  → dpkg -i (+ зависимости) или apt; на rpm-системах — alien,
             если он установлен;
    *.apk, *.pkg.tar.*, *.xbps, *.eopkg → соответствующим менеджером.

Все функции с dry_run=True только возвращают команду, ничего не меняя.
"""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

DRY = "dry-run"


@dataclass(frozen=True)
class PackageManager:
    id: str
    binary: str
    install: tuple[str, ...]
    update: tuple[str, ...] = ()
    query: tuple[str, ...] = ()
    file_install: tuple[str, ...] = ()
    file_exts: tuple[str, ...] = field(default=())

    def install_argv(self, names: list[str]) -> list[str]:
        return [*self.install, *names]

    def file_argv(self, path: str) -> list[str]:
        return [*self.file_install, path]


MANAGERS: tuple[PackageManager, ...] = (
    PackageManager(
        "apt", "apt-get", ("apt-get", "install", "-y"), ("apt-get", "update"),
        query=("dpkg", "-s"), file_install=("apt-get", "install", "-y"), file_exts=(".deb", ".rpm"),
    ),
    PackageManager(
        "dnf", "dnf", ("dnf", "install", "-y"), (),
        query=("rpm", "-q"), file_install=("dnf", "install", "-y"), file_exts=(".rpm",),
    ),
    PackageManager(
        "yum", "yum", ("yum", "install", "-y"), (),
        query=("rpm", "-q"), file_install=("yum", "install", "-y"), file_exts=(".rpm",),
    ),
    PackageManager(
        "pacman", "pacman", ("pacman", "-S", "--noconfirm"), ("pacman", "-Sy"),
        query=("pacman", "-Q"), file_install=("pacman", "-U", "--noconfirm"),
        file_exts=(".pkg.tar.zst", ".pkg.tar.xz", ".pkg.tar.gz"),
    ),
    PackageManager(
        "zypper", "zypper", ("zypper", "--non-interactive", "install"), ("zypper", "refresh"),
        query=("rpm", "-q"), file_install=("zypper", "--non-interactive", "install"),
        file_exts=(".rpm",),
    ),
    PackageManager(
        "apk", "apk", ("apk", "add"), ("apk", "update"),
        query=("apk", "info", "-e"), file_install=("apk", "add"), file_exts=(".apk",),
    ),
    PackageManager(
        "xbps", "xbps-install", ("xbps-install", "-y"), ("xbps-install", "-S"),
        query=("xbps-query",), file_install=("xbps-install", "-y"), file_exts=(".xbps",),
    ),
    PackageManager(
        "eopkg", "eopkg", ("eopkg", "install", "-y"), ("eopkg", "update-repo"),
        query=("eopkg", "info"), file_install=("eopkg", "install", "-y"),
        file_exts=(".eopkg",),
    ),
    PackageManager(
        "emerge", "emerge", ("emerge",), query=("qlist",),
    ),
)


def _which(name: str) -> str | None:
    return shutil.which(name)


def detect_managers() -> list[PackageManager]:
    """Все пакетные менеджеры, доступные в системе (по наличию бинарника)."""
    return [manager for manager in MANAGERS if _which(manager.binary)]


def detect_manager(
    *,
    distro_id: str = "",
    distro_like: list[str] | tuple[str, ...] = (),
    available: list[str] | None = None,
) -> PackageManager | None:
    """Выбрать нативный менеджер с учётом дистрибутива.

    На некоторых образах установлено несколько пакетных инструментов. Выбор
    по фиксированному глобальному порядку мог, например, принять dnf в Ubuntu
    или apt-get в ALT за основной менеджер. ID/ID_LIKE задаёт предпочтение;
    остальные реально найденные инструменты остаются безопасным запасным вариантом.
    `available` принимает имена бинарников из удалённого read-only обнаружения.
    """
    managers = detect_managers() if available is None else [
        manager for manager in MANAGERS
        if manager.binary in set(available)
    ]
    if not managers:
        return None

    from core.system import distro_family

    family = distro_family(distro_id, distro_like)
    preference = {
        "alt": ("apt", "dnf", "yum", "rpm"),
        "debian": ("apt", "dpkg", "dnf", "yum"),
        "redhat": ("dnf", "yum", "apt", "zypper"),
        "suse": ("zypper", "dnf", "yum", "apt"),
        "arch": ("pacman", "apt", "dnf"),
        "alpine": ("apk", "apt", "dnf"),
        "void": ("xbps", "apt", "dnf"),
        "solus": ("eopkg", "apt", "dnf"),
        "gentoo": ("emerge", "apt", "dnf"),
    }.get(family, ("apt", "dnf", "yum", "pacman", "zypper", "apk", "xbps", "eopkg", "emerge"))
    by_id = {manager.id: manager for manager in managers}
    return next((by_id[item] for item in preference if item in by_id), managers[0])


def _run(argv: list[str], timeout: float = 600.0) -> subprocess.CompletedProcess:
    """Выполнить команду через core.system.run (правило: команды без shell).

    Раньше здесь был собственный subprocess.run: без логирования и с другим
    поведением при отсутствии бинарника. Единая точка запуска — core.system.run,
    она же превращает «команды нет» в код 127 и таймаут в код 124.
    """
    from core.system import run

    return run(argv, timeout=timeout)


def _query_binaries(manager: PackageManager | None) -> list[list[str]]:
    """Чем проверять установленность пакета: сначала нативная база, потом менеджер.

    rpm/dpkg отвечают за миллисекунды и знают пакеты ALT (apt-get там есть,
    а база — RPM); запрос apt-get/dnf идёт последним, только если нативного
    инструмента нет.
    """
    queries: list[list[str]] = []
    for fallback in (("rpm", "-q"), ("dpkg", "-s")):
        if _which(fallback[0]):
            queries.append(list(fallback))
    if manager and manager.query and _which(manager.query[0]):
        if list(manager.query) not in queries:
            queries.append(list(manager.query))
    return queries


def is_installed(name: str, manager: PackageManager | None = None) -> bool:
    """Установлен ли пакет (по первой доступной базе пакетов)."""
    for query in _query_binaries(manager or detect_manager()):
        if _run([*query, name], timeout=15).returncode == 0:
            return True
    return False


def installed_version(name: str, manager: PackageManager | None = None) -> str:
    """Версия установленного пакета, если удалось узнать."""
    if _which("rpm"):
        out = _run(["rpm", "-q", "--qf", "%{VERSION}", name], timeout=15)
        if out.returncode == 0:
            return out.stdout.strip()
    if _which("dpkg-query"):
        out = _run(["dpkg-query", "-W", "-f=${Version}", name], timeout=15)
        if out.returncode == 0:
            return out.stdout.strip()
    return ""


_INDICES_UPDATED: set[str] = set()


def install(names: list[str], *, dry_run: bool = False, manager: PackageManager | None = None) -> tuple[bool, str]:
    """Установить пакеты по именам. (успех, пояснение)."""
    manager = manager or detect_manager()
    if manager is None:
        return False, "менеджер пакетов не найден"
    # Устаревший индекс (ALT-зеркала рассинхронизированы) даёт код 100:
    # один раз за процесс обновляем список пакетов, ошибку не считаем фатальной.
    if not dry_run and manager.update and manager.id not in _INDICES_UPDATED:
        _INDICES_UPDATED.add(manager.id)
        _run(list(manager.update), timeout=300)
    argv = manager.install_argv(names)
    if dry_run:
        return True, f"{DRY}: {' '.join(argv)}"
    out = _run(argv)
    ok = out.returncode == 0
    return ok, (f"{' '.join(argv)}: код {out.returncode}\n" + (out.stdout + out.stderr).strip()[-500:])


def update(*, dry_run: bool = False, manager: PackageManager | None = None) -> tuple[bool, str]:
    """Обновить индексы пакетов (apt-get update и аналоги)."""
    manager = manager or detect_manager()
    if manager is None or not manager.update:
        return True, "обновление индексов не требуется"
    if dry_run:
        return True, f"{DRY}: {' '.join(manager.update)}"
    out = _run(list(manager.update), timeout=300)
    return out.returncode == 0, (out.stdout + out.stderr).strip()[-300:]


MULTIPART_SUFFIXES: tuple[str, ...] = (".pkg.tar.zst", ".pkg.tar.xz", ".pkg.tar.gz")


def _archive_suffix(name: str) -> str:
    """Расширение пакета с учётом составных (Arch: linux.pkg.tar.zst).

    Path.suffix даёт «.zst», поэтому такой файл не совпадал с file_exts
    pacman (".pkg.tar.zst") и установка локального пакета Arch не работала.
    """
    lowered = name.lower()
    for known in MULTIPART_SUFFIXES:
        if lowered.endswith(known):
            return known
    return Path(name).suffix


def install_file(path: str | Path, *, dry_run: bool = False, manager: PackageManager | None = None) -> tuple[bool, str]:
    """Установить локальный пакет (.rpm/.deb/...). (успех, пояснение).

    Сначала менеджер по расширению, затем разумные fallback:
      .deb без dpkg → alien (если есть) → установка полученного rpm;
      .rpm без rpm-менеджера → rpm -Uvh напрямую.
    """
    file = Path(path)
    if not file.is_file():
        return False, f"файл не найден: {file}"
    suffix = _archive_suffix(file.name)
    manager = manager or detect_manager()

    candidates: list[list[str]] = []
    # apt ставит .deb только при наличии dpkg (Debian/Ubuntu), а .rpm — при наличии rpm
    # (ALT Linux: apt-get поверх RPM-базы). Несовместимое расширение не предлагаем.
    apt_compatible = not (
        (suffix == ".deb" and manager and manager.id == "apt" and not _which("dpkg"))
        or (suffix == ".rpm" and manager and manager.id == "apt" and not _which("rpm"))
    )
    if (
        manager and apt_compatible
        and (suffix in manager.file_exts or not manager.file_exts)
        and manager.file_install and _which(manager.file_install[0])
    ):
        candidates.append(manager.file_argv(str(file)))
    if suffix == ".rpm" and _which("rpm"):
        candidates.append(["rpm", "-Uvh", "--replacepkgs", str(file)])
    if suffix == ".deb":
        if _which("dpkg"):
            candidates.append(["dpkg", "-i", str(file)])
            if _which("apt-get"):
                candidates.append(["apt-get", "install", "-f", "-y"])
        if _which("alien"):
            candidates.append(["alien", "-r", str(file)])
    if not candidates:
        return False, f"нечем установить {file.name}: нет подходящего менеджера (расширение {suffix})"

    if dry_run:
        return True, f"{DRY}: " + " ; ".join(" ".join(c) for c in candidates)
    details = []
    errors: list[str] = []
    for argv in candidates:
        out = _run(argv)
        details.append(f"{' '.join(argv)} → код {out.returncode}")
        if out.returncode == 0:
            return True, "; ".join(details)
        errors.append((out.stdout + out.stderr).strip()[-400:])
    # Кандидаты — это цепочка замен, а не взаимоисключающие варианты: `dpkg -i`
    # часто падает на неудовлетворённых зависимостях, и именно следующий шаг
    # `apt-get install -f -y` их добирает. Поэтому идём по цепочке до первого
    # успеха, а не выходим на первой ошибке.
    return False, "; ".join(details) + "\n" + (errors[-1] if errors else "")


def describe_managers() -> list[str]:
    """Таблица доступных менеджеров для CLI/TUI."""
    lines = []
    for manager in detect_managers():
        lines.append(
            f"{manager.id:8} {manager.binary:14} установка: {' '.join(manager.install)}"
            + (f"  файлы: {', '.join(manager.file_exts)}" if manager.file_exts else "")
        )
    return lines or ["менеджеры пакетов не найдены"]
