"""Единый интерфейс модуля ULIM.

Новый компонент = каталог modules/<id>/ с классом-наследником BaseModule.
Ядро и TUI не знают о конкретных модулях: они работают через этот контракт.

Цикл жизни:
    status()              что сейчас в системе (пакет/служба/конфиг);
    analyze(view)         план на основе топологии: настройки, конфликты;
    render(plan)          содержимое файлов и команды из плана;
    validate_static(...)  проверка конфигов ДО применения (бинарник -t);
    prepare_apply(plan)   шаги, возможные только после установки пакетов
                          (например, генерация ключей WireGuard);
    health(plan)          реальные проверки ПОСЛЕ применения.

Модуль не меняет систему сам: изменения выполняет DeploymentEngine
через BackupManager после подтверждения пользователя.
"""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from core.system import detect_system, run, which


def find_free_range(
    network,
    reserved: set[str],
    size: int = 100,
):
    """Непрерывный блок адресов с конца подсети, свободный от reserved.

    Используется dnsmasq и dhcpd: диапазон не пересекается со своими
    адресами, шлюзом и соседями из ARP. Возвращает (start, end) или None.
    """
    import ipaddress
    if size <= 0:
        return None

    # Не материализуем все адреса: для сети /8 это миллионы объектов, для
    # IPv6 число адресов вообще не влезает в обычную последовательность.
    if network.version == 4 and network.prefixlen < 31:
        first = int(network.network_address) + 1
        last = int(network.broadcast_address) - 1
    elif network.version == 4:
        first = int(network.network_address)
        last = int(network.broadcast_address)
    else:
        first = int(network.network_address) + 1
        last = int(network.broadcast_address)
    count = last - first + 1
    if count <= 0:
        return None
    size = min(size, count)
    reserved_ips: set[int] = set()
    for text in reserved:
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            continue
        if ip.version == network.version and ip in network:
            reserved_ips.add(int(ip))
    # Ищем промежутки между занятыми адресами (и границами сети) и берём
    # самый верхний, куда влезает size адресов. Старый спуск «от конфликта
    # на size вниз» мог проскочить подходящий промежуток и вернуть None.
    points = sorted(reserved_ips)
    gaps: list[tuple[int, int]] = []
    prev = first - 1
    for point in points:
        if point - 1 >= prev + 1:
            gaps.append((prev + 1, point - 1))
        prev = max(prev, point)
    if last >= prev + 1:
        gaps.append((prev + 1, last))
    for start, end in reversed(gaps):
        if end - start + 1 >= size:
            import ipaddress as _ipaddress

            return _ipaddress.ip_address(end - size + 1), _ipaddress.ip_address(end)
    return None


@dataclass
class CheckResult:
    """Результат проверки: ok=True успех, ok=False провал, ok=None пропуск."""

    name: str
    ok: bool | None
    detail: str = ""

    @property
    def status(self) -> str:
        if self.ok is None:
            return "skip"
        return "ok" if self.ok else "fail"


@dataclass
class FileChange:
    """Предлагаемое изменение файла."""

    path: str
    content: str
    mode: int = 0o644
    reason: str = ""

    def diff(self, old: str | None = None) -> str:
        import difflib

        before = (old if old is not None else self._read_old()).splitlines(keepends=True)
        after = self.content.splitlines(keepends=True)
        return "".join(
            difflib.unified_diff(before, after, fromfile=f"{self.path} (сейчас)",
                                 tofile=f"{self.path} (будет)", n=2)
        )

    def _read_old(self) -> str:
        try:
            return Path(self.path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""


@dataclass
class CommandAction:
    """Команда, которую нужно выполнить (например, правила ufw)."""

    description: str
    argv: list[str]
    rollback_argv: list[str] = field(default_factory=list)
    check_argv: list[str] = field(default_factory=list)
    # Дополнительные обратные команды для одного действия. Выполняются сразу
    # после rollback_argv, в указанном порядке.
    rollback_argvs: list[list[str]] = field(default_factory=list)


@dataclass
class ModulePlan:
    """Результат анализа модуля на текущей топологии."""

    module_id: str
    title: str
    settings: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)
    conflicts: list = field(default_factory=list)  # list[core.topology.Conflict]
    files: list[FileChange] = field(default_factory=list)
    commands: list[CommandAction] = field(default_factory=list)
    service_actions: list[str] = field(default_factory=list)  # enable/restart
    # Некоторые команды требуют уже запущенную службу (например, firewall-cmd).
    start_service_before_commands: bool = False
    packages: list[str] = field(default_factory=list)
    # заполняется ядром при применении
    topology_fingerprint: str = ""

    def has_blockers(self) -> bool:
        return any(getattr(c, "severity", "") == "critical" for c in self.conflicts)


@dataclass
class ModuleStatus:
    """Текущее состояние компонента в системе."""

    installed: bool
    service: str  # active|inactive|failed|not-installed
    version: str
    config_state: str  # managed|present|absent
    package: str = ""


def merge_managed_block(original: str, module_id: str, block: str) -> str:
    """Вставить/заменить блок ULIM между маркерами в чужом конфиге.

    Маркеры: "# BEGIN ULIM <id>" и "# END ULIM <id>". Остальное содержимое
    файла сохраняется байт в байт.
    """
    begin = f"# BEGIN ULIM {module_id}"
    end = f"# END ULIM {module_id}"
    if begin in original and end in original:
        pre = original.split(begin, 1)[0]
        post = original.split(end, 1)[1]
        return pre + begin + "\n" + block.rstrip() + "\n" + end + post
    sep = "" if (not original or original.endswith("\n")) else "\n"
    return original + sep + begin + "\n" + block.rstrip() + "\n" + end + "\n"


def read_text(path: str) -> str:
    """Содержимое файла или пустая строка (для анализа чужих конфигов)."""
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


_DISTRO_PREFERRED_SERVICES: dict[str, list[str]] = {
    "alt": [
        "bind",
        "prometheus-node_exporter",
        "podman.socket",
        "podman",
        "httpd2",
        "php8.3-fpm",
        "php8.2-fpm",
        "php8.1-fpm",
        "smb",
    ],
    "debian": [
        "named",
        "prometheus-node-exporter",
        "docker",
        "apache2",
        "redis-server",
        "smbd",
        "ssh",
    ],
    "redhat": [
        "named",
        "prometheus-node-exporter",
        "docker",
        "httpd",
        "redis",
        "smb",
        "sshd",
    ],
}


class BaseModule:
    """Базовый класс компонента. Наследники задают метаданные и методы."""

    id: str = "base"
    title: str = "Базовый модуль"
    description: str = ""
    # пакеты по менеджеру: {"dnf": [...], "apt": [...], "default": [...]}
    packages: dict[str, list[str]] = {}
    service: str | None = None
    config_paths: list[str] = []
    provides: list[str] = []
    requires: list[str] = []
    conflicts: list[str] = []
    # (порт, протокол) → зачем
    ports: list[tuple[int, str]] = []
    # какие аспекты топологии важны для конфигурации
    topology_keys: list[str] = ["subnets", "ports", "gateways", "dhcp"]
    # модуль должен анализироваться повторно, когда известны порты всех планов
    # (например, ufw: правила открываются под службы)
    consumes_planned_ports: bool = False

    def packages_for(self, pm: str | None = None) -> list[str]:
        from core.system import detect_system

        system = detect_system()
        pm = pm or system.package_manager
        # У модуля могут быть точные имена пакетов для конкретного дистрибутива,
        # семейства (например, redhat) или менеджера. Ищем от самого точного
        # к общему; ALT сохраняет свои overrides даже при наличии apt-get.
        keys = (system.distro_id.lower(), system.distro_family, pm)
        for key in dict.fromkeys(keys):
            if key and key in self.packages:
                return list(self.packages[key])
        return list(self.packages.get("default") or [])

    # -- состояние ---------------------------------------------------
    # Кэш статуса: TUI перерисовывает списки на каждое нажатие клавиши, а
    # status() запускает systemctl и запросы к базе пакетов (~50 мс на модуль).
    _status_cache: ModuleStatus | None = None

    def status(self) -> ModuleStatus:
        if self._status_cache is not None:
            return self._status_cache
        pm = detect_system().package_manager
        pkgs = self.packages_for(pm)
        installed = all(self._pkg_installed(p) for p in pkgs) if pkgs else True
        service = "not-configured"
        if self.service:
            out = run(["systemctl", "is-active", self.service], timeout=5)
            # is-active печатает состояние в stdout; пустой stdout (нет юнита,
            # нет systemd) означает «не активна».
            service = out.stdout.strip() or "inactive"
            if service not in ("active", "inactive", "failed", "activating", "deactivating"):
                service = "inactive"
        config_state = "absent"
        existing = [p for p in self.config_paths if Path(p).exists()]
        if existing:
            # read_text (см. ниже в модуле) не падает на OSError: конфиг с
            # правами 600 под непривилегированным пользователем раньше ронял
            # `ulim modules` целиком.
            managed = all("Управляется ULIM" in read_text(p)[:400] for p in existing)
            config_state = "managed" if managed else "present"
        self._status_cache = ModuleStatus(
            installed=installed,
            service=service if installed else "not-installed",
            version=self._version(),
            config_state=config_state,
            package=pkgs[0] if pkgs else "",
        )
        return self._status_cache

    def invalidate_status(self) -> None:
        """Сбросить кэш статуса (после start/stop/перезапуска службы)."""
        self._status_cache = None

    @staticmethod
    def _pkg_installed(name: str) -> bool:
        from core.packaging import is_installed

        return is_installed(name)

    def _version(self) -> str:
        """Версия пакета, если удалось узнать (без выдумок)."""
        from core.packaging import installed_version

        for pkg in self.packages_for():
            version = installed_version(pkg)
            if version:
                return version
        return ""

    # -- планирование ------------------------------------------------
    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        raise NotImplementedError

    def render(self, plan: ModulePlan) -> list[FileChange]:
        raise NotImplementedError

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        """Проверить конфиги до применения. По умолчанию нечего проверять."""
        return []

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        """Файлы, которые можно получить только после установки пакетов.

        Базовая реализация пересобирает файлы заново. Это принципиально:
        render() вызывается при построении плана, когда пакета ещё нет, и для
        модулей, которые дописывают блок в чужой конфиг (samba, sssd, chrony,
        zabbix-agent), файла на диске в этот момент не существует. Без
        повторного рендера дистрибутивный конфиг, созданный пакетом, затирался
        бы одним блоком ULIM.
        """
        files = self.render(plan)
        plan.files = files
        return files

    def reconfigure(self, plan: ModulePlan) -> list[FileChange]:
        """Пересобрать изменения после правки plan.settings (--set key=value)."""
        files = self.render(plan)
        plan.files = files
        return files

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        return []

    # -- утилиты для наследников -------------------------------------
    @staticmethod
    def detect_service(*candidates: str) -> str:
        """Выбрать имя systemd-юнита из вариантов дистрибутивов.

        Пакеты разных дистрибутивов дают разные юниты (smb/smbd,
        redis/redis-server, node_exporter/prometheus-node-exporter). Сначала
        проверяем, какой из них реально есть в системе, иначе берём
        предпочтительный для текущего дистрибутива, либо первый кандидат.
        """
        if not candidates:
            return ""
        for unit in candidates:
            if which("systemctl") and run(["systemctl", "cat", unit], timeout=5).returncode == 0:
                return unit
        try:
            from core.system import detect_system

            sysinfo = detect_system()
            family = sysinfo.distro_family if sysinfo.distro_family != "unknown" else sysinfo.distro_id.lower()
            preferred = _DISTRO_PREFERRED_SERVICES.get(family, [])
            for pref in preferred:
                if pref in candidates:
                    return pref
        except Exception:
            pass
        return candidates[0]

    @staticmethod
    def tool(name: str) -> str | None:
        return shutil.which(name)

    @staticmethod
    def run(args: list[str], timeout: float = 15.0) -> subprocess.CompletedProcess:
        return run(args, timeout=timeout)
