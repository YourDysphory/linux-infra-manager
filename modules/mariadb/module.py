"""MariaDB: сервер баз данных.

План:
  * порт 3306 проверяется на занятость;
  * bind-address по умолчанию LAN-адрес (БД нужна другим машинам стенда) с
    предупреждением об ограничении пользователей;
  * конфиг — отдельный файл в каталоге include (путь зависит от дистрибутива).
"""
from __future__ import annotations

from core.system import detect_system
from core.topology import Conflict
from modules.base import BaseModule, CheckResult, FileChange, ModulePlan

HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


def conf_path() -> str:
    for candidate in ("/etc/my.cnf.d", "/etc/mysql/mariadb.conf.d", "/etc/mysql/conf.d"):
        from pathlib import Path

        if Path(candidate).is_dir():
            return f"{candidate}/ulim.cnf"
    return "/etc/my.cnf.d/ulim.cnf"


class MariadbModule(BaseModule):
    id = "mariadb"
    title = "MariaDB"
    description = "СУБД MariaDB"
    packages = {"dnf": ["mariadb-server"], "apt": ["mariadb-server"], "default": ["mariadb-server"]}
    service = "mariadb"
    provides = ["sql"]
    ports = [(3306, "tcp")]
    topology_keys = ["ports", "subnets"]

    def __init__(self):
        self.config_paths = [conf_path()]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        plan.settings["port"] = 3306
        port = plan.settings["port"]
        owner = view.port_owner(port, "tcp")
        if owner and owner not in ("mariadbd", "mysqld"):
            plan.conflicts.append(Conflict(
                "port-conflict", "critical", f"tcp/{port} занят ({owner})",
            ))
        address = ""
        candidates = view.lan_candidates()
        if candidates:
            v4 = [a for a in candidates[0].ipv4() if a.scope == "global"]
            address = v4[0].address if v4 else ""
        plan.settings["bind_address"] = address or "127.0.0.1"
        plan.settings["config_path"] = conf_path()
        plan.notes.append(f"Конфигурация: {plan.settings['config_path']}")
        plan.notes.append(f"Слушает {plan.settings['bind_address']}:3306")
        if address:
            plan.warnings.append("БД доступна из сети: ограничьте пользователей конкретными хостами")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "bind_address" not in s:
            return []
        content = HEADER + f"""[mysqld]
bind-address = {s['bind_address']}
port         = {s['port']}
skip-networking = 0
skip-name-resolve
"""
        return [FileChange(path=s["config_path"], content=content, reason="сетевые параметры MariaDB")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        binary = self.tool("mariadbd") or self.tool("mysqld")
        if not binary:
            return [CheckResult("mariadbd --validate-config", None, "MariaDB не установлена")]
        conf = next((f for f in files if f.path.endswith("ulim.cnf")), None)
        if conf is None:
            return []
        import tempfile
        from pathlib import Path

        with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False) as fh:
            fh.write(conf.content)
            tmp = fh.name
        # --validate-config и --help открывают настоящие сокеты (падают, если
        # служба уже работает) - изолируем проверку от живой базы.
        try:
            out = self.run([
                binary, f"--defaults-file={tmp}", "--help", "--verbose",
                "--socket=/tmp/ulim-validate.sock", "--port=0", "--skip-networking",
            ])
        finally:
            Path(tmp).unlink(missing_ok=True)
        detail = (out.stdout + out.stderr).strip()
        if out.returncode != 0 and "InnoDB" in detail:
            # datadir ещё не инициализирован до первого запуска службы
            return [CheckResult("mariadbd (проверка конфига)", None,
                                "InnoDB не инициализирован до первого запуска службы")]
        return [CheckResult("mariadbd (проверка конфига)", out.returncode == 0, detail[-400:])]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        # Проверяем тот адрес и порт, что реально записаны в конфиг: при
        # bind-address = LAN-IP проверка 127.0.0.1 не могла подключиться и
        # откатывала корректно применённую базу.
        bind = (plan.settings.get("bind_address") if plan else "") or "127.0.0.1"
        try:
            port = int((plan.settings.get("port") if plan else 0) or 3306)
        except (TypeError, ValueError):
            port = 3306
        if plan is None:
            # без плана адрес неизвестен: конфиг мог привязать базу к LAN-адресу.
            # Берём адрес реального слушателя из ss, иначе 127.0.0.1.
            out = self.run(["ss", "-ltnp"])
            for line in out.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 4 and ("mariadbd" in line or "mysqld" in line) \
                        and parts[3].rsplit(":", 1)[-1] == str(port):
                    bind = parts[3].rsplit(":", 1)[0]
                    break
        # первый запуск инициализирует datadir: порт может открыться через
        # десятки секунд после «служба активна», поэтому ждём дольше обычного
        results = [validator.service(self.service or "mariadb", wait=15),
                   validator.tcp_port(port, bind, wait=15)]
        admin = self.tool("mariadb-admin") or self.tool("mysqladmin")
        if admin:
            out = self.run([admin, "ping"], timeout=15)
            results.append(CheckResult("mariadb-admin ping", out.returncode == 0,
                                       (out.stdout + out.stderr).strip()[:200]))
        return results
