"""PostgreSQL: сервер баз данных.

План:
  * порт 5432 проверяется на занятость;
  * на Fedora кластер инициализируется `postgresql-setup --initdb`, если данных нет;
  * в Debian/Ubuntu кластер создаётся пакетом;
  * конфиги PostgreSQL не перезаписываются (это чужой сложный конфиг):
    модуль отвечает за установку, кластер и службу, проверка реальная.
"""
from __future__ import annotations

from pathlib import Path

from core.system import detect_system
from core.topology import Conflict
from modules.base import BaseModule, CheckResult, CommandAction, ModulePlan


class PostgresqlModule(BaseModule):
    id = "postgresql"
    title = "PostgreSQL"
    description = "СУБД PostgreSQL"
    packages = {"dnf": ["postgresql-server"], "apt": ["postgresql"],
                # ALT: служба и серверные бинарники - в postgresql18-server
                "alt": ["postgresql18-server"], "default": ["postgresql-server"]}
    service = "postgresql"
    provides = ["sql"]
    ports = [(5432, "tcp")]
    topology_keys = ["ports"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        owner = view.port_owner(5432, "tcp")
        if owner and owner not in ("postgres", "postmaster"):
            plan.conflicts.append(Conflict(
                "port-conflict", "critical", f"tcp/5432 занят ({owner})",
            ))
        pm = detect_system().package_manager
        if pm == "dnf" and not (Path("/var/lib/pgsql/data") / "PG_VERSION").exists():
            plan.commands.append(CommandAction(
                "инициализация кластера PostgreSQL", ["postgresql-setup", "--initdb"],
            ))
        elif Path("/etc/init.d/postgresql").exists() and not (
                Path("/var/lib/pgsql/data") / "PG_VERSION").exists():
            # ALT: кластер не создан пакетом - initdb делает init-скрипт
            plan.commands.append(CommandAction(
                "инициализация кластера PostgreSQL", ["/etc/init.d/postgresql", "initdb"],
            ))
        plan.notes.append("Слушает localhost:5432 (конфиг PostgreSQL не перезаписывается)")
        plan.notes.append("Удалённый доступ: настройте postgresql.conf и pg_hba.conf под задачу")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list:
        return []

    def validate_static(self, files: list) -> list[CheckResult]:
        return [CheckResult("конфиг PostgreSQL", None, "чужой конфиг не проверяем: проверка службы в health")]

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        # каталог данных появляется только после установки пакета:
        # проверку и initdb переносим из analyze сюда.
        data = Path("/var/lib/pgsql/data")
        if not (data / "PG_VERSION").exists():
            if Path("/etc/init.d/postgresql").exists():
                # init-скрипт ALT спрашивает пароль суперпользователя (нужен
                # терминал) и требует пустой каталог: делаем то же явно и
                # неинтерактивно. Каталог без PG_VERSION - не кластер.
                plan.commands.append(CommandAction(
                    "очистить неинициализированный каталог данных",
                    ["sh", "-c", f"[ -f {data}/PG_VERSION ] || find {data} -mindepth 1 -delete"],
                ))
                plan.commands.append(CommandAction(
                    "инициализация кластера PostgreSQL",
                    ["su", "postgres", "-s", "/bin/sh", "-c",
                     f"initdb -D {data} --auth-local=trust --auth-host=md5"],
                ))
            elif self.tool("postgresql-setup"):
                plan.commands.append(CommandAction(
                    "инициализация кластера PostgreSQL",
                    ["postgresql-setup", "--initdb"],
                ))
        return super().prepare_apply(plan)

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service("postgresql"), validator.tcp_port(5432)]
        if self.tool("psql") and self.tool("runuser"):
            # -w: не спрашивать пароль интерактивно; при scram-аутентификации
            # это не провал службы, а незаданный пароль роли postgres
            out = self.run(["runuser", "-u", "postgres", "--", "psql", "-w", "-tAc", "select 1"], timeout=15)
            if out.returncode != 0 and "no password supplied" in (out.stderr or ""):
                results.append(CheckResult("psql select 1", None,
                                           "нужен пароль postgres (pg_hba scram-sha-256): пропущено"))
                return results
            results.append(CheckResult("psql select 1", out.returncode == 0 and "1" in out.stdout,
                                       (out.stdout + out.stderr).strip()[:200]))
        return results
