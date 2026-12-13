"""Redis: in-memory хранилище (localhost, без открытия в сеть).

План:
  * отдельный файл /etc/redis/ulim.conf, подключается через include;
  * bind 127.0.0.1 и protected-mode: наружу не открываем (это осознанно);
  * ограничение памяти, чтобы не съесть RAM машины.
"""
from __future__ import annotations

from core.system import is_debian_family
from core.topology import Conflict
from modules.base import BaseModule, CheckResult, FileChange, ModulePlan

CONFIG = "/etc/redis/ulim.conf"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


class RedisModule(BaseModule):
    id = "redis"
    title = "Redis"
    description = "In-memory хранилище"
    packages = {"dnf": ["redis"], "apt": ["redis-server"], "default": ["redis"]}
    config_paths = [CONFIG]
    ports = [(6379, "tcp")]
    topology_keys = ["ports"]

    def __init__(self):
        # пакет redis-server в Debian/Ubuntu даёт юнит redis-server.service;
        # `systemctl enable --now redis` там падал и откатывал весь apply
        if is_debian_family():
            self.service = self.detect_service("redis-server", "redis")
        else:
            self.service = self.detect_service("redis", "redis-server")

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        owner = view.port_owner(6379, "tcp")
        if owner and owner not in ("redis-server", "redis"):
            plan.conflicts.append(Conflict(
                "port-conflict", "critical", f"tcp/6379 занят ({owner})",
            ))
        plan.notes.append("Слушает только 127.0.0.1 (protected-mode)")
        plan.notes.append(f"Подключите include \"{CONFIG}\" в redis.conf")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        content = HEADER + """bind 127.0.0.1
port 6379
protected-mode yes
maxmemory 256mb
maxmemory-policy allkeys-lru
"""
        return [FileChange(path=CONFIG, content=content, reason="параметры Redis")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        return [CheckResult("redis", None, "нет неразрушающей проверки конфига: проверка в health")]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service(self.service or "redis"), validator.tcp_port(6379)]
        if self.tool("redis-cli"):
            out = self.run(["redis-cli", "ping"])
            results.append(CheckResult("redis-cli ping", out.stdout.strip() == "PONG",
                                       out.stdout.strip() or out.stderr.strip()))
        return results
