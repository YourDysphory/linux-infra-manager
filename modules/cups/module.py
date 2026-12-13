"""CUPS: система печати.

Утилита: ставит cups, включает службу, проверяет веб-интерфейс 631.
Принтеры добавляются пользователем (lpadmin) после запуска службы.
Конфиг cupsd.conf не перезаписывается.
"""
from __future__ import annotations

from modules.base import BaseModule, CheckResult, ModulePlan


class CupsModule(BaseModule):
    id = "cups"
    title = "CUPS"
    description = "Система печати"
    packages = {"dnf": ["cups"], "apt": ["cups"], "default": ["cups"]}
    service = "cups"
    provides = ["print"]
    ports = [(631, "tcp")]
    topology_keys = ["ports"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        owner = view.port_owner(631, "tcp")
        if owner and owner != "cupsd":
            plan.warnings.append(f"tcp/631 уже слушает {owner}")
        plan.notes.append("Веб-интерфейс: http://127.0.0.1:631")
        plan.notes.append("Принтеры добавляются после запуска: lpadmin -p ... -E -v ...")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list:
        return []

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service("cups"), validator.tcp_port(631)]
        results.append(validator.http("http://127.0.0.1:631/"))
        if self.tool("lpstat"):
            out = self.run(["lpstat", "-r"])
            results.append(CheckResult("lpstat -r", out.returncode == 0,
                                       (out.stdout or out.stderr).strip()[:200]))
        return results
