"""Grafana: визуализация метрик.

Утилита: ставит пакет, включает службу, проверяет HTTP /api/health на 3000.
Конфигурацию дашбордов и источников данных делает пользователь через веб.
"""
from __future__ import annotations

from core.topology import Conflict
from modules.base import BaseModule, CheckResult, ModulePlan


class GrafanaModule(BaseModule):
    id = "grafana"
    title = "Grafana"
    description = "Визуализация метрик"
    packages = {"dnf": ["grafana"], "apt": ["grafana"], "default": ["grafana"]}
    provides = ["dashboard"]
    ports = [(3000, "tcp")]
    topology_keys = ["ports"]

    def __init__(self):
        self.service = "grafana-server"

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        owner = view.port_owner(3000, "tcp")
        # процесс может называться grafana или grafana-server: это мы сами
        if owner and owner not in ("grafana-server", "grafana"):
            plan.conflicts.append(Conflict(
                "port-conflict", "critical", f"tcp/3000 занят ({owner})",
            ))
        plan.notes.append("Веб: http://127.0.0.1:3000 (admin/admin при первом входе)")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list:
        return []

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        return [
            validator.service(self.service or "grafana-server"),
            validator.tcp_port(3000),
            validator.http("http://127.0.0.1:3000/api/health"),
        ]
