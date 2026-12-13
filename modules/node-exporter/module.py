"""node_exporter: метрики машины для Prometheus.

Утилита без собственного конфига: ставится пакет, включается служба,
проверяется реальный HTTP /metrics на 9100.
"""
from __future__ import annotations

from core.topology import Conflict
from modules.base import BaseModule, CheckResult, ModulePlan


class NodeExporterModule(BaseModule):
    id = "node-exporter"
    title = "node_exporter"
    description = "Метрики системы для Prometheus"
    packages = {
        "dnf": ["golang-github-prometheus-node-exporter"],
        "apt": ["prometheus-node-exporter"],
        "alt": ["prometheus-node_exporter"],
        "default": ["node_exporter"],
    }
    provides = ["metrics"]
    ports = [(9100, "tcp")]
    topology_keys = ["ports"]

    def __init__(self):
        # пакеты prometheus-node-exporter (apt/dnf) дают юнит
        # prometheus-node-exporter.service, а не node_exporter:
        # `systemctl enable --now node_exporter` падал и откатывал apply
        self.service = self.detect_service(
            "prometheus-node-exporter", "prometheus-node_exporter", "node_exporter")

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        owner = view.port_owner(9100, "tcp")
        if owner and owner != "node_exporter":
            plan.conflicts.append(Conflict(
                "port-conflict", "critical", f"tcp/9100 занят ({owner})",
            ))
        plan.notes.append("Метрики: http://127.0.0.1:9100/metrics")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list:
        return []

    def prepare_apply(self, plan: ModulePlan) -> list:
        self.service = self.detect_service(
            "prometheus-node-exporter", "prometheus-node_exporter", "node_exporter")
        return super().prepare_apply(plan)

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service(self.service or "node_exporter"), validator.tcp_port(9100)]
        try:
            import urllib.request

            with urllib.request.urlopen("http://127.0.0.1:9100/metrics", timeout=5) as resp:
                text = resp.read(65536).decode("utf-8", "replace")
            # в начале обычно go_/process_ метрики: node_ может быть дальше
            results.append(CheckResult("метрики отдаются", "# HELP" in text and "node_" in text,
                                       f"{len(text)} байт прочитано"))
        except OSError as exc:
            results.append(CheckResult("метрики отдаются", False, str(exc)))
        return results
