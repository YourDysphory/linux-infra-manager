"""Prometheus: сбор метрик.

План:
  * порт 9090 проверяется на занятость;
  * цель node_exporter добавляется, если он выбран в этом плане или уже слушает 9100;
  * prometheus.yml перезаписывается полностью (с бэкапом и подтверждением), потому
    что YAML-мерж с чужим конфигом небезопасен; diff показывается заранее;
  * проверка: promtool check config.
"""
from __future__ import annotations

from pathlib import Path

from core.topology import Conflict
from modules.base import BaseModule, CheckResult, FileChange, ModulePlan

CONFIG = "/etc/prometheus/prometheus.yml"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


class PrometheusModule(BaseModule):
    id = "prometheus"
    title = "Prometheus"
    description = "Сбор метрик"
    packages = {"dnf": ["prometheus"], "apt": ["prometheus"], "default": ["prometheus"]}
    service = "prometheus"
    config_paths = [CONFIG]
    ports = [(9090, "tcp")]
    topology_keys = ["ports"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        owner = view.port_owner(9090, "tcp")
        if owner and owner != "prometheus":
            plan.conflicts.append(Conflict(
                "port-conflict", "critical", f"tcp/9090 занят ({owner})",
            ))
        targets = []
        if ("tcp", 9100) in view.planned_ports or not view.port_free(9100, "tcp"):
            targets.append("127.0.0.1:9100")
        plan.settings["targets"] = targets
        plan.notes.append("Веб: http://127.0.0.1:9090")
        plan.notes.append("Цели: " + (", ".join(targets) if targets else "только сам Prometheus"))
        plan.warnings.append(f"{CONFIG} перезаписывается целиком (старый файл в бэкапе)")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "targets" not in s:
            return []
        jobs = ""
        for target in s["targets"]:
            jobs += f"""  - job_name: node
    static_configs:
      - targets: ["{target}"]
"""
        content = HEADER + f"""global:
  scrape_interval: 15s

scrape_configs:
  - job_name: prometheus
    static_configs:
      - targets: ["127.0.0.1:9090"]
{jobs}"""
        return [FileChange(path=CONFIG, content=content, reason="конфигурация Prometheus")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        binary = self.tool("promtool")
        if not binary:
            return [CheckResult("promtool check config", None, "promtool не установлен")]
        conf = next((f for f in files if f.path == CONFIG), None)
        if conf is None:
            return []
        import tempfile

        with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as fh:
            fh.write(conf.content)
            tmp = fh.name
        try:
            out = self.run([binary, "check", "config", tmp])
        finally:
            Path(tmp).unlink(missing_ok=True)
        return [CheckResult("promtool check config", out.returncode == 0,
                            (out.stdout + out.stderr).strip()[-400:])]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        return [
            validator.service("prometheus"),
            validator.tcp_port(9090),
            validator.http("http://127.0.0.1:9090/-/ready", wait=5),
        ]
