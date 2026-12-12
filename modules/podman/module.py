"""Podman: контейнеры.

Модуль-утилита: ставит podman и проверяет работоспособность.
Никаких контейнеров не запускает и сети podman не перенастраивает.
Отдельно предупреждает, если активен docker (конфликт за iptables/netavark)
или дефолтная подсеть podman пересекается с локальной.
"""
from __future__ import annotations

from modules.base import BaseModule, CheckResult, ModulePlan

DEFAULT_NETWORK = "10.88.0.0/16"


class PodmanModule(BaseModule):
    id = "podman"
    title = "Podman"
    description = "Контейнеры (podman)"
    packages = {"dnf": ["podman"], "apt": ["podman"], "default": ["podman"]}
    provides = ["containers"]
    topology_keys = ["subnets", "ports", "services"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        if view.service_active("docker"):
            plan.warnings.append("docker активен: podman и docker могут конфликтовать за iptables/netavark")
        overlap = view.overlap(DEFAULT_NETWORK)
        if overlap:
            plan.warnings.append(
                "Дефолтная сеть podman 10.88.0.0/16 пересекается с: "
                + ", ".join(str(net) for net in overlap)
                + " — задайте другой диапазон в containers.conf"
            )
        plan.notes.append("Устанавливается podman; контейнеры пользователь запускает сам")
        return plan

    def render(self, plan: ModulePlan) -> list:
        return []  # утилита без управляемых файлов

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        results = []
        binary = self.tool("podman")
        if not binary:
            return [CheckResult("podman", False, "не установлен")]
        out = self.run([binary, "--version"])
        results.append(CheckResult("podman --version", out.returncode == 0, out.stdout.strip()))
        out = self.run([binary, "info", "--format", "{{.Host.NetworkBackend}}"], timeout=30)
        results.append(CheckResult("podman info", out.returncode == 0,
                                   (out.stdout or out.stderr).strip()[:200]))
        return results
