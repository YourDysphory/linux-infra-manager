"""Restic: резервное копирование.

Утилита: ставит restic и проверяет версию. Репозиторий (RESTIC_REPOSITORY)
и расписание настраиваются отдельно.
"""
from __future__ import annotations

from modules.base import BaseModule, CheckResult, ModulePlan


class ResticModule(BaseModule):
    id = "restic"
    title = "Restic"
    description = "Резервное копирование"
    packages = {"dnf": ["restic"], "apt": ["restic"], "default": ["restic"]}
    provides = ["backup"]
    topology_keys = []

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        plan.notes.append("Устанавливается restic; репозиторий и расписание настраиваются отдельно")
        return plan

    def render(self, plan: ModulePlan) -> list:
        return []

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        binary = self.tool("restic")
        if not binary:
            return [CheckResult("restic", False, "не установлен")]
        out = self.run([binary, "version"])
        return [CheckResult("restic version", out.returncode == 0, out.stdout.strip())]
