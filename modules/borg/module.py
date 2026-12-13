"""BorgBackup: резервное копирование.

Утилита: ставит borgbackup и проверяет версию.
Репозиторий и расписание не угадываются: их настраивают отдельно
(borg init --encryption=repokey <repo>, systemd timer). Модуль не создаёт
таймер с неопределённым репозиторием.
"""
from __future__ import annotations

from modules.base import BaseModule, CheckResult, ModulePlan


class BorgModule(BaseModule):
    id = "borg"
    title = "BorgBackup"
    description = "Резервное копирование"
    packages = {"dnf": ["borgbackup"], "apt": ["borgbackup"],
                "alt": ["borg"], "default": ["borgbackup"]}
    provides = ["backup"]
    topology_keys = []

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        plan.notes.append("Устанавливается borg; репозиторий и расписание настраиваются отдельно")
        return plan

    def render(self, plan: ModulePlan) -> list:
        return []

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        binary = self.tool("borg")
        if not binary:
            return [CheckResult("borg", False, "не установлен")]
        out = self.run([binary, "--version"])
        return [CheckResult("borg --version", out.returncode == 0, out.stdout.strip())]
