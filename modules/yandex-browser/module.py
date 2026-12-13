"""Яндекс Браузер (rpm из официального репозитория Яндекса).

--set yandex-browser:rpm=<URL или локальный путь .rpm>

Без параметра план только показывает официальный репозиторий и ничего
не меняет. URL скачивается curl'ом, затем ставится пакетным слоем
(apt-get install локального .rpm работает на ALT).
"""
from __future__ import annotations

from pathlib import Path

from modules.base import BaseModule, CheckResult, CommandAction, ModulePlan

REPO_URL = "https://repo.yandex.ru/yandex-browser/rpm/stable/x86_64/"
TMP_RPM = "/tmp/yandex-browser.rpm"


class YandexBrowserModule(BaseModule):
    id = "yandex-browser"
    title = "Яндекс Браузер"
    description = "Браузер из официального rpm-репозитория"
    packages = {}
    topology_keys = []

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        plan.settings["rpm"] = ""
        plan.notes.append(f"Официальный репозиторий: {REPO_URL}")
        plan.warnings.append(
            "Без параметра ничего не ставится: --set yandex-browser:rpm=<URL или путь .rpm>"
        )
        return plan

    def render(self, plan: ModulePlan) -> list:
        """Конфигов нет: всё выполняется командами в prepare_apply."""
        return []

    def prepare_apply(self, plan: ModulePlan) -> list:
        source = str(plan.settings.get("rpm") or "").strip()
        plan.commands.clear()
        if not source:
            return []
        if source.startswith(("http://", "https://")):
            plan.commands.append(CommandAction(
                f"скачать {source}", ["curl", "-fL", source, "-o", TMP_RPM],
            ))
            local = TMP_RPM
        else:
            local = source
            if not Path(local).is_file():
                plan.warnings.append(f"файл не найден: {local}")
                return []
        plan.commands.append(CommandAction(
            f"установить {local}", ["apt-get", "install", "-y", local],
            check_argv=["rpm", "-q", "yandex-browser-stable"],
        ))
        return []

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        if not plan or not plan.settings.get("rpm"):
            return [CheckResult("Яндекс Браузер", None, "rpm не задан")]
        out = self.run(["rpm", "-q", "yandex-browser-stable"], timeout=10)
        return [CheckResult("пакет yandex-browser-stable", out.returncode == 0,
                            out.stdout.strip() or out.stderr.strip())]
