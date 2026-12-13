"""Импорт пользователей в домен Samba DC из CSV.

--set domain-users:csv=/path/users.csv [domain-users:group=hq]

CSV (по одной записи на строку): логин,пароль[,атрибут=значение,...]
Выполняется на контроллере домена (samba-tool). Занятый логин пропускается
через check: `samba-tool user list` в health/плане не парсится, поэтому
повторный импорт того же пользователя даст ошибку команды и откат.
"""
from __future__ import annotations

from pathlib import Path

from modules.base import BaseModule, CheckResult, CommandAction, ModulePlan, read_text


def parse_csv(text: str) -> list[dict]:
    """CSV → [{login, password, attrs}] без пустых и комментарных строк."""
    result = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [part.strip() for part in line.split(",")]
        if len(parts) < 2 or not parts[0] or not parts[1]:
            continue
        attrs = []
        for extra in parts[2:]:
            if "=" in extra:
                key, _, value = extra.partition("=")
                attrs += ["--" + key.strip(), value.strip()]
        result.append({"login": parts[0], "password": parts[1], "attrs": attrs})
    return result


class DomainUsersModule(BaseModule):
    id = "domain-users"
    title = "Пользователи домена"
    description = "Импорт учётных записей в Samba DC из CSV"
    packages = {}
    topology_keys = []

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        plan.settings.update({"csv": "", "group": ""})
        plan.warnings.append(
            "Без файла ничего не импортируется: --set domain-users:csv=/path/users.csv"
        )
        return plan

    def render(self, plan: ModulePlan) -> list:
        """Конфигов нет: всё выполняется командами в prepare_apply."""
        return []

    def _rows(self, plan: ModulePlan) -> list[dict]:
        path = str(plan.settings.get("csv") or "")
        if not path or not Path(path).is_file():
            return []
        return parse_csv(read_text(path))

    def prepare_apply(self, plan: ModulePlan) -> list:
        plan.commands.clear()
        rows = self._rows(plan)
        if not rows:
            plan.warnings.append("CSV не найден или пуст: импорт не выполняется")
            return []
        group = str(plan.settings.get("group") or "").strip()
        if group and self.tool("samba-tool"):
            listed = self.run(["samba-tool", "group", "list"], timeout=30)
            if group not in (listed.stdout or "").split():
                plan.commands.append(CommandAction(
                    f"создать группу {group}",
                    ["samba-tool", "group", "add", group],
                    rollback_argv=["samba-tool", "group", "delete", group],
                ))
        for row in rows:
            plan.commands.append(CommandAction(
                f"создать пользователя домена {row['login']}",
                ["samba-tool", "user", "create", row["login"], row["password"], *row["attrs"]],
                rollback_argv=["samba-tool", "user", "delete", row["login"]],
            ))
            if group:
                plan.commands.append(CommandAction(
                    f"добавить {row['login']} в группу {group}",
                    ["samba-tool", "group", "addmembers", group, row["login"]],
                    rollback_argv=["samba-tool", "group", "removemembers", group, row["login"]],
                ))
        return []

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        rows = self._rows(plan) if plan else []
        if not rows:
            return [CheckResult("пользователи домена", None, "CSV не задан")]
        out = self.run(["samba-tool", "user", "list"], timeout=30)
        login = rows[0]["login"]
        ok = out.returncode == 0 and login in out.stdout
        return [CheckResult(f"пользователь {login} в домене", ok,
                            "найден" if ok else (out.stdout + out.stderr).strip()[:200])]
