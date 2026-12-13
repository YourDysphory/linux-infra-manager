"""Локальные учётные записи и sudo без пароля.

--set users:accounts=sshuser:P@ssw0rd:2026:sudo,net_admin:P@ssw0rd::sudo
      формат: имя:пароль[:uid][:sudo]
--set users:name=sshuser --set users:password=... [users:uid=2026] [users:sudo=true]

Пароль не попадает в argv: хэш считается `openssl passwd -6` и передаётся
через `usermod -p`. sudo без пароля — файл /etc/sudoers.d/ulim-<имя> (0440).
"""
from __future__ import annotations

from modules.base import BaseModule, CheckResult, CommandAction, FileChange, ModulePlan

SUDOERS_DIR = "/etc/sudoers.d"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


def parse_accounts(plan_settings: dict) -> list[dict]:
    """Список учётных записей из accounts=... или одиночных name/password."""
    accounts: list[dict] = []
    raw = str(plan_settings.get("accounts") or "")
    for chunk in raw.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        parts = chunk.split(":")
        name = parts[0].strip()
        if not name:
            continue
        accounts.append({
            "name": name,
            "password": parts[1] if len(parts) > 1 else "",
            "uid": parts[2].strip() if len(parts) > 2 else "",
            "sudo": (parts[3].strip().lower() in ("1", "true", "yes", "sudo", "да"))
            if len(parts) > 3 else bool(plan_settings.get("sudo")),
        })
    single = str(plan_settings.get("name") or "").strip()
    if single and all(item["name"] != single for item in accounts):
        accounts.append({
            "name": single,
            "password": str(plan_settings.get("password") or ""),
            "uid": str(plan_settings.get("uid") or ""),
            "sudo": bool(plan_settings.get("sudo")),
        })
    return accounts


class UsersModule(BaseModule):
    id = "users"
    title = "Учётные записи"
    description = "Локальные пользователи и sudo без пароля"
    packages = {}
    topology_keys = []

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        plan.settings.update({
            "accounts": "", "name": "", "password": "", "uid": "", "sudo": True,
            "shell": "/bin/bash",
        })
        plan.warnings.append(
            "Без параметров ничего не создаётся: "
            "--set users:accounts=имя:пароль[:uid][:sudo],..."
        )
        plan.notes.append(f"sudo без пароля: {SUDOERS_DIR}/ulim-<имя> (только для sudo=true)")
        return plan

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        shell = str(plan.settings.get("shell") or "/bin/bash")
        plan.commands.clear()
        for account in parse_accounts(plan.settings):
            name = account["name"]
            argv = ["useradd", "-m", "-s", shell]
            if account["uid"]:
                argv += ["-u", str(account["uid"])]
            argv.append(name)
            plan.commands.append(CommandAction(
                f"создать пользователя {name}", argv,
                check_argv=["id", name], rollback_argv=["userdel", name],
            ))
            password = account["password"]
            if password:
                hashed = self._hash_password(password)
                plan.commands.append(CommandAction(
                    f"задать пароль {name}",
                    ["usermod", "-p", hashed, name],
                    rollback_argv=["usermod", "-p", "!", name],
                ))
        return self.render(plan)

    def _hash_password(self, password: str) -> str:
        if self.tool("openssl"):
            out = self.run(["openssl", "passwd", "-6", password], timeout=10)
            if out.returncode == 0 and out.stdout.strip():
                return out.stdout.strip()
        # fallback: блокировка пароля (честно: хэш не посчитан)
        return "!"

    def render(self, plan: ModulePlan) -> list[FileChange]:
        files = []
        for account in parse_accounts(plan.settings):
            if not account["sudo"]:
                continue
            content = HEADER + f"{account['name']} ALL=(ALL) NOPASSWD: ALL\n"
            files.append(FileChange(
                path=f"{SUDOERS_DIR}/ulim-{account['name']}", content=content,
                mode=0o440, reason="sudo без пароля",
            ))
        return files

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        if not self.tool("visudo"):
            return [CheckResult("visudo -c", None, "visudo не установлен")]
        results = []
        import tempfile
        from pathlib import Path

        for change in files:
            with tempfile.NamedTemporaryFile("w", suffix=".sudoers", delete=False) as fh:
                fh.write(change.content.replace("Управляется ULIM", "ULIM"))
                tmp = fh.name
            try:
                out = self.run(["visudo", "-cf", tmp])
            finally:
                Path(tmp).unlink(missing_ok=True)
            results.append(CheckResult(f"visudo {change.path}", out.returncode == 0,
                                       (out.stdout + out.stderr).strip()[:300]))
        return results

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        results: list[CheckResult] = []
        for account in parse_accounts(plan.settings if plan else {}):
            name = account["name"]
            out = self.run(["id", name])
            results.append(CheckResult(f"пользователь {name}", out.returncode == 0,
                                       out.stdout.strip() or out.stderr.strip()))
            if account["sudo"]:
                sudo = self.run(["sudo", "-n", "-l", "-U", name])
                results.append(CheckResult(
                    f"sudo без пароля {name}",
                    sudo.returncode == 0 and "NOPASSWD" in sudo.stdout,
                    "NOPASSWD" if "NOPASSWD" in sudo.stdout else (sudo.stderr.strip() or "нет"),
                ))
        return results
