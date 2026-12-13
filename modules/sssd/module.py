"""SSSD: вход в домен (AD/LDAP).

Параметры домена не угадываются:
    --set sssd:domain=au-team.irpo --set sssd:server=<ip>
Без них план только объясняет шаги и ничего не пишет.

Конфиг /etc/sssd/sssd.conf (права 600) вставляется блоком ULIM.
Подключение к PAM выполняется вручную: authselect select sssd (или pam-auth-update).
"""
from __future__ import annotations

import re

from pathlib import Path

from modules.base import (BaseModule, CheckResult, CommandAction, FileChange, ModulePlan,
                          merge_managed_block, read_text)

CONFIG = "/etc/sssd/sssd.conf"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


class SssdModule(BaseModule):
    id = "sssd"
    title = "SSSD"
    description = "Вход в домен (AD/LDAP)"
    packages = {
        "dnf": ["sssd", "sssd-ad", "oddjob-mkhomedir"],
        "apt": ["sssd", "sssd-ad", "libpam-sss", "libnss-sss", "oddjob-mkhomedir"],
        "alt": ["sssd", "sssd-ad", "oddjob-mkhomedir"],
        "default": ["sssd"],
    }
    service = "sssd"
    config_paths = [CONFIG]
    provides = ["directory"]
    ports: list[tuple[int, str]] = []
    topology_keys = ["ports"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        plan.settings.setdefault("domain", "")
        plan.settings.setdefault("server", "")
        plan.settings.setdefault("admin_password", "")
        plan.warnings.append("Домен не задан: --set sssd:domain=<домен> --set sssd:server=<ip>")
        plan.notes.append("После конфига включите вход в домен вручную: authselect select sssd")
        if not plan.settings.get("domain"):
            # sssd без домена не стартует: не пытаемся запускать службу
            self.service = ""
        plan.notes.append("Порт LDAP/Kerberos обнаруживается в listening-портах, если DC рядом")
        for port, proto, service in ((389, "tcp", "LDAP"), (88, "tcp", "Kerberos"), (445, "tcp", "SMB")):
            if not view.port_free(port, proto):
                plan.notes.append(f"{service} ({proto}/{port}) уже слушает {view.port_owner(port, proto)}")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if not s.get("domain"):
            return []
        original = read_text(CONFIG)
        domain_block = f"""[domain/{s['domain']}]
id_provider = ad
auth_provider = ad
access_provider = ad
ad_domain = {s['domain']}"""
        if s.get("server"):
            domain_block += f"\nad_server = {s['server']}"
        if "[sssd]" in original:
            # Второй [sssd] сделал бы конфиг невалидным (дубль секции).
            # Добавляем только [domain/...], а в существующую [sssd] дописываем
            # domains=, если его там нет: без него sssd не стартует вообще.
            block = domain_block
            if "domains" not in re.search(r"^\[sssd\].*?(?=^\[|\Z)", original, re.S | re.M).group(0):
                original = re.sub(
                    r"(^\[sssd\][^\n]*\n)",
                    rf"\1domains = {s['domain']}\n",
                    original, count=1, flags=re.M,
                )
                plan.notes.append(f"В [sssd] добавлено domains = {s['domain']}")
            else:
                plan.warnings.append(
                    f"В {CONFIG} [sssd] уже содержит domains: проверьте, что там есть "
                    f"domains = {s['domain']} (ULIM не перезаписывает чужое значение)"
                )
        else:
            block = f"""[sssd]
services = nss, pam
domains = {s['domain']}

{domain_block}"""
        return [FileChange(path=CONFIG, content=merge_managed_block(original, self.id, block),
                           mode=0o600, reason="домен SSSD")]

    JOIN_SCRIPT = "/usr/local/sbin/ulim-domain-join.sh"

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        """Ввод машины в домен, если задан пароль администратора.

        Пароль не попадает в argv: он в скрипте с правами 0700.
        adcli есть в ALT/Debian/Fedora и умеет --stdin-password.
        """
        files = super().prepare_apply(plan)
        s = plan.settings
        if s.get("domain") and s.get("admin_password") and s.get("server"):
            script = f"""#!/bin/sh
# Управляется ULIM (linux-infra-manager). Не редактировать вручную.
set -e
printf '%s\\n' '{s['admin_password']}' | adcli join \
    --domain-controller {s['server']} -U Administrator --stdin-password {s['domain']}
"""
            files.append(FileChange(path=self.JOIN_SCRIPT, content=script, mode=0o700,
                                    reason="ввод в домен (adcli)"))
            plan.commands.append(CommandAction(
                "вступить в домен", ["sh", self.JOIN_SCRIPT],
                check_argv=["test", "-f", "/etc/krb5.keytab"],
            ))
            plan.notes.append(f"Ввод в домен: adcli join через {s['server']}")
        plan.files = files
        return files

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        return [CheckResult("sssd.conf", None, "нет неразрушающей проверки: проверка службы в health")]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        if not self.service or "[domain/" not in read_text(CONFIG):
            # без [domain/...] sssd не стартует: проверять службу бессмысленно
            return [CheckResult("служба sssd", None, "домен не настроен: служба не запускается")]
        results = [validator.service(self.service)]
        keytab = self.run(["test", "-f", "/etc/krb5.keytab"], timeout=5)
        results.append(CheckResult("вступление в домен (krb5.keytab)", keytab.returncode == 0,
                                   "есть" if keytab.returncode == 0 else "нет: домен не введён"))
        if self.tool("getent") and plan and plan.settings.get("domain"):
            if not Path("/etc/krb5.keytab").exists():
                # без вступления в домен (keytab) запрос пользователя бессмыслен:
                # это не провал настройки SSSD, а шаг вне ULIM
                results.append(CheckResult(
                    "getent доменного пользователя", None,
                    "нет /etc/krb5.keytab: сначала вступите в домен (realm join / net ads join)",
                ))
            else:
                out = self.run(["getent", "passwd", "administrator@" + plan.settings["domain"]], timeout=15)
                results.append(CheckResult("getent доменного пользователя", out.returncode == 0,
                                           out.stdout.strip()[:200] or out.stderr.strip()[:200]))
        return results
