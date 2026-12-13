"""Samba DC: контроллер домена.

ОПАСНО: `samba-tool domain provision` перезаписывает smb.conf и создаёт домен.
Поэтому:
  * конфликтует с модулем samba (обычный файловый сервер);
  * если служба smb уже работает, это критический конфликт;
  * provision выполняется только при явных параметрах:
    --set samba-dc:admin_password=... (realm/domain выводятся из FQDN машины);
  * без параметров план показывает точную команду и ничего не делает.

Проверка: служба samba, порты DC (389 LDAP).
"""
from __future__ import annotations

from pathlib import Path

from core.system import is_debian_family
from core.topology import Conflict
from modules.base import BaseModule, CheckResult, CommandAction, ModulePlan

CONFIG = "/etc/samba/smb.conf"
# юниты, под которыми может работать samba (файловый сервер или DC)
SAMBA_UNITS = ("smb", "smbd", "samba", "samba-ad-dc")


class SambaDcModule(BaseModule):
    id = "samba-dc"
    title = "Samba DC"
    description = "Контроллер домена Active Directory"
    packages = {"dnf": ["samba"], "apt": ["samba"],
                "alt": ["samba-dc"], "default": ["samba"]}
    conflicts = ["samba"]
    provides = ["directory"]
    ports = [(389, "tcp"), (445, "tcp"), (88, "tcp")]
    topology_keys = ["ports"]

    def __init__(self):
        # В ALT/Fedora DC работает под юнитом samba, в Debian/Ubuntu его нет:
        # там контроллер домена — samba-ad-dc. Раньше `systemctl enable --now
        # samba` на Debian падал уже ПОСЛЕ provision, откатить который нельзя.
        if is_debian_family():
            self.service = self.detect_service("samba-ad-dc", "samba")
        else:
            # ALT: DC работает под smb.service (samba.service отсутствует)
            self.service = self.detect_service("samba", "samba-ad-dc", "smb")

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        hostname = view.snapshot.system.hostname
        domain = hostname.split(".", 1)[1] if "." in hostname else "lan"
        realm = domain.upper()
        short = realm.split(".")[0][:15]
        plan.settings.update({"realm": realm, "domain": short, "admin_password": ""})
        plan.notes.append(f"Realm: {realm}, NetBIOS-домен: {short}")
        if "." not in realm:
            plan.warnings.append(
                f"Realm «{realm}» без точки: Samba требует вида ДОМЕН.TLD — "
                f"задайте --set samba-dc:realm=ДОМЕН.TLD"
            )
        if Path(CONFIG).is_file() and Path(CONFIG).stat().st_size > 0:
            plan.warnings.append(f"{CONFIG} уже существует: перед provision он будет перемещён с бэкапом")
        running = [unit for unit in SAMBA_UNITS if view.service_active(unit)]
        if running and not Path("/var/lib/samba/private/sam.ldb").exists():
            plan.conflicts.append(Conflict(
                "samba-running", "critical",
                f"Samba уже работает ({', '.join(running)}): сначала остановите "
                "файловый сервер или не делайте DC",
            ))
        elif running:
            # это наш собственный DC: домен уже создан, повтор безопасен
            plan.notes.append(f"Samba уже работает ({', '.join(running)}): домен создан, повтор безопасен")
        plan.warnings.append(
            "Без пароля администратора ничего не выполняется: --set samba-dc:admin_password=..."
        )
        plan.commands = self._commands(plan)
        # Только если есть пароль, включаем и перезапускаем службу
        if plan.settings.get("admin_password"):
            plan.service_actions = ["enable", "restart"]
        plan.notes.append("Проверка: samba-tool domain level show после применения")
        return plan

    def _commands(self, plan: ModulePlan) -> list[CommandAction]:
        password = str(plan.settings.get("admin_password", "") or "")
        if not password:
            return []
        realm = plan.settings.get("realm", "")
        short = plan.settings.get("domain", "")
        tool = self.tool("samba-tool") or self.tool("samba-tool-plus") or "samba-tool"
        commands: list[CommandAction] = []
        conf = Path(CONFIG)
        if Path("/var/lib/samba/private/sam.ldb").exists():
            # домен уже создан: повторный provision разрушил бы его
            plan.notes.append("Домен уже существует (sam.ldb): provision пропущен")
            return []
        if conf.is_file() and conf.stat().st_size > 0:
            # provision не перезаписывает чужой smb.conf (server role=auto),
            # а падает: убираем его с возможностью отката
            old_conf = f"{CONFIG}.ulim-before-dc"
            commands.append(CommandAction(
                f"убрать старый {CONFIG} (provision его не перезаписывает)",
                ["mv", CONFIG, old_conf],
                rollback_argv=["mv", old_conf, CONFIG],
            ))
        # пароль передаётся аргументом (ограничение samba-tool): виден в ps на время запуска
        commands.append(CommandAction(
            f"provision домена {realm}",
            [tool, "domain", "provision", f"--realm={realm}", f"--domain={short}",
             f"--adminpass={password}", "--server-role=dc", "--use-rfc2307",
             "--dns-backend=SAMBA_INTERNAL"],
        ))
        return commands

    def reconfigure(self, plan: ModulePlan) -> list:
        plan.commands = self._commands(plan)
        if plan.settings.get("admin_password") or Path("/var/lib/samba/private/sam.ldb").exists():
            plan.service_actions = ["enable", "restart"]
        else:
            plan.service_actions = []
        return []

    def prepare_apply(self, plan: ModulePlan) -> list:
        plan.commands = self._commands(plan)
        if plan.settings.get("admin_password") or Path("/var/lib/samba/private/sam.ldb").exists():
            plan.service_actions = ["enable", "restart"]
        else:
            plan.service_actions = []
        return super().prepare_apply(plan)

    def render(self, plan: ModulePlan) -> list:
        return []  # provision создаёт конфигурацию сам

    def validate_static(self, files: list) -> list[CheckResult]:
        return [CheckResult("provision", None, "проверка после применения: samba-tool domain level show")]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        # samba поднимает LDAP позже остальных своих служб
        results = [validator.service(self.service or "samba", wait=15),
                   validator.tcp_port(389, wait=30)]
        tool = self.tool("samba-tool") or self.tool("samba-tool-plus")
        if tool:
            out = self.run([tool, "domain", "level", "show"], timeout=20)
            results.append(CheckResult("samba-tool domain level show", out.returncode == 0,
                                       (out.stdout + out.stderr).strip().splitlines()[0] if (out.stdout + out.stderr) else ""))
        return results
