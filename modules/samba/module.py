"""Samba: файловый сервер (SMB).

План:
  * общий каталог /srv/samba/ulim и секция [ulim] в smb.conf;
  * секция вставляется между маркерами ULIM, остальной smb.conf сохраняется;
  * доступ группе users (пользователей создаёт админ: smbpasswd -a);
  * занятый tcp/445 чужим процессом → предупреждение.
"""
from __future__ import annotations

import tempfile
from pathlib import Path

from core.system import is_debian_family
from modules.base import (
    BaseModule,
    CheckResult,
    CommandAction,
    FileChange,
    ModulePlan,
    merge_managed_block,
    read_text,
)

CONFIG = "/etc/samba/smb.conf"
SHARE_DIR = "/srv/samba/ulim"


class SambaModule(BaseModule):
    id = "samba"
    title = "Samba"
    description = "Файловый сервер SMB"
    packages = {"dnf": ["samba"], "apt": ["samba"], "default": ["samba"]}
    provides = ["smb"]
    ports = [(445, "tcp"), (139, "tcp")]
    topology_keys = ["subnets", "ports"]

    def __init__(self):
        self.config_paths = [CONFIG]
        # в Debian/Ubuntu служба называется smbd, на Fedora/ALT — smb.
        # Судить по менеджеру пакетов нельзя: в ALT Linux тоже apt-get.
        if is_debian_family():
            self.service = self.detect_service("smbd", "smb")
        else:
            self.service = self.detect_service("smb", "smbd")

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        owner = view.port_owner(445, "tcp")
        if owner and owner not in ("smbd", "smb"):
            plan.warnings.append(f"tcp/445 уже слушает {owner}")
        plan.settings["share"] = "ulim"
        plan.settings["path"] = SHARE_DIR
        plan.notes.append(f"Общий каталог: {SHARE_DIR} (доступ группе users)")
        plan.notes.append("Пользователь SMB: создайте вручную: smbpasswd -a <пользователь>")
        plan.commands.append(CommandAction(
            f"создать каталог {SHARE_DIR}", ["mkdir", "-p", SHARE_DIR],
        ))
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "path" not in s:
            return []
        block = f"""[{s['share']}]
   comment = ULIM share
   path = {s['path']}
   browseable = yes
   read only = no
   valid users = @users
   create mask = 0660
   directory mask = 2770
"""
        original = read_text(CONFIG)
        return [FileChange(
            path=CONFIG,
            content=merge_managed_block(original, self.id, block),
            reason="секция общего каталога Samba",
        )]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        binary = self.tool("testparm")
        if not binary:
            return [CheckResult("testparm", None, "Samba не установлена (проверка после установки)")]
        conf = next((f for f in files if f.path == CONFIG), None)
        if conf is None:
            return []
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write(conf.content)
            tmp = fh.name
        try:
            out = self.run([binary, "-s", tmp])
        finally:
            Path(tmp).unlink(missing_ok=True)
        return [CheckResult("testparm", out.returncode == 0, (out.stdout + out.stderr).strip()[-400:])]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service(self.service or "smb"), validator.tcp_port(445)]
        results.append(CheckResult(
            "каталог общего доступа",
            Path(plan.settings.get("path", SHARE_DIR)).is_dir() if plan else Path(SHARE_DIR).is_dir(),
            plan.settings.get("path", SHARE_DIR) if plan else SHARE_DIR,
        ))
        return results
