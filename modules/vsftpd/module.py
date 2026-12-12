"""vsftpd: FTP-сервер.

План:
  * корень FTP /srv/ftp/ulim (создаётся), chroot для локальных пользователей;
  * пассивный диапазон 30000-30100 проверяется на занятость первого порта;
  * параметры вставляются блоком ULIM в конец vsftpd.conf (наши значения
    ниже существующих и перекрывают их), остальной файл сохраняется.
"""
from __future__ import annotations

from pathlib import Path

from core.system import detect_system
from modules.base import BaseModule, CheckResult, CommandAction, FileChange, ModulePlan, merge_managed_block, read_text

FTP_ROOT = "/srv/ftp/ulim"


def config_path() -> str:
    if detect_system().package_manager == "apt":
        return "/etc/vsftpd.conf"
    return "/etc/vsftpd/vsftpd.conf"


class VsftpdModule(BaseModule):
    id = "vsftpd"
    title = "vsftpd"
    description = "FTP-сервер"
    packages = {"dnf": ["vsftpd"], "apt": ["vsftpd"], "default": ["vsftpd"]}
    service = "vsftpd"
    provides = ["ftp"]
    ports = [(21, "tcp")]
    topology_keys = ["ports"]

    def __init__(self):
        self.config_paths = [config_path()]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        owner = view.port_owner(21, "tcp")
        if owner and owner != "vsftpd":
            plan.warnings.append(f"tcp/21 уже слушает {owner}")
        pasv_min, pasv_max = 30000, 30100
        if not view.port_free(pasv_min, "tcp"):
            plan.warnings.append(f"tcp/{pasv_min} занят: измените pasv_min_port")
        plan.settings.update({
            "pasv_min": pasv_min,
            "pasv_max": pasv_max,
            "root": FTP_ROOT,
            "config": self.config_paths[0],
        })
        plan.notes.append(f"Корень FTP: {FTP_ROOT} (chroot для локальных пользователей)")
        plan.notes.append(f"Пассивный режим: {pasv_min}-{pasv_max}")
        plan.notes.append("FTP-пользователи — системные: создайте вручную (useradd + passwd)")
        plan.commands.append(CommandAction(f"создать каталог {FTP_ROOT}", ["mkdir", "-p", FTP_ROOT]))
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "config" not in s:
            return []
        block = f"""listen=YES
listen_ipv6=NO
anonymous_enable=NO
local_enable=YES
write_enable=YES
local_umask=022
chroot_local_user=YES
allow_writeable_chroot=YES
pasv_enable=YES
pasv_min_port={s['pasv_min']}
pasv_max_port={s['pasv_max']}
local_root={s['root']}
ftpd_banner=ULIM FTP
"""
        content = merge_managed_block(read_text(s["config"]), self.id, block)
        return [FileChange(path=s["config"], content=content, reason="параметры FTP-сервера")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        return [CheckResult("vsftpd", None, "у vsftpd нет проверки конфига: проверка в health")]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service("vsftpd"), validator.tcp_port(21)]
        if plan:
            results.append(CheckResult(
                "каталог FTP", Path(plan.settings.get("root", FTP_ROOT)).is_dir(),
                plan.settings.get("root", FTP_ROOT),
            ))
        return results
