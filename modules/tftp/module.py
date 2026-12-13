"""TFTP-сервер (для PXE и передачи образов).

Различия дистрибутивов:
  * Fedora/ALT: пакет tftp-server, служба tftp.socket, каталог /var/lib/tftpboot;
  * Debian/Ubuntu: tftpd-hpa, конфиг /etc/default/tftpd-hpa, каталог /srv/tftp.
Каталог создаётся, служба включается, проверяется слушатель udp/69.
"""
from __future__ import annotations

from core.system import detect_system
from modules.base import BaseModule, CheckResult, CommandAction, FileChange, ModulePlan

HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


class TftpModule(BaseModule):
    id = "tftp"
    title = "TFTP"
    description = "TFTP-сервер (PXE, образы)"
    packages = {"dnf": ["tftp-server"], "apt": ["tftpd-hpa"],
                "alt": ["tftpd"], "default": ["tftp-server"]}
    provides = ["tftp"]
    ports = [(69, "udp")]
    topology_keys = ["ports"]

    def __init__(self):
        # Debian: tftpd-hpa, Fedora: tftp.socket, ALT: tftp (см. systemd-юниты)
        self.service = self.detect_service("tftpd-hpa", "tftp.socket", "tftp")

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        # пакет только что установлен: реальный юнит ALT (tftp.socket/tftp)
        # мог не существовать в момент __init__.
        self.service = self.detect_service("tftpd-hpa", "tftp.socket", "tftp")
        return super().prepare_apply(plan)

    def _root(self) -> str:
        from core.system import is_debian_family

        return "/srv/tftp" if is_debian_family() else "/var/lib/tftpboot"

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        if not view.port_free(69, "udp"):
            plan.warnings.append(f"udp/69 уже слушает {view.port_owner(69, 'udp')}")
        root = self._root()
        plan.settings["root"] = root
        plan.notes.append(f"Каталог TFTP: {root}")
        plan.notes.append(f"Служба: {self.service or 'tftp.socket'}")
        plan.commands.append(CommandAction(f"создать каталог {root}", ["mkdir", "-p", root]))
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        from core.system import is_debian_family

        s = plan.settings
        if not is_debian_family():
            return []  # каталог задан в unit-файле tftp.service
        content = HEADER + f"""TFTP_USERNAME="tftp"
TFTP_DIRECTORY="{s['root']}"
TFTP_ADDRESS="0.0.0.0:69"
TFTP_OPTIONS="--secure --create"
"""
        return [FileChange(path="/etc/default/tftpd-hpa", content=content,
                           reason="каталог и опции TFTP")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        return [CheckResult("tftpd", None, "нет неразрушающей проверки: проверка слушателя в health")]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.udp_listener(69)]
        if self.service:
            results.append(validator.service(self.service))
        return results
