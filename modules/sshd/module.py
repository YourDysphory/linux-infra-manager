"""sshd: настройка SSH-сервера.

Осторожно: SSH-доступ можно потерять. Поэтому:
  * порт по умолчанию НЕ меняется (берётся текущий из слушателя);
  * смена порта — только явно: --set sshd:port=2222;
  * конфиг проверяется `sshd -t` до перезапуска, служба перезапускается,
    новый порт проверяется в health; при ошибке DeploymentEngine откатит файл.
"""
from __future__ import annotations

import tempfile
from pathlib import Path

from core.system import detect_system
from modules.base import BaseModule, CheckResult, FileChange, ModulePlan, read_text


# Дистрибутив-зависимые пути конфигурации sshd
# Fedora/RHEL: /etc/ssh/sshd_config.d/ включается через Include в main конфиге
# ALT Linux: читает /etc/openssh/sshd_config напрямую, Include может отсутствовать
_DISTRO_CONFIG_PATHS = {
    "alt": "/etc/openssh/sshd_config",
    "debian": "/etc/ssh/sshd_config.d/ulim.conf",
    "redhat": "/etc/ssh/sshd_config.d/ulim.conf",
    "default": "/etc/ssh/sshd_config.d/ulim.conf",
}


def get_sshd_config_path() -> str:
    """Возвратить правильный путь к конфигу sshd для текущего дистрибутива."""
    system = detect_system()
    distro_id = system.distro_id.lower()
    distro_family = system.distro_family
    # Прямое соответствие по ID
    if distro_id in _DISTRO_CONFIG_PATHS:
        return _DISTRO_CONFIG_PATHS[distro_id]
    # По семейству
    if distro_family in _DISTRO_CONFIG_PATHS:
        return _DISTRO_CONFIG_PATHS[distro_family]
    # По умолчанию
    return _DISTRO_CONFIG_PATHS["default"]


CONFIG = get_sshd_config_path()
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


class SshdModule(BaseModule):
    id = "sshd"
    title = "SSH-сервер"
    description = "Настройка sshd (порт, ограничения)"
    packages = {"dnf": ["openssh-server"], "apt": ["openssh-server"], "default": ["openssh-server"]}
    config_paths = [CONFIG]
    provides = ["ssh"]
    ports: list[tuple[int, str]] = []
    topology_keys = ["ports"]

    def __init__(self):
        # ALT: apt-get есть, но юнит sshd (как в Fedora); в Debian/Ubuntu — ssh
        self.service = self.detect_service("sshd", "ssh")

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        current = view.ssh_port()
        plan.settings.update({
            "port": current,
            "current_port": current,
            "permit_root_login": "prohibit-password",
            "max_auth_tries": 3,
            "login_grace_time": 30,
        })
        plan.settings["planned_ports"] = [["tcp", current]]
        plan.notes.append(f"Порт SSH: {current} (не меняется без --set sshd:port=...)")
        plan.notes.append("PermitRootLogin prohibit-password, MaxAuthTries 3, LoginGraceTime 30")
        if current != 22:
            plan.assumptions.append(f"sshd уже слушает нестандартный порт {current}")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "port" not in s:
            return []
        content = HEADER + f"""Port {s['port']}
PermitRootLogin {s['permit_root_login']}
MaxAuthTries {s['max_auth_tries']}
LoginGraceTime {s['login_grace_time']}
"""
        return [FileChange(path=CONFIG, content=content, mode=0o600,
                           reason="ограничения SSH-сервера")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        binary = self.tool("sshd")
        if not binary:
            return [CheckResult("sshd -t", None, "sshd не установлен")]
        # Основной конфиг зависит от дистрибутива
        if CONFIG == "/etc/openssh/sshd_config":
            main = Path(CONFIG)
        else:
            main = Path("/etc/ssh/sshd_config")
        if not main.is_file():
            return [CheckResult("sshd -t", None, f"нет {main}")]
        change = next((f for f in files if f.path == CONFIG), None)
        if change is None:
            return []
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write(read_text(str(main)) + "\n" + change.content)
            tmp = fh.name
        try:
            out = self.run([binary, "-t", "-f", tmp])
        finally:
            Path(tmp).unlink(missing_ok=True)
        return [CheckResult("sshd -t", out.returncode == 0, (out.stdout + out.stderr).strip()[-400:])]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = []
        binary = self.tool("sshd")
        if binary:
            out = self.run([binary, "-t"])
            results.append(CheckResult("sshd -t", out.returncode == 0,
                                       (out.stdout + out.stderr).strip()[-300:]))
        results.append(validator.service(self.service or "sshd"))
        port = (plan.settings.get("port") if plan else None) or 22
        results.append(validator.tcp_port(port))
        return results
