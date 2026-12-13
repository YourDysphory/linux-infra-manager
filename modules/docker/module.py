"""Docker: контейнерный движок.

План:
  * daemon.json с ограничением логов (json-file, 10 МБ × 3), чтобы диск не забился;
  * служба docker включается;
  * если активен podman, будет предупреждение о конфликте сетей/iptables
    (не блокируем: они могут сосуществовать).
"""
from __future__ import annotations

from modules.base import BaseModule, CheckResult, FileChange, ModulePlan

CONFIG = "/etc/docker/daemon.json"
HEADER = "// Управляется ULIM (linux-infra-manager).\n"


class DockerModule(BaseModule):
    id = "docker"
    title = "Docker"
    description = "Контейнерный движок"
    packages = {"dnf": ["moby-engine"], "apt": ["docker.io"],
                # ALT: демона docker нет; docker CLI работает через podman
                "alt": ["podman-docker"], "default": ["docker"]}
    config_paths = [CONFIG]
    provides = ["containers"]
    topology_keys = ["ports", "services"]

    def __init__(self):
        # ALT: docker CLI эмулируется podman (podman.socket), демона docker нет
        self.service = self.detect_service("docker", "podman.socket")

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        if view.service_active("podman.socket") or view.service_active("podman"):
            plan.warnings.append("podman активен: docker и podman могут конфликтовать за iptables")
        if view.service_active("docker"):
            plan.notes.append("Служба docker уже работает: конфигурация обновится")
        plan.notes.append("Логи контейнеров ограничены: 10 МБ × 3 файла")
        plan.notes.append("В ALT Linux пакет может называться docker-engine")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        content = """{
  "log-driver": "json-file",
  "log-opts": {"max-size": "10m", "max-file": "3"}
}
"""
        files = [FileChange(path=CONFIG, content=content, reason="ограничение логов Docker")]
        # podman-docker печатает баннер в docker info; пустой файл его выключает
        files.append(FileChange(path="/etc/containers/nodocker", content="",
                                reason="без баннера podman-docker"))
        return files

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        self.service = self.detect_service("docker", "podman.socket")
        return super().prepare_apply(plan)

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        results = []
        for change in files:
            if not change.path.endswith(".json"):
                continue
            import json

            try:
                json.loads(change.content)
                results.append(CheckResult("daemon.json JSON", True, "корректный JSON"))
            except json.JSONDecodeError as exc:
                results.append(CheckResult("daemon.json JSON", False, str(exc)))
        return results

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service(self.service)]
        if self.tool("docker"):
            # без Go-шаблона: podman-docker не поддерживает {{.ServerVersion}}
            out = self.run(["docker", "info"], timeout=30)
            results.append(CheckResult("docker info", out.returncode == 0,
                                       ((out.stdout or "") + (out.stderr or "")).strip()[:200]))
        return results
