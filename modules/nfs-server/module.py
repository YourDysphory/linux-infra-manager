"""NFS-сервер: экспорт каталога для локальных сетей.

План:
  * каталог /srv/nfs/ulim и экспорт для всех обнаруженных IPv4-подсетей;
  * если есть /etc/exports.d (Fedora) — отдельный файл, иначе блок с маркерами
    в /etc/exports;
  * exportfs переприменяется после записи (и откатывается обратно при ошибке).
"""
from __future__ import annotations

from pathlib import Path

from modules.base import BaseModule, CheckResult, CommandAction, FileChange, ModulePlan, merge_managed_block, read_text

SHARE_DIR = "/srv/nfs/ulim"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


def exports_path() -> tuple[str, bool]:
    if Path("/etc/exports.d").is_dir():
        return "/etc/exports.d/ulim.exports", True
    return "/etc/exports", False


class NfsServerModule(BaseModule):
    id = "nfs-server"
    title = "NFS-сервер"
    description = "Экспорт каталога по NFS"
    packages = {"dnf": ["nfs-utils"], "apt": ["nfs-kernel-server"],
                "alt": ["nfs-server", "nfs-utils"], "default": ["nfs-utils"]}
    service = "nfs-server"
    provides = ["files"]
    ports = [(2049, "tcp"), (2049, "udp"), (111, "tcp"), (111, "udp")]
    topology_keys = ["subnets"]

    def __init__(self):
        self.config_paths = [exports_path()[0]]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        networks = [str(net) for net in view.used_networks() if net.version == 4]
        path, standalone = exports_path()
        plan.settings.update({
            "path": path,
            "standalone": standalone,
            "share": SHARE_DIR,
            "networks": networks,
        })
        plan.notes.append(f"Экспорт: {SHARE_DIR}")
        plan.notes.append("Клиенты: " + (", ".join(networks) if networks else "нет подсетей"))
        plan.notes.append(f"Конфигурация: {path}")
        plan.commands += [
            CommandAction(f"создать каталог {SHARE_DIR}", ["mkdir", "-p", SHARE_DIR]),
            CommandAction("применить экспорт", ["exportfs", "-ra"], rollback_argv=["exportfs", "-ra"]),
        ]
        plan.service_actions = ["enable", "restart"]
        return plan

    def reconfigure(self, plan: ModulePlan) -> list[FileChange]:
        """--set nfs-server:share=/raid/nfs: команды должны следовать каталогу."""
        share = plan.settings.get("share") or SHARE_DIR
        plan.settings["share"] = share
        plan.commands = [
            CommandAction(f"создать каталог {share}", ["mkdir", "-p", share]),
            CommandAction("применить экспорт", ["exportfs", "-ra"], rollback_argv=["exportfs", "-ra"]),
        ]
        files = self.render(plan)
        plan.files = files
        return files

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "share" not in s:
            return []
        lines = [
            f"{s['share']} {network}(rw,sync,no_subtree_check)"
            for network in s["networks"]
        ] or [f"# {s['share']}: нет клиентских подсетей"]
        block = "\n".join(lines) + "\n"
        if s["standalone"]:
            content = HEADER + block
        else:
            content = merge_managed_block(read_text(s["path"]), self.id, block)
        return [FileChange(path=s["path"], content=content, reason="экспорт NFS")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        return [CheckResult("exports", None, "проверка после применения: exportfs -s")]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service("nfs-server")]
        share = (plan.settings.get("share") if plan else None) or SHARE_DIR
        if self.tool("exportfs"):
            out = self.run(["exportfs", "-s"])
            results.append(CheckResult(
                "экспорт активен",
                share in out.stdout,
                out.stdout.strip()[:300] or out.stderr.strip()[:300],
            ))
        results.append(validator.tcp_port(2049))
        return results
