"""chrony: синхронизация времени и NTP-сервер для локальной сети.

План:
  * если есть каталог /etc/chrony.d (Fedora) или /etc/chrony/conf.d (Debian) —
    отдельный файл; иначе блок с маркерами ULIM в основном chrony.conf;
  * существующие источники времени не трогаются: добавляется только
    разрешение NTP для локальных подсетей (allow) и комментарий;
  * udp/123 проверяется как порт службы.
"""
from __future__ import annotations

import tempfile
from pathlib import Path

from modules.base import BaseModule, CheckResult, FileChange, ModulePlan, merge_managed_block, read_text

HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


def config_target() -> tuple[str, bool]:
    """Путь конфига и признак «отдельный файл» (иначе merge в основной)."""
    for directory in ("/etc/chrony.d", "/etc/chrony/conf.d"):
        if Path(directory).is_dir():
            return f"{directory}/ulim.conf", True
    if Path("/etc/chrony/chrony.conf").is_file():
        return "/etc/chrony/chrony.conf", False
    return "/etc/chrony.conf", False


class ChronyModule(BaseModule):
    id = "chrony"
    title = "chrony"
    description = "NTP-клиент и сервер времени"
    packages = {"dnf": ["chrony"], "apt": ["chrony"], "default": ["chrony"]}
    service = "chronyd"
    ports = [(123, "udp")]
    topology_keys = ["subnets"]

    def __init__(self):
        path, _standalone = config_target()
        self.config_paths = [path]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        networks = [str(net) for net in view.used_networks() if net.version == 4]
        path, standalone = config_target()
        plan.settings["config_path"] = path
        plan.settings["standalone"] = standalone
        plan.settings["networks"] = networks
        plan.settings["stratum"] = ""
        plan.notes.append(f"Конфигурация: {path} ({'отдельный файл' if standalone else 'блок в основном файле'})")
        plan.notes.append(
            "NTP для клиентов: " + (", ".join(networks) if networks else "нет локальных подсетей")
        )
        plan.notes.append("Источники времени из существующего конфига не меняются")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "config_path" not in s:
            return []
        block = "\n".join(f"allow {network}" for network in s["networks"]) or "# нет локальных подсетей"
        try:
            stratum = int(s.get("stratum") or 0)
        except (TypeError, ValueError):
            stratum = 0
        if 1 <= stratum <= 15:
            # локальный сервер времени заданного стратума (ДЭ: ISP = stratum 5)
            block = f"local stratum {stratum}\n" + block
        block += "\n"
        if s["standalone"]:
            content = HEADER + block
        else:
            content = merge_managed_block(read_text(s["config_path"]), self.id, block)
        return [FileChange(path=s["config_path"], content=content, reason="разрешение NTP для локальной сети")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        binary = self.tool("chronyd")
        if not binary:
            return [CheckResult("chronyd -p", None, "chrony не установлен")]
        conf = next((f for f in files if f.path.endswith(("ulim.conf", "chrony.conf"))), None)
        if conf is None:
            return []
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write(conf.content)
            tmp = fh.name
        try:
            out = self.run([binary, "-p", "-f", tmp])
        finally:
            Path(tmp).unlink(missing_ok=True)
        return [CheckResult("chronyd -p (проверка конфига)", out.returncode == 0,
                            (out.stdout + out.stderr).strip()[-300:])]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service("chronyd"), validator.udp_listener(123, wait=10)]
        if self.tool("chronyc"):
            out = self.run(["chronyc", "tracking"])
            results.append(CheckResult(
                "chronyc tracking", out.returncode == 0,
                (out.stdout or out.stderr).strip().splitlines()[0] if (out.stdout or out.stderr) else "",
            ))
        return results
