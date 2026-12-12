"""rsyslog: приём и хранение логов (в том числе с других машин стенда).

План:
  * включается приём syslog по UDP и TCP на 514;
  * логи удалённых хостов раскладываются по /var/log/remote/<хост>/<программа>.log;
  * существующий конфиг не перезаписывается: отдельный файл в rsyslog.d.
"""
from __future__ import annotations

import tempfile
from pathlib import Path

from modules.base import BaseModule, CheckResult, CommandAction, FileChange, ModulePlan

CONFIG = "/etc/rsyslog.d/ulim.conf"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


class RsyslogModule(BaseModule):
    id = "rsyslog"
    title = "rsyslog"
    description = "Сбор системных логов (в т.ч. с других машин)"
    packages = {"dnf": ["rsyslog"], "apt": ["rsyslog"], "default": ["rsyslog"]}
    service = "rsyslog"
    config_paths = [CONFIG]
    ports = [(514, "udp"), (514, "tcp")]
    topology_keys = ["ports"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        for port, proto in ((514, "udp"), (514, "tcp")):
            owner = view.port_owner(port, proto)
            if owner and owner != "rsyslogd":
                plan.warnings.append(f"{proto}/{port} уже слушает {owner}")
        plan.settings["port"] = 514
        plan.notes.append("Приём логов: udp/514 и tcp/514")
        plan.notes.append("Удалённые логи: /var/log/remote/<хост>/<программа>.log")
        # каталог для логов удалённых хостов должен существовать до проверки;
        # команда идёт в analyze: plan.commands из prepare_apply движок уже не читает
        plan.commands.append(CommandAction("создать каталог /var/log/remote",
                                           ["mkdir", "-p", "/var/log/remote"]))
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "port" not in s:
            return []
        content = HEADER + f"""module(load="imudp")
input(type="imudp" port="{s['port']}")
module(load="imtcp")
input(type="imtcp" port="{s['port']}")

$template UlRemote,"/var/log/remote/%HOSTNAME%/%PROGRAMNAME%.log"
*.* action(type="omfile" dynaFile="UlRemote")
"""
        return [FileChange(path=CONFIG, content=content, reason="приём удалённых логов")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        binary = self.tool("rsyslogd")
        if not binary:
            return [CheckResult("rsyslogd -N1", None, "rsyslog не установлен")]
        conf = next((f for f in files if f.path == CONFIG), None)
        if conf is None:
            return []
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write(conf.content)
            tmp = fh.name
        try:
            out = self.run([binary, "-N1", "-f", tmp])
        finally:
            Path(tmp).unlink(missing_ok=True)
        return [CheckResult("rsyslogd -N1", out.returncode == 0, (out.stdout + out.stderr).strip()[-400:])]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        return [
            validator.service("rsyslog"),
            validator.udp_listener(514),
            CheckResult("каталог логов", Path("/var/log/remote").is_dir(), "/var/log/remote"),
        ]


