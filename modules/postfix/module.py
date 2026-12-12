"""Postfix: почтовый сервер (SMTP).

План:
  * myhostname/myorigin/mydomain берутся из реального FQDN машины;
  * mynetworks включает локальные подсети (клиенты стенда могут отправлять почту);
  * существующие значения сохраняются в обратных командах (откат возможен);
  * проверка: postfix check; служба проверяется в health.
"""
from __future__ import annotations

import re
from pathlib import Path

from core.system import run
from modules.base import BaseModule, CheckResult, CommandAction, FileChange, ModulePlan, read_text


class PostfixModule(BaseModule):
    id = "postfix"
    title = "Postfix"
    description = "Почтовый сервер (SMTP)"
    packages = {"dnf": ["postfix"], "apt": ["postfix"], "default": ["postfix"]}
    service = "postfix"
    provides = ["mail"]
    ports = [(25, "tcp")]
    topology_keys = ["subnets", "ports"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        hostname = view.snapshot.system.hostname
        domain = hostname.split(".", 1)[1] if "." in hostname else "lan"
        # mynetworks — только локальные сети. used_networks() отдаёт и подсеть
        # внешнего интерфейса: postfix по умолчанию содержит permit_mynetworks,
        # и такой mynetworks делал из сервера открытый релей для сети провайдера.
        primary = view.primary_interface()
        primary_name = primary.name if primary else ""
        networks = []
        for iface in view.interfaces():
            if iface.kind == "loopback" or iface.name == primary_name:
                continue
            for net in iface.subnets():
                text = str(net)
                if net.version == 4 and text not in networks:
                    networks.append(text)
        mynetworks = " ".join(["127.0.0.0/8", *networks]).strip()
        if not networks:
            plan.warnings.append(
                "Локальных подсетей не найдено: mynetworks только 127.0.0.0/8 — "
                "клиенты стенда не смогут отправлять почту"
            )
        desired = {
            "myhostname": hostname,
            "mydomain": domain,
            "myorigin": "$myhostname",
            "inet_interfaces": "all",
            "mynetworks": mynetworks.strip(),
        }
        plan.settings.update(desired)
        plan.notes.append(f"Имя сервера: {hostname}, домен {domain}")
        plan.notes.append(f"mynetworks: {mynetworks.strip()}")
        plan.warnings.append("inet_interfaces=all открывает SMTP на всех интерфейсах")
        have_postconf = self.tool("postconf") is not None
        if not have_postconf:
            plan.notes.append("postconf появится после установки пакета: команды выполнятся в той же транзакции")
        for key, value in desired.items():
            old = run(["postconf", "-h", key], timeout=10).stdout.strip() if have_postconf else ""
            if old == value:
                continue
            plan.commands.append(CommandAction(
                f"postconf -e {key}={value}", ["postconf", "-e", f"{key} = {value}"],
                rollback_argv=["postconf", "-e", f"{key} = {old}"] if old else [],
            ))
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list:
        # main.cf правится postconf (команды с откатом). Но master.cf в ALT
        # содержит закомментированный «smtp inet»: master не слушает tcp/25,
        # пока строку не включить. Пишем файл через транзакцию (бэкап/откат).
        master = Path("/etc/postfix/master.cf")
        if not master.is_file():
            return []
        text = read_text(master)
        if re.search(r"^smtp\s+inet\b", text, re.MULTILINE):
            return []
        fixed = re.sub(r"^#smtp(\s+)inet\b", r"smtp\1inet", text, flags=re.MULTILINE)
        if fixed == text:
            return []
        return [FileChange(path=str(master), content=fixed,
                           reason="включить сетевой приём smtp (master.cf)")]

    def validate_static(self, files: list) -> list[CheckResult]:
        binary = self.tool("postfix")
        if not binary:
            return [CheckResult("postfix check", None, "Postfix не установлен")]
        out = self.run([binary, "check"])
        return [CheckResult("postfix check", out.returncode == 0, (out.stdout + out.stderr).strip()[-300:])]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        return [validator.service("postfix"), validator.tcp_port(25)]
