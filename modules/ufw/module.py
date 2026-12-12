"""UFW: межсетевой экран с учётом портов выбранных служб.

Правила не хардкодятся:
  * порт SSH берётся из реального sshd;
  * порты из плана других модулей (dnsmasq, nginx, wireguard) приходят
    через view.planned_ports;
  * если активен firewalld, ufw не включается молча: это конфликт,
    замена выполняется только с явным подтверждением (replace_firewalld).
"""
from __future__ import annotations

from core.topology import Conflict
from modules.base import BaseModule, CheckResult, CommandAction, FileChange, ModulePlan


class UfwModule(BaseModule):
    id = "ufw"
    title = "UFW"
    description = "Межсетевой экран (ufw)"
    packages = {"dnf": ["ufw"], "apt": ["ufw"], "default": ["ufw"]}
    service = "ufw"
    provides = ["firewall"]
    topology_keys = ["ports", "services"]
    consumes_planned_ports = True

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        plan.settings["firewalld_active"] = view.service_active("firewalld")
        plan.settings["replace_firewalld"] = False
        plan.settings["ssh_port"] = view.ssh_port()
        allowed: dict[tuple[int, str], str] = {(plan.settings["ssh_port"], "tcp"): "ssh"}
        for (proto, port), owner in sorted(view.planned_ports.items()):
            allowed.setdefault((port, proto), owner)
        plan.settings["allowed"] = [
            {"port": port, "proto": proto, "owner": owner}
            for (port, proto), owner in sorted(allowed.items())
        ]
        if plan.settings["firewalld_active"]:
            plan.conflicts.append(Conflict(
                "firewall-conflict", "warning",
                "firewalld активен: ufw не будет включён, пока firewalld работает "
                "(замена — только с явным подтверждением)",
            ))
        plan.notes.append(
            "Разрешённые порты: "
            + ", ".join(f"{a['port']}/{a['proto']} ({a['owner']})" for a in plan.settings["allowed"])
        )
        self.rebuild(plan)
        plan.service_actions = ["enable"] if not plan.settings["firewalld_active"] else []
        return plan

    def rebuild(self, plan: ModulePlan) -> None:
        """Пересобрать команды после изменения settings (например, replace_firewalld)."""
        s = plan.settings
        commands: list[CommandAction] = []
        blocked = s.get("firewalld_active") and not s.get("replace_firewalld")
        if blocked:
            plan.commands = []
            # reconfigure() вызывается на каждый --set: заметка не должна
            # дублироваться
            note = "Команды не сформированы: сначала остановите firewalld или подтвердите замену"
            if note not in plan.notes:
                plan.notes.append(note)
            return
        if s.get("firewalld_active") and s.get("replace_firewalld"):
            commands += [
                CommandAction("остановить firewalld", ["systemctl", "stop", "firewalld"],
                              rollback_argv=["systemctl", "start", "firewalld"]),
                CommandAction("выключить автозапуск firewalld", ["systemctl", "disable", "firewalld"],
                              rollback_argv=["systemctl", "enable", "firewalld"]),
            ]
        commands.append(CommandAction(
            "политика по умолчанию: входящие запрещены",
            ["ufw", "default", "deny", "incoming"],
        ))
        commands.append(CommandAction(
            "политика по умолчанию: исходящие разрешены",
            ["ufw", "default", "allow", "outgoing"],
        ))
        for item in s.get("allowed", []):
            rule = f"{item['port']}/{item['proto']}"
            if self._rule_exists(item["port"], item["proto"]):
                continue
            commands.append(CommandAction(
                f"разрешить {rule} ({item['owner']})",
                ["ufw", "allow", rule],
                rollback_argv=["ufw", "delete", "allow", rule],
            ))
        commands.append(CommandAction(
            "включить ufw", ["ufw", "--force", "enable"],
            rollback_argv=["ufw", "--force", "disable"],
        ))
        plan.commands = commands

    @staticmethod
    def _rule_exists(port: int, proto: str) -> bool:
        from core.system import run

        out = run(["ufw", "status"], timeout=10)
        if out.returncode != 0:
            return False
        return f"{port}/{proto}" in out.stdout or f"{port} " in out.stdout

    def render(self, plan: ModulePlan) -> list[FileChange]:
        # ufw настраивается командами (ufw allow/enable), а не файлами:
        # файлы /etc/ufw/*.rules не перезаписываем.
        return []

    def reconfigure(self, plan: ModulePlan) -> list[FileChange]:
        self.rebuild(plan)
        return []

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.system import run

        results = []
        out = run(["ufw", "status", "verbose"], timeout=10)
        active = out.returncode == 0 and "Status: active" in out.stdout
        results.append(CheckResult("ufw активен", active,
                                   (out.stdout or out.stderr).strip().splitlines()[0] if (out.stdout or out.stderr) else ""))
        if active and plan:
            status = out.stdout
            for item in plan.settings.get("allowed", []):
                rule = f"{item['port']}/{item['proto']}"
                if rule not in status and f"{item['port']} " not in status:
                    results.append(CheckResult(f"правило {rule}", False, "нет в ufw status"))
        out2 = run(["systemctl", "is-active", "firewalld"], timeout=5)
        if out2.returncode == 0 and out2.stdout.strip() == "active":
            results.append(CheckResult(
                "конфликт firewalld", False, "firewalld работает одновременно с ufw",
            ))
        return results
