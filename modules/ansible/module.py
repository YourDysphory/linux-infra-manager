"""Ansible: управление конфигурацией.

Утилита: ставит ansible, аккуратно дополняет /etc/ansible/ansible.cfg
(блок между маркерами ULIM), проверяет `ansible --version`.
"""
from __future__ import annotations

from modules.base import BaseModule, CheckResult, FileChange, ModulePlan, merge_managed_block, read_text

CONFIG = "/etc/ansible/ansible.cfg"


class AnsibleModule(BaseModule):
    id = "ansible"
    title = "Ansible"
    description = "Управление конфигурацией"
    packages = {"dnf": ["ansible-core"], "apt": ["ansible"], "default": ["ansible"]}
    config_paths = [CONFIG]
    provides = ["automation"]
    topology_keys = []

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        plan.notes.append(f"Конфиг: {CONFIG} (блок ULIM, остальное сохраняется)")
        plan.notes.append("Инвентарь: /etc/ansible/hosts")
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        block = """[defaults]
forks = 10
host_key_checking = True
inventory = /etc/ansible/hosts
"""
        return [FileChange(path=CONFIG, content=merge_managed_block(read_text(CONFIG), self.id, block),
                           reason="настройки Ansible")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        return [CheckResult("ansible.cfg", None, "проверка при первом запуске ansible")]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        binary = self.tool("ansible")
        if not binary:
            return [CheckResult("ansible", False, "не установлен")]
        out = self.run([binary, "--version"])
        return [CheckResult("ansible --version", out.returncode == 0,
                            out.stdout.strip().splitlines()[0] if out.stdout else "")]
