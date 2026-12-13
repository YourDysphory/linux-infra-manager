"""Configuration Engine: из выбранных модулей и топологии в изменения.

Порядок:
  1. DependencyManager.resolve   — зависимости и порядок применения;
  2. module.analyze(view)        — план на фактической топологии;
  3. module.render(plan)         — содержимое файлов;
  4. межмодульные конфликты      — одинаковые порты, несовместимые пары.

Модули анализируются по очереди, поэтому более поздний модуль видит порты,
которые уже займут более ранние (view.planned_ports): ufw учитывает порты
выбранных служб, nginx знает о плановом dnsmasq и т.п.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field

from core.dependency_manager import DependencyManager
from core.module_manager import ModuleManager
from core.topology import Conflict, TopologyView
from modules.base import BaseModule, CommandAction, FileChange, ModulePlan

log = logging.getLogger("ulim.config")


@dataclass
class ChangeSet:
    """Изменения одного модуля."""

    module: BaseModule
    plan: ModulePlan
    files: list[FileChange] = field(default_factory=list)
    commands: list[CommandAction] = field(default_factory=list)

    @property
    def module_id(self) -> str:
        return self.module.id

    def summary(self) -> str:
        lines = [f"{self.module.title} ({self.module.id})"]
        lines += [f"  • {note}" for note in self.plan.notes]
        lines += [f"  ~ допущение: {item}" for item in self.plan.assumptions]
        lines += [f"  ! предупреждение: {item}" for item in self.plan.warnings]
        if self.files:
            lines.append("  Файлы:")
            lines += [f"    - {f.path}" for f in self.files]
        if self.commands:
            lines.append("  Команды:")
            lines += [f"    - {c.description}" for c in self.commands]
        if self.module.service:
            actions = self.plan.service_actions or ["enable", "restart"]
            lines.append(f"  Служба: {self.module.service} ({', '.join(actions)})")
        for conflict in self.plan.conflicts:
            lines.append(f"  ! [{conflict.severity}] {conflict.message}")
        return "\n".join(lines)


class ConfigurationEngine:
    def __init__(self, modules: ModuleManager, view: TopologyView):
        self.modules = modules
        self.view = view
        self.deps = DependencyManager(modules.modules or modules.discover())

    def build(self, module_ids: list[str]) -> list[ChangeSet]:
        """Построить набор изменений (без применения).

        Два прохода: второй — для модулей с consumes_planned_ports (ufw):
        они должны видеть порты всех остальных планов.
        """
        ordered = self.deps.resolve(module_ids)
        planned_ports: dict[tuple[str, int], str] = {}
        changesets: dict[str, ChangeSet] = {}

        def plan_module(module_id: str) -> ChangeSet:
            module = self.modules.get(module_id)
            self.view.planned_ports = dict(planned_ports)
            plan = module.analyze(self.view)
            plan.topology_fingerprint = self.view.topology.fingerprint
            files = module.render(plan)
            plan.files = files
            plan.packages = module.packages_for()
            for port, proto in module.ports:
                planned_ports[(proto, port)] = module_id
            listen = plan.settings.get("listen_port")
            if listen:
                planned_ports[("udp", int(listen))] = module_id
            for proto, port in plan.settings.get("planned_ports", []):
                planned_ports[(str(proto), int(port))] = module_id
            return ChangeSet(module=module, plan=plan, files=files, commands=plan.commands)

        for module_id in ordered:
            changesets[module_id] = plan_module(module_id)
        for module_id in ordered:
            if changesets[module_id].module.consumes_planned_ports:
                changesets[module_id] = plan_module(module_id)
        result = [changesets[m] for m in ordered]
        self._cross_conflicts(result)
        return result

    def _cross_conflicts(self, changesets: list[ChangeSet]) -> None:
        """Найти порты, которые два выбранных модуля слушают одновременно."""
        owners: dict[tuple[str, int], str] = {}
        for cs in changesets:
            for port, proto in cs.module.ports:
                key = (proto, port)
                if key in owners and owners[key] != cs.module_id:
                    cs.plan.conflicts.append(Conflict(
                        kind="port-conflict",
                        severity="critical",
                        message=(
                            f"Порт {proto}/{port} нужен и {owners[key]}, и {cs.module_id}: "
                            "выберите один из модулей"
                        ),
                        nodes=[owners[key], cs.module_id],
                    ))
                else:
                    owners[key] = cs.module_id
        # несовместимые пары из каталога модулей
        ids = [cs.module_id for cs in changesets]
        for a, b in self.deps.conflicts(ids):
            for cs in changesets:
                if cs.module_id in (a, b):
                    cs.plan.conflicts.append(Conflict(
                        kind="module-conflict",
                        severity="critical",
                        message=f"Модули {a} и {b} несовместимы",
                        nodes=[a, b],
                    ))
