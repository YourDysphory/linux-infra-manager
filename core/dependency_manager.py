"""Зависимости и порядок применения модулей.

Граф строится из BaseModule.requires / BaseModule.conflicts:
  * requires  — модуль должен быть настроен раньше;
  * conflicts — модули несовместимы (например, два DHCP-сервера).

Порядок детерминированный (алфавитный при равенстве), циклы обнаруживаются.
"""
from __future__ import annotations

from modules.base import BaseModule


class DependencyError(Exception):
    """Ошибка графа зависимостей."""


class MissingDependency(DependencyError):
    """Требуемый модуль отсутствует в каталоге."""


class DependencyCycle(DependencyError):
    """Цикл в зависимостях."""


class DependencyManager:
    def __init__(self, modules: dict[str, BaseModule]):
        self.modules = modules

    def _get(self, module_id: str) -> BaseModule:
        module = self.modules.get(module_id)
        if module is None:
            raise MissingDependency(f"модуль {module_id!r} не найден")
        return module

    def resolve(self, ids: list[str]) -> list[str]:
        """Дополнить список зависимостями (рекурсивно) и отсортировать."""
        wanted: set[str] = set()

        def visit(module_id: str, stack: tuple[str, ...]) -> None:
            if module_id in stack:
                chain = " → ".join(stack + (module_id,))
                raise DependencyCycle(f"цикл зависимостей: {chain}")
            if module_id in wanted:
                return
            module = self._get(module_id)
            for req in module.requires:
                visit(req, stack + (module_id,))
            wanted.add(module_id)

        for module_id in ids:
            visit(module_id, ())
        return self.order(sorted(wanted))

    def order(self, ids: list[str]) -> list[str]:
        """Топологический порядок (requires раньше зависимых)."""
        selected = set(ids)
        order: list[str] = []
        state: dict[str, int] = {}  # 0 = в обходе, 1 = готов

        def visit(module_id: str, stack: tuple[str, ...]) -> None:
            if state.get(module_id) == 1:
                return
            if state.get(module_id) == 0:
                chain = " → ".join(stack + (module_id,))
                raise DependencyCycle(f"цикл зависимостей: {chain}")
            state[module_id] = 0
            module = self._get(module_id)
            for req in sorted(module.requires):
                if req in selected:
                    visit(req, stack + (module_id,))
            state[module_id] = 1
            order.append(module_id)

        for module_id in sorted(selected):
            visit(module_id, ())
        return order

    def conflicts(self, ids: list[str]) -> list[tuple[str, str]]:
        """Несовместимые пары среди выбранных модулей."""
        selected = set(ids)
        pairs: list[tuple[str, str]] = []
        for module_id in sorted(selected):
            module = self.modules[module_id]
            for other in module.conflicts:
                if other in selected:
                    pair = tuple(sorted((module_id, other)))
                    if pair not in pairs:
                        pairs.append(pair)
        return pairs

    def dependents(self, module_id: str) -> list[str]:
        """Кто из модулей зависит от данного."""
        return sorted(
            m.id for m in self.modules.values() if module_id in m.requires
        )

    def affected_by(self, changed_keys: set[str]) -> list[str]:
        """Модули, которые нужно пересмотреть после изменения топологии."""
        return sorted(
            m.id for m in self.modules.values()
            if changed_keys & set(m.topology_keys)
        )
