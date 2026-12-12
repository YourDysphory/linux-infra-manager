"""Загрузка модулей из modules/*/module.py через единый контракт.

Модуль может быть сломан (синтаксис, исключение) — это не должно ронять
всю систему: ошибка записывается в self.errors и показывается в TUI/CLI.
"""
from __future__ import annotations

import importlib
import logging
import pkgutil
import sys
from pathlib import Path

from modules.base import BaseModule

log = logging.getLogger("ulim.modules")


class ModuleLoadError:
    def __init__(self, name: str, error: str):
        self.name = name
        self.error = error

    def __str__(self) -> str:
        return f"{self.name}: {self.error}"


class ModuleManager:
    """Реестр модулей: id → экземпляр BaseModule."""

    def __init__(self, modules_dir: Path | None = None):
        self.modules_dir = modules_dir or Path(__file__).resolve().parent.parent / "modules"
        self.modules: dict[str, BaseModule] = {}
        self.errors: list[ModuleLoadError] = []

    def discover(self) -> dict[str, BaseModule]:
        self.modules = {}
        self.errors = []
        if str(self.modules_dir.parent) not in sys.path:
            sys.path.insert(0, str(self.modules_dir.parent))
        for entry in sorted(self.modules_dir.iterdir()):
            if not entry.is_dir() or entry.name.startswith(("_", ".")) or entry.name == "base":
                continue
            if not (entry / "module.py").is_file():
                continue
            try:
                mod = importlib.import_module(f"modules.{entry.name}.module")
                found = False
                for attr in vars(mod).values():
                    if (
                        isinstance(attr, type)
                        and issubclass(attr, BaseModule)
                        and attr is not BaseModule
                        and getattr(attr, "id", "base") != "base"
                    ):
                        instance = attr()
                        self.modules[instance.id] = instance
                        found = True
                if not found:
                    raise RuntimeError("в module.py нет класса-наследника BaseModule")
            except Exception as exc:  # модуль не должен ронять всё
                self.errors.append(ModuleLoadError(entry.name, f"{type(exc).__name__}: {exc}"))
                log.warning("модуль %s не загружен: %s", entry.name, exc)
        return self.modules

    def get(self, module_id: str) -> BaseModule | None:
        if not self.modules:
            self.discover()
        return self.modules.get(module_id)

    def all(self) -> list[BaseModule]:
        if not self.modules:
            self.discover()
        return [self.modules[k] for k in sorted(self.modules)]
