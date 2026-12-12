"""Сборка общего контекста: снимок системы → топология → модули → view.

Одна точка входа для CLI и TUI, чтобы они видели одинаковые данные.
"""
from __future__ import annotations

from core.module_manager import ModuleManager
from core.network_discovery import NetworkDiscovery, Snapshot
from core.topology import Topology, TopologyEngine, TopologyView


def load_context() -> tuple[Snapshot, Topology, ModuleManager, TopologyView]:
    snapshot = NetworkDiscovery().snapshot()
    topology = TopologyEngine().build(snapshot)
    modules = ModuleManager()
    modules.discover()
    return snapshot, topology, modules, TopologyView(topology, snapshot)
