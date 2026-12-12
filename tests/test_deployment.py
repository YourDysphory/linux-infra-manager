"""Тесты транзакционного Deployment Engine: откат при провале."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.backup import BackupManager
from core.configuration_engine import ChangeSet
from core.deployment_engine import DeploymentEngine
from core.validation_engine import ValidationEngine
from core.topology import Conflict
from modules.base import BaseModule, CheckResult, CommandAction, FileChange, ModulePlan


class DeployModule(BaseModule):
    """Модуль-заглушка: без пакетов и служб, с управляемыми проверками."""

    def __init__(self, module_id: str, *, validate_fail: bool = False, health_fail: bool = False):
        self.id = module_id
        self.title = module_id
        self.validate_fail = validate_fail
        self.health_fail = health_fail

    def packages_for(self, pm=None):
        return []

    def analyze(self, view):
        raise NotImplementedError

    def render(self, plan):
        return plan.files

    def prepare_apply(self, plan):
        return plan.files

    def validate_static(self, files):
        return [CheckResult("статическая проверка", not self.validate_fail, "тест")]

    def health(self, plan=None):
        return [CheckResult("проверка после применения", not self.health_fail, "тест")]


def make_changeset(module: DeployModule, path: Path, content: str) -> ChangeSet:
    plan = ModulePlan(module_id=module.id, title=module.title)
    files = [FileChange(path=str(path), content=content)]
    plan.files = files
    return ChangeSet(module=module, plan=plan, files=files, commands=[])


class ServiceEnableFallbackTest(unittest.TestCase):
    """SysV-службы ALT не включаются через systemctl: запускаем через start."""

    def test_sysv_service_started_when_enable_fails(self):
        import subprocess

        from core.configuration_engine import ChangeSet
        from modules.base import ModulePlan

        module = DeployModule("svc")
        module.service = "keepalived"
        plan = ModulePlan(module_id="svc", title="svc")
        plan.service_actions = ["enable", "restart"]
        changeset = ChangeSet(module=module, plan=plan, files=[], commands=[])
        calls: list[list[str]] = []

        def fake_run(argv, timeout=None, **kw):  # noqa: ARG001
            calls.append(list(argv))
            if argv[:3] == ["systemctl", "enable", "--now"]:
                return subprocess.CompletedProcess(argv, 1, "", "Failed to enable unit: SysV")
            if argv[:2] == ["systemctl", "is-active"]:
                return subprocess.CompletedProcess(argv, 0, "active\n", "")
            if argv[:2] == ["systemctl", "is-enabled"]:
                return subprocess.CompletedProcess(argv, 1, "disabled\n", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        with tempfile.TemporaryDirectory() as tmp, \
                patch("core.deployment_engine.run", side_effect=fake_run), \
                patch("core.deployment_engine.is_root", return_value=True):
            engine = DeploymentEngine(
                BackupManager(root=Path(tmp) / "backups", stamp="t"),
                ValidationEngine(), None, dry_run=False,
            )
            result = engine.apply([changeset], confirm=lambda text: True)
        self.assertTrue(result.ok, result.messages)
        self.assertTrue(any(argv[:2] == ["systemctl", "start"] for argv in calls))

    def test_enable_only_does_not_restart_active_service(self):
        import subprocess

        module = DeployModule("firewall")
        module.service = "firewalld"
        plan = ModulePlan(module_id="firewall", title="firewall", service_actions=["enable"])
        changeset = ChangeSet(
            module=module, plan=plan, files=[],
            commands=[CommandAction("add runtime rule", ["firewall-cmd", "--add-port", "80/tcp"])],
        )
        calls: list[list[str]] = []

        def fake_run(argv, timeout=None, **kw):  # noqa: ARG001
            calls.append(list(argv))
            if argv[:2] in (["systemctl", "is-active"], ["systemctl", "is-enabled"]):
                return subprocess.CompletedProcess(argv, 0, "active\n", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        with tempfile.TemporaryDirectory() as tmp, \
                patch("core.deployment_engine.run", side_effect=fake_run), \
                patch("core.deployment_engine.is_root", return_value=True), \
                patch.object(ValidationEngine, "module_health", return_value=[]):
            engine = DeploymentEngine(
                BackupManager(root=Path(tmp) / "backups", stamp="t"),
                ValidationEngine(), None, dry_run=False,
            )
            result = engine.apply([changeset], confirm=lambda text: True)
        self.assertTrue(result.ok, result.messages)
        self.assertFalse(any(argv[:2] == ["systemctl", "restart"] for argv in calls))

    def test_service_starts_before_commands_and_stops_on_failure(self):
        import subprocess

        module = DeployModule("firewall")
        module.service = "firewalld"
        plan = ModulePlan(
            module_id="firewall", title="firewall", service_actions=["enable"],
            start_service_before_commands=True,
        )
        changeset = ChangeSet(
            module=module, plan=plan, files=[],
            commands=[CommandAction("add rule", ["firewall-cmd", "--add-port", "80/tcp"])],
        )
        calls: list[list[str]] = []
        active = False

        def fake_run(argv, timeout=None, **kw):  # noqa: ARG001
            nonlocal active
            calls.append(list(argv))
            if argv[:2] == ["systemctl", "is-active"]:
                return subprocess.CompletedProcess(argv, 0 if active else 3,
                                                   "active\n" if active else "inactive\n", "")
            if argv[:2] == ["systemctl", "start"]:
                active = True
                return subprocess.CompletedProcess(argv, 0, "", "")
            if argv[:2] == ["systemctl", "stop"]:
                active = False
                return subprocess.CompletedProcess(argv, 0, "", "")
            if argv[0] == "firewall-cmd":
                return subprocess.CompletedProcess(argv, 1, "", "daemon not running")
            return subprocess.CompletedProcess(argv, 0, "", "")

        with tempfile.TemporaryDirectory() as tmp, \
                patch("core.deployment_engine.run", side_effect=fake_run), \
                patch("core.deployment_engine.is_root", return_value=True):
            engine = DeploymentEngine(
                BackupManager(root=Path(tmp) / "backups", stamp="t"),
                ValidationEngine(), None, dry_run=False,
            )
            result = engine.apply([changeset], confirm=lambda text: True)
        self.assertFalse(result.ok)
        self.assertTrue(result.rolled_back)
        self.assertFalse(active)
        self.assertLess(calls.index(["systemctl", "start", "firewalld"]),
                        calls.index(["firewall-cmd", "--add-port", "80/tcp"]))
        self.assertLess(calls.index(["firewall-cmd", "--add-port", "80/tcp"]),
                        calls.index(["systemctl", "stop", "firewalld"]))


class DeploymentTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.file_a = self.root / "a.conf"
        self.file_b = self.root / "b.conf"
        self.file_a.write_text("old-a\n", encoding="utf-8")
        self.file_b.write_text("old-b\n", encoding="utf-8")
        self.backup = BackupManager(root=self.root / "backups", stamp="t")

    def tearDown(self):
        self.tmp.cleanup()

    def _apply(self, changesets, dry_run=False):
        engine = DeploymentEngine(
            self.backup, ValidationEngine(), None, dry_run=dry_run, auto_rollback=True
        )
        with patch("core.deployment_engine.is_root", return_value=True):
            return engine.apply(changesets, confirm=lambda text: True)

    def test_rollback_previous_changeset_on_later_failure(self):
        good = make_changeset(DeployModule("good"), self.file_a, "new-a\n")
        bad = make_changeset(DeployModule("bad", validate_fail=True), self.file_b, "new-b\n")
        result = self._apply([good, bad])
        self.assertFalse(result.ok)
        self.assertTrue(result.rolled_back)
        self.assertEqual(self.file_a.read_text(encoding="utf-8"), "old-a\n")
        self.assertEqual(self.file_b.read_text(encoding="utf-8"), "old-b\n")

    def test_unexpected_prepare_error_rolls_back_prior_changes(self):
        class BrokenPrepare(DeployModule):
            def prepare_apply(self, plan):
                raise RuntimeError("unexpected prepare failure")

        good = make_changeset(DeployModule("good"), self.file_a, "new-a\n")
        bad = make_changeset(BrokenPrepare("broken"), self.file_b, "new-b\n")
        result = self._apply([good, bad])
        self.assertFalse(result.ok)
        self.assertTrue(result.rolled_back)
        self.assertEqual(self.file_a.read_text(encoding="utf-8"), "old-a\n")

    def test_rollback_on_health_failure(self):
        bad = make_changeset(DeployModule("bad-health", health_fail=True), self.file_a, "new-a\n")
        result = self._apply([bad])
        self.assertFalse(result.ok)
        self.assertTrue(result.rolled_back)
        self.assertEqual(self.file_a.read_text(encoding="utf-8"), "old-a\n")

    def test_rollback_runs_grouped_inverse_commands_in_order(self):
        module = DeployModule("bad-health", health_fail=True)
        changeset = make_changeset(module, self.file_a, "old-a\n")
        changeset.commands = [CommandAction(
            "multi-step operation", ["do"],
            rollback_argv=["undo", "first"],
            rollback_argvs=[["undo", "second"], ["undo", "third"]],
        )]
        calls: list[list[str]] = []

        def fake_run(argv, timeout=None, **kw):  # noqa: ARG001
            calls.append(list(argv))
            return __import__("subprocess").CompletedProcess(argv, 0, "", "")

        engine = DeploymentEngine(self.backup, ValidationEngine(), None, dry_run=False)
        with patch("core.deployment_engine.run", side_effect=fake_run), \
                patch("core.deployment_engine.is_root", return_value=True):
            result = engine.apply([changeset], confirm=lambda text: True)
        self.assertFalse(result.ok)
        self.assertTrue(result.rolled_back)
        self.assertEqual(calls, [["do"], ["undo", "first"], ["undo", "second"], ["undo", "third"]])

    def test_success_writes_files(self):
        good = make_changeset(DeployModule("good"), self.file_a, "new-a\n")
        result = self._apply([good])
        self.assertTrue(result.ok, result.messages)
        self.assertFalse(result.rolled_back)
        self.assertEqual(self.file_a.read_text(encoding="utf-8"), "new-a\n")

    def test_dry_run_changes_nothing(self):
        good = make_changeset(DeployModule("good"), self.file_a, "new-a\n")
        result = self._apply([good], dry_run=True)
        self.assertTrue(result.ok)
        self.assertTrue(result.dry_run)
        self.assertEqual(self.file_a.read_text(encoding="utf-8"), "old-a\n")
        self.assertEqual(self.backup.backup_set.entries, [])

    def test_confirm_refusal_changes_nothing(self):
        good = make_changeset(DeployModule("good"), self.file_a, "new-a\n")
        engine = DeploymentEngine(self.backup, ValidationEngine(), None, dry_run=False)
        with patch("core.deployment_engine.is_root", return_value=True):
            result = engine.apply([good], confirm=lambda text: False)
        self.assertFalse(result.ok)
        self.assertEqual(self.file_a.read_text(encoding="utf-8"), "old-a\n")

    def test_critical_plan_conflict_blocks_direct_engine_apply(self):
        changeset = make_changeset(DeployModule("blocked"), self.file_a, "changed\n")
        changeset.plan.conflicts.append(Conflict("test", "critical", "unsafe plan"))
        result = self._apply([changeset])
        self.assertFalse(result.ok)
        self.assertFalse(result.rolled_back)
        self.assertEqual(self.file_a.read_text(encoding="utf-8"), "old-a\n")
        self.assertIn("unsafe plan", result.messages[0])


if __name__ == "__main__":
    unittest.main()
