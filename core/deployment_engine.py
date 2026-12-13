"""Deployment Engine: безопасное применение изменений.

Транзакция:
  1. показать план и спросить подтверждение (confirm);
  2. статическая проверка конфигов (до касания системы);
  3. установка пакетов (если нужно);
  4. prepare_apply: шаги, возможные только после установки (ключи и т.п.);
  5. бэкап + атомарная запись файлов;
  6. команды (например, правила ufw) с обратными командами;
  7. включение/перезапуск служб (с запоминанием прежнего состояния);
  8. проверки работоспособности.

Любой провал (validate/команда/служба/health) при auto_rollback откатывает
ВСЁ, что уже было сделано в этой транзакции: файлы из бэкапа, обратные
команды, прежнее состояние служб. Пакеты не удаляются (это отдельно
документировано: удаление пакетов может снести чужие зависимости).
"""
from __future__ import annotations

import logging
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Callable

from core.backup import BackupManager
from core.configuration_engine import ChangeSet
from core.state import StateStore
from core.system import detect_system, is_root, run
from core.validation_engine import ValidationEngine
from modules.base import CheckResult, FileChange

log = logging.getLogger("ulim.deploy")


@dataclass
class Step:
    """Одно выполненное действие транзакции."""

    module_id: str
    action: str  # validate|package|write|command|service|health
    target: str
    ok: bool
    detail: str = ""


@dataclass
class DeploymentResult:
    ok: bool
    dry_run: bool
    steps: list[Step] = field(default_factory=list)
    rolled_back: bool = False
    backup_dir: str = ""
    messages: list[str] = field(default_factory=list)

    def failures(self) -> list[Step]:
        return [s for s in self.steps if not s.ok]


def _check_to_step(module_id: str, action: str, check: CheckResult) -> Step:
    return Step(
        module_id=module_id,
        action=action,
        target=check.name,
        ok=check.ok is not False,
        detail=check.detail if check.ok is not None else f"пропуск: {check.detail}",
    )


class DeploymentEngine:
    def __init__(
        self,
        backup: BackupManager,
        validator: ValidationEngine,
        state: StateStore | None = None,
        *,
        dry_run: bool = True,
        auto_rollback: bool = True,
    ):
        self.backup = backup
        self.validator = validator
        self.state = state
        self.dry_run = dry_run
        self.auto_rollback = auto_rollback
        # журнал отката
        self._journal_commands: list[list[list[str]]] = []
        self._journal_services: list[tuple[str, bool, bool]] = []  # unit, was_active, did_enable
        self._journal_state: list[tuple[str, bool, dict]] = []

    # ------------------------------------------------------------------
    def apply(
        self,
        changesets: list[ChangeSet],
        confirm: Callable[[str], bool] = lambda text: True,
    ) -> DeploymentResult:
        result = DeploymentResult(ok=True, dry_run=self.dry_run)
        if not changesets:
            result.messages.append("нечего применять")
            return result
        blockers = [
            f"{cs.module_id}: {conflict.message}"
            for cs in changesets for conflict in cs.plan.conflicts
            if getattr(conflict, "severity", "") == "critical"
        ]
        if blockers:
            result.ok = False
            result.messages.append("критические конфликты, применение отменено: " + "; ".join(blockers))
            return result
        system = detect_system()
        service_modules = sorted({cs.module_id for cs in changesets if cs.module.service})
        if not self.dry_run and service_modules and not system.initialized_systemd:
            result.ok = False
            result.messages.append(
                "применение отменено до изменений: выбранные компоненты требуют systemd "
                f"({', '.join(service_modules)}); обнаружено: {system.label} "
                "без запущенного systemd"
            )
            return result
        summary = "\n\n".join(cs.summary() for cs in changesets)
        if not self.dry_run and not confirm(summary):
            result.ok = False
            result.messages.append("отменено пользователем")
            return result
        if not self.dry_run and not is_root():
            result.ok = False
            result.messages.append("для применения изменений нужен root (sudo)")
            return result

        self._journal_commands.clear()
        self._journal_services.clear()
        self._journal_state.clear()
        # Один engine может переиспользоваться (например, из TUI). Сбрасываем
        # набор резервных копий и для dry-run, чтобы результат не содержал
        # файлы от предыдущего запуска.
        self.backup.begin()

        try:
            for cs in changesets:
                self._apply_one(cs, result)
        except _TransactionError as exc:
            result.ok = False
            result.messages.append(str(exc))
            if self.auto_rollback and not self.dry_run:
                self._rollback(result)
        except Exception as exc:
            # Ошибка неожиданного типа (например, исключение из prepare_apply
            # или записи журнала) тоже является провалом транзакции.
            log.exception("непредвиденная ошибка применения")
            result.ok = False
            result.messages.append(f"непредвиденная ошибка применения: {type(exc).__name__}: {exc}")
            if self.auto_rollback and not self.dry_run:
                self._rollback(result)
        try:
            if self.backup.backup_set.entries:
                result.backup_dir = str(self.backup.save())
        except Exception as exc:
            log.exception("не удалось сохранить манифест бэкапа")
            result.ok = False
            result.messages.append(f"не удалось сохранить манифест бэкапа: {type(exc).__name__}: {exc}")
            if self.auto_rollback and not self.dry_run and not result.rolled_back:
                self._rollback(result)
        if result.dry_run:
            result.messages.append("DRY-RUN: изменения не вносились")
        return result

    # ------------------------------------------------------------------
    def _apply_one(self, cs: ChangeSet, result: DeploymentResult) -> None:
        module = cs.module
        mid = module.id

        # 1. статическая проверка конфигов
        checks = module.validate_static(cs.files)
        for check in checks:
            step = _check_to_step(mid, "validate", check)
            result.steps.append(step)
            if check.ok is False:
                raise _TransactionError(f"{mid}: проверка конфига провалена: {check.name} ({check.detail})")
        if self.dry_run:
            result.steps.append(Step(mid, "validate", "все проверки", True, "dry-run"))

        # 2. пакеты
        pm = detect_system().package_manager
        missing = [p for p in module.packages_for(pm) if not module._pkg_installed(p)]
        if missing:
            if self.dry_run:
                result.steps.append(Step(mid, "package", " ".join(missing), True, "dry-run: установка пропущена"))
            else:
                ok, detail = self._install_packages(missing)
                result.steps.append(Step(mid, "package", " ".join(missing), ok, detail))
                if not ok:
                    raise _TransactionError(f"{mid}: не удалось установить пакеты: {' '.join(missing)}")

        # 3. prepare_apply: то, что возможно только после установки
        files: list[FileChange] = module.prepare_apply(cs.plan)
        cs.plan.files = files
        if not self.dry_run:
            # Часть валидаторов (nft, nginx, named и др.) не может проверить
            # конфиг до установки пакета. Повторяем проверку после установки.
            for check in module.validate_static(files):
                step = _check_to_step(mid, "validate", check)
                result.steps.append(step)
                if check.ok is False:
                    raise _TransactionError(
                        f"{mid}: проверка конфига после установки пакета провалена: "
                        f"{check.name} ({check.detail})"
                    )

        # 4. запись файлов
        wrote_any = False
        for change in files:
            if self.dry_run:
                result.steps.append(Step(mid, "write", change.path, True, "dry-run"))
                continue
            try:
                changed = self.backup.write(change.path, change.content, change.mode)
                wrote_any = wrote_any or changed
                result.steps.append(Step(mid, "write", change.path, True,
                                         "записан" if changed else "без изменений"))
            except OSError as exc:
                result.steps.append(Step(mid, "write", change.path, False, str(exc)))
                raise _TransactionError(f"{mid}: не удалось записать {change.path}: {exc}") from exc

        # Управляющие команды вроде firewall-cmd недоступны, пока демон не
        # запущен. Запуск фиксируем в журнале до первой команды, чтобы при
        # неудаче вернуть службу в исходное состояние.
        if cs.plan.start_service_before_commands and module.service:
            unit = module.service
            if self.dry_run:
                result.steps.append(Step(mid, "service", unit, True,
                                         "dry-run: запуск перед командами"))
            else:
                active = run(["systemctl", "is-active", unit], timeout=5).returncode == 0
                if not active:
                    out = run(["systemctl", "start", unit], timeout=120)
                    ok = out.returncode == 0
                    result.steps.append(Step(mid, "service", unit, ok,
                                             (out.stdout + out.stderr).strip()[:500] or "запущена"))
                    if not ok:
                        raise _TransactionError(f"{mid}: не удалось запустить службу {unit} перед командами")
                    self._journal_services.append((unit, False, False))

        # 5. команды
        commands_ran = False
        for command in cs.commands:
            commands_ran = True
            if self.dry_run:
                result.steps.append(Step(mid, "command", command.description, True, "dry-run"))
                continue
            out = run(command.argv, timeout=60)
            ok = out.returncode == 0
            result.steps.append(Step(mid, "command", command.description, ok,
                                     (out.stdout + out.stderr).strip()[:500]))
            if ok:
                rollback_group = []
                if command.rollback_argv:
                    rollback_group.append(command.rollback_argv)
                rollback_group.extend(command.rollback_argvs)
                if rollback_group:
                    self._journal_commands.append(rollback_group)
            if not ok:
                raise _TransactionError(f"{mid}: команда провалена: {command.description}")

        # 6. служба
        if module.service:
            unit = module.service
            # План модуля явно описывает нужные действия. Пустое значение
            # оставлено совместимым со старыми модулями: enable + restart.
            service_actions = cs.plan.service_actions or ["enable", "restart"]
            wants_enable = "enable" in service_actions
            wants_restart = "restart" in service_actions and (wrote_any or commands_ran)
            if self.dry_run:
                result.steps.append(Step(mid, "service", unit, True,
                                         f"dry-run: {', '.join(service_actions)}"))
            else:
                was_active = run(["systemctl", "is-active", unit], timeout=5).returncode == 0
                enabled = run(["systemctl", "is-enabled", unit], timeout=5).returncode == 0
                if wants_enable and was_active and enabled and not wants_restart:
                    result.steps.append(Step(mid, "service", unit, True,
                                             "уже активна и включена; действия не нужны"))
                elif wants_enable:
                    out = run(["systemctl", "enable", "--now", unit], timeout=120)
                    if out.returncode != 0:
                        # SysV-службы в части дистрибутивов (ALT) не включаются
                        # через systemctl: запускаем через start и честно
                        # сообщаем, что автозапуск не включён.
                        start = run(["systemctl", "start", unit], timeout=120)
                        # enable --now может успеть включить автозапуск, хотя
                        # запуск службы завершился ошибкой. Учитываем побочный
                        # эффект до дальнейших действий/отката.
                        now_enabled = run(["systemctl", "is-enabled", unit], timeout=5).returncode == 0
                        if start.returncode == 0:
                            self._journal_services.append((unit, was_active, now_enabled and not enabled))
                            if was_active and wants_restart:
                                restarted = run(["systemctl", "restart", unit], timeout=120)
                                if restarted.returncode != 0:
                                    detail = (restarted.stdout + restarted.stderr).strip()[:500]
                                    result.steps.append(Step(mid, "service", unit, False, detail))
                                    raise _TransactionError(
                                        f"{mid}: не удалось перезапустить службу {unit}: {detail}"
                                    )
                            detail = (
                                "запущена; автозапуск включён"
                                if now_enabled
                                else "запущена; автозапуск не включён (SysV)"
                            )
                            result.steps.append(Step(mid, "service", unit, True, detail))
                        else:
                            if now_enabled and not enabled:
                                self._journal_services.append((unit, was_active, True))
                            result.steps.append(Step(mid, "service", unit, False,
                                                     (start.stdout + start.stderr).strip()[:500]))
                            raise _TransactionError(f"{mid}: служба {unit} не запустилась")
                    else:
                        self._journal_services.append((unit, was_active, not enabled))
                        if was_active and wants_restart:
                            restarted = run(["systemctl", "restart", unit], timeout=120)
                            if restarted.returncode != 0:
                                detail = (restarted.stdout + restarted.stderr).strip()[:500]
                                result.steps.append(Step(mid, "service", unit, False, detail))
                                raise _TransactionError(f"{mid}: не удалось перезапустить службу {unit}: {detail}")
                        result.steps.append(Step(mid, "service", unit, True, "active"))
                elif wants_restart:
                    # restart не должен самовольно включать автозапуск.
                    # Если служба была остановлена, start применяет конфиг, а
                    # журнал затем остановит её при откате транзакции.
                    if was_active:
                        self._journal_services.append((unit, True, False))
                        out = run(["systemctl", "restart", unit], timeout=120)
                        action = "restart"
                    else:
                        out = run(["systemctl", "start", unit], timeout=120)
                        action = "start"
                        if out.returncode == 0:
                            self._journal_services.append((unit, False, False))
                    if out.returncode != 0:
                        detail = (out.stdout + out.stderr).strip()[:500]
                        result.steps.append(Step(mid, "service", unit, False, detail))
                        raise _TransactionError(f"{mid}: systemctl {action} {unit} завершился ошибкой")
                    result.steps.append(Step(mid, "service", unit, True, action))
                else:
                    result.steps.append(Step(mid, "service", unit, True, "действия службы не заданы"))

        # 7. проверки после применения
        if not self.dry_run:
            for check in self.validator.module_health(module, cs.plan):
                step = _check_to_step(mid, "health", check)
                result.steps.append(step)
                if check.ok is False:
                    raise _TransactionError(f"{mid}: проверка не пройдена: {check.name} ({check.detail})")

        if self.state is not None and not self.dry_run:
            old = self.state.data["components"].get(mid)
            self._journal_state.append((mid, old is not None, deepcopy(old) if old is not None else {}))
            self.state.mark_configured(
                mid,
                cs.plan.topology_fingerprint,
                [f.path for f in files],
            )

    # ------------------------------------------------------------------
    @staticmethod
    def _install_packages(packages: list[str]) -> tuple[bool, str]:
        """Установка через универсальный слой (apt/dnf/yum/pacman/zypper/apk/...)."""
        from core.packaging import install

        return install(packages)

    # ------------------------------------------------------------------
    def _rollback(self, result: DeploymentResult) -> None:
        log.warning("откат транзакции")
        try:
            errors = self.backup.restore_all()
        except Exception as exc:
            errors = [f"файлы: {type(exc).__name__}: {exc}"]
        for rollback_group in reversed(self._journal_commands):
            for argv in rollback_group:
                try:
                    out = run(argv, timeout=60)
                    if out.returncode != 0:
                        errors.append(f"обратная команда {' '.join(argv)}: {(out.stdout + out.stderr).strip()}")
                except Exception as exc:
                    errors.append(f"обратная команда {' '.join(argv)}: {type(exc).__name__}: {exc}")
        for unit, was_active, needs_disable in reversed(self._journal_services):
            try:
                if was_active:
                    out = run(["systemctl", "restart", unit], timeout=120)
                    action = "restart"
                else:
                    out = run(["systemctl", "stop", unit], timeout=120)
                    action = "stop"
                if out.returncode != 0:
                    errors.append(
                        f"systemctl {action} {unit}: {(out.stdout + out.stderr).strip()[:200]}"
                    )
                if needs_disable:
                    out = run(["systemctl", "disable", unit], timeout=60)
                    if out.returncode != 0:
                        errors.append(
                            f"systemctl disable {unit}: {(out.stdout + out.stderr).strip()[:200]}"
                        )
            except Exception as exc:
                errors.append(f"systemctl {unit}: {type(exc).__name__}: {exc}")
        if self.state is not None and self._journal_state:
            try:
                components = self.state.data.setdefault("components", {})
                for module_id, existed, previous in reversed(self._journal_state):
                    if existed:
                        components[module_id] = previous
                    else:
                        components.pop(module_id, None)
                self.state.save()
            except Exception as exc:
                errors.append(f"состояние: {type(exc).__name__}: {exc}")
        result.rolled_back = True
        result.steps.append(Step("system", "rollback", "все изменения", not errors,
                                 "; ".join(errors)[:800] if errors else "откат выполнен"))
        if errors:
            result.messages.append("ОТКАТ С ОШИБКАМИ: " + "; ".join(errors))


class _TransactionError(Exception):
    """Внутренний сигнал о провале шага транзакции."""
