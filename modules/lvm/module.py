"""LVM: группа томов и логический том.

ОПАСНО: pvcreate/vgcreate/lvcreate меняют разметку дисков.
Параметры задаются явно:
    --set lvm:pv=/dev/sdb --set lvm:vg=data --set lvm:lv=files --set lvm:size=5G
Без них план только показывает свободные диски и команды.

Обратные команды удаляют ТОЛЬКО созданное этим планом (lvremove/vgremove/
pvremove) и выполняются лишь при откате транзакции.
"""
from __future__ import annotations

import re

from core.topology import Conflict
from modules.base import BaseModule, CheckResult, CommandAction, ModulePlan
from modules.raid.module import free_disks, safe_disks

# имя VG/LV: буквы, цифры и +_.- ; первый символ не «-», иначе аргумент
# превратился бы в опцию (например --set lvm:vg=--force)
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+_.-]{0,126}$")


class LvmModule(BaseModule):
    id = "lvm"
    title = "LVM"
    description = "Группы томов и логические тома"
    packages = {"dnf": ["lvm2"], "apt": ["lvm2"], "default": ["lvm2"]}
    provides = ["storage"]
    ports: list[tuple[int, str]] = []
    topology_keys = []

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        disks = free_disks()
        plan.settings["free_disks"] = disks
        plan.warnings.append("LVM меняет разметку дисков: только осознанно и с подтверждением")
        plan.notes.append("Свободные диски: " + (", ".join(disks) or "нет"))
        plan.notes.append("Без параметров ничего не выполняется: --set lvm:pv=... lvm:vg=... lvm:lv=... [lvm:size=5G]")
        plan.commands = self._commands(plan)
        return plan

    def _commands(self, plan: ModulePlan) -> list[CommandAction]:
        pv = str(plan.settings.get("pv", "") or "")
        vg = str(plan.settings.get("vg", "") or "")
        lv = str(plan.settings.get("lv", "") or "")
        size = str(plan.settings.get("size", "1G") or "1G")
        if not (pv and vg and lv):
            if any((pv, vg, lv)):
                plan.warnings.append("LVM не настроен: нужны pv, vg и lv")
                plan.conflicts.append(Conflict(
                    "incomplete-lvm", "critical",
                    "Для создания LVM нужно задать pv, vg и lv",
                ))
            return []
        # диск из --set должен быть в списке свободных: иначе pvcreate стирает
        # подписи ФС/разделы системного диска
        safe = safe_disks(plan, [pv])
        if not safe:
            plan.warnings.append(f"pvcreate не выполняется: {pv} не свободен")
            plan.conflicts.append(Conflict(
                "unsafe-storage", "critical",
                f"LVM PV {pv} не прошёл проверку свободного диска",
            ))
            return []
        pv = safe[0]
        for name, value in (("vg", vg), ("lv", lv)):
            if not NAME_RE.match(value):
                plan.warnings.append(f"недопустимое имя {name}: {value!r}")
                plan.conflicts.append(Conflict(
                    "invalid-lvm-name", "critical",
                    f"Недопустимое имя LVM {name}: {value!r}",
                ))
                return []
        if not re.match(r"^[0-9]+(\.[0-9]+)?[KMGTPkmgtp%]?$", size):
            plan.warnings.append(f"недопустимый размер LV: {size!r}")
            plan.conflicts.append(Conflict(
                "invalid-lvm-size", "critical",
                f"Недопустимый размер логического тома: {size!r}",
            ))
            return []
        return [
            CommandAction(f"pvcreate {pv}", ["pvcreate", pv],
                          rollback_argv=["pvremove", "-ff", "-y", pv]),
            CommandAction(f"vgcreate {vg} {pv}", ["vgcreate", vg, pv],
                          rollback_argv=["vgremove", "-f", vg]),
            CommandAction(f"lvcreate {lv} в {vg}", ["lvcreate", "-n", lv, "-L", size, vg],
                          rollback_argv=["lvremove", "-f", f"{vg}/{lv}"]),
        ]

    def render(self, plan: ModulePlan) -> list:
        return []  # изменения выполняются командами

    def reconfigure(self, plan: ModulePlan) -> list:
        plan.commands = self._commands(plan)
        return []

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        results = []
        vg = (plan.settings.get("vg") if plan else "") or ""
        lv = (plan.settings.get("lv") if plan else "") or ""
        if self.tool("vgs"):
            out = self.run(["vgs", "--noheadings", "-o", "vg_name"])
            names = {line.split()[0] for line in out.stdout.splitlines() if line.split()}
            results.append(CheckResult("группа томов", (not vg) or vg in names,
                                       f"{vg}: {'есть' if vg in names else 'нет'}" if vg else "не задана"))
        if self.tool("lvs") and lv:
            out = self.run(["lvs", "--noheadings", "-o", "lv_name"])
            names = {line.split()[0] for line in out.stdout.splitlines() if line.split()}
            results.append(CheckResult("логический том", lv in names, f"{lv}: {'есть' if lv in names else 'нет'}"))
        return results
