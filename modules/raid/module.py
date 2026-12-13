"""RAID (mdadm): создание массива из выбранных дисков.

ОПАСНО: создание RAID уничтожает данные на дисках.
Поэтому:
  * диски НЕ угадываются из «свободных» автоматически: их задают явно
    --set raid:disks=/dev/sdb,/dev/sdc [--set raid:level=1];
  * без --set план только показывает свободные диски и точную команду;
  * DeploymentEngine спрашивает подтверждение, на дисках делается zero-superblock
    только при создании.

Проверка результата: /proc/mdstat и mdadm --detail.
"""
from __future__ import annotations

from pathlib import Path

from core.system import run
from modules.base import BaseModule, CheckResult, CommandAction, ModulePlan
from core.topology import Conflict

MD_DEV = "/dev/md0"


def free_disks() -> list[str]:
    """Диски без разделов и точек монтирования (кандидаты для RAID/LVM)."""
    import json

    out = run(["lsblk", "-J", "-o", "NAME,TYPE,SIZE,FSTYPE,PTTYPE,MOUNTPOINTS"], timeout=10)
    if out.returncode != 0:
        return []
    try:
        data = json.loads(out.stdout or "{}")
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict) or not isinstance(data.get("blockdevices"), list):
        return []
    occupied: set[str] = set()

    def mounted(device: dict) -> bool:
        mountpoint = device.get("mountpoint")
        if isinstance(mountpoint, str) and mountpoint.strip():
            return True
        mountpoints = device.get("mountpoints")
        if isinstance(mountpoints, str):
            return bool(mountpoints.strip())
        if isinstance(mountpoints, list):
            return any(isinstance(item, str) and item.strip() for item in mountpoints)
        return False

    def walk(device: dict, root: str) -> None:
        # Занятым считается не только смонтированный диск: раздел, LVM-PV,
        # crypt или член другого массива означает, что данные там уже есть.
        # Раньше проверялся только mountpoint, и диск с разделами без
        # смонтированных ФС показывался как «свободный».
        if (mounted(device) or device.get("fstype")
                or device.get("pttype") or device.get("type") in ("part", "lvm", "crypt", "raid")):
            occupied.add(root)
        for child in device.get("children") or []:
            walk(child, root)

    result = []
    for disk in data.get("blockdevices", []):
        if not isinstance(disk, dict):
            continue
        if (disk.get("type") != "disk" or mounted(disk)
                or disk.get("fstype") or disk.get("pttype")):
            continue
        root = disk.get("name", "")
        if not isinstance(root, str) or not root:
            continue
        before = set(occupied)
        for child in disk.get("children") or []:
            walk(child, root)
        if occupied == before:
            result.append(f"/dev/{root}")
    return result


def safe_disks(plan: ModulePlan, disks: list[str]) -> list[str]:
    """Оставить только диски из списка свободных, остальные — предупредить.

    Пути из --set раньше уходили в `mdadm --create`/`pvcreate` без проверки:
    опечатка или /dev/sda вместо /dev/sdb уничтожала системный диск.
    Белый список — free_disks(), который не показывает диски с разделами и ФС.
    """
    if run(["lsblk", "--version"], timeout=5).returncode != 0:
        # Без lsblk нельзя безопасно отличить пустой диск от диска с данными.
        plan.warnings.append(
            "lsblk недоступен: занятость дисков не проверена"
        )
        return []
    allowed = set(free_disks())
    safe = [disk for disk in disks if disk in allowed]
    rejected = [disk for disk in disks if disk not in allowed]
    if rejected:
        plan.warnings.append(
            "Отброшены диски, которые не свободны (есть разделы, ФС или это "
            "системный диск): " + ", ".join(rejected)
        )
    return safe


class RaidModule(BaseModule):
    id = "raid"
    title = "RAID (mdadm)"
    description = "Программный RAID-массив"
    packages = {"dnf": ["mdadm"], "apt": ["mdadm"], "default": ["mdadm"]}
    provides = ["storage"]
    ports: list[tuple[int, str]] = []
    topology_keys = []

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        disks = free_disks()
        plan.settings["free_disks"] = disks
        plan.warnings.append("Создание RAID уничтожает данные на дисках! Только осознанно и с подтверждением")
        if len(disks) < 2:
            plan.warnings.append(f"Свободных дисков меньше двух ({len(disks)}): RAID не создать")
        plan.notes.append("Свободные диски: " + (", ".join(disks) or "нет"))
        plan.settings.setdefault("mountpoint", "/raid")
        plan.settings.setdefault("fs", "ext4")
        plan.notes.append(f"Устройство массива: {MD_DEV}")
        plan.notes.append("Без параметров ничего не выполняется: --set raid:disks=/dev/sdb,/dev/sdc [raid:level=1]")
        plan.commands = self._commands(plan)
        return plan

    def _commands(self, plan: ModulePlan) -> list[CommandAction]:
        raw = plan.settings.get("disks", "")
        disks = [d.strip() for d in str(raw).split(",") if d.strip()]
        if not disks:
            return []
        disks = safe_disks(plan, disks)
        if len(set(disks)) != len(disks):
            plan.warnings.append("диски для RAID указаны повторно: повторяющиеся пути удалены")
            disks = list(dict.fromkeys(disks))
        if len(disks) < 2:
            plan.warnings.append(
                f"Свободных дисков из параметра меньше двух ({len(disks)}): RAID не создать"
            )
            plan.conflicts.append(Conflict(
                "unsafe-storage", "critical",
                "Для запрошенного RAID нужно минимум два проверенных свободных диска",
            ))
            return []
        level = plan.settings.get("level", "1")
        # _coerce в CLI превращает строку "1" в True — нормализуем обратно
        if isinstance(level, bool):
            level = "1" if level else "0"
        level = str(level)
        if level not in ("0", "1", "4", "5", "6", "10"):
            plan.warnings.append(
                f"Недопустимый уровень RAID: {level!r} (ожидается 0, 1, 4, 5, 6 или 10)"
            )
            plan.conflicts.append(Conflict(
                "invalid-raid-level", "critical",
                f"Недопустимый уровень RAID: {level!r}",
            ))
            return []
        commands = [CommandAction(
            f"создать RAID{level} из {', '.join(disks)}",
            ["mdadm", "--create", "--run", MD_DEV, "--level", level,
             "--raid-devices", str(len(disks)), *disks],
            rollback_argv=["mdadm", "--stop", MD_DEV],
        )]
        mountpoint = str(plan.settings.get("mountpoint") or "").strip()
        fs = str(plan.settings.get("fs") or "ext4")
        if mountpoint:
            # blkid: код 0 = ФС уже есть, значит форматирование пропускается
            commands.append(CommandAction(
                f"создать ФС {fs} на {MD_DEV}", [f"mkfs.{fs}", "-F", MD_DEV],
                check_argv=["blkid", MD_DEV],
            ))
            commands.append(CommandAction(
                f"смонтировать {MD_DEV} в {mountpoint}", ["mount", MD_DEV, mountpoint],
                check_argv=["mountpoint", "-q", mountpoint],
                rollback_argv=["umount", mountpoint],
            ))
        return commands

    def render(self, plan: ModulePlan) -> list:
        """Строка fstab для автоматического монтирования массива."""
        mountpoint = str(plan.settings.get("mountpoint") or "").strip()
        fs = str(plan.settings.get("fs") or "ext4")
        if not mountpoint or not plan.commands:
            return []
        from modules.base import FileChange, read_text

        current = read_text("/etc/fstab")
        if any(line.split()[:2] == [MD_DEV, mountpoint] for line in current.splitlines() if line.strip()):
            return []
        content = current.rstrip("\n") + f"\n{MD_DEV} {mountpoint} {fs} defaults 0 0\n"
        return [FileChange(path="/etc/fstab", content=content,
                           reason=f"автомонтирование {MD_DEV} в {mountpoint}")]

    def reconfigure(self, plan: ModulePlan) -> list:
        plan.commands[:] = self._commands(plan)
        files = self.render(plan)
        plan.files = files
        return files

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        mdstat = Path("/proc/mdstat")
        text = mdstat.read_text(encoding="utf-8", errors="replace") if mdstat.exists() else ""
        arrays = [line for line in text.splitlines() if line.startswith("md")]
        configured = bool(plan and plan.commands)
        if not arrays and not configured:
            # RAID не настраивали и массивов нет: это не провал, проверять нечего
            return [CheckResult("/proc/mdstat: массив", None, "массивов нет (RAID не настроен)")]
        results = [CheckResult("/proc/mdstat: массив", bool(arrays),
                               arrays[0] if arrays else "нет массивов")]
        mountpoint = str(plan.settings.get("mountpoint") or "") if plan else ""
        if mountpoint:
            mp = self.run(["mountpoint", "-q", mountpoint], timeout=5)
            results.append(CheckResult(f"точка монтирования {mountpoint}", mp.returncode == 0,
                                       "смонтировано" if mp.returncode == 0 else "не смонтировано"))
        if self.tool("mdadm") and arrays:
            out = self.run(["mdadm", "--detail", MD_DEV])
            results.append(CheckResult(f"mdadm --detail {MD_DEV}", out.returncode == 0,
                                       (out.stdout or out.stderr).strip().splitlines()[0] if (out.stdout or out.stderr) else ""))
        return results
