"""Резервные копии и атомарная запись файлов.

Перед любой правкой конфига ULIM делает копию в
/var/backups/ulim/<метка>/<полный путь> и пишет манифест с sha256.
Откат восстанавливает файлы из этой же копии; удалённые файлы (которых
до изменения не было) при откате тоже удаляются.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import tempfile
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path

log = logging.getLogger("ulim.backup")


@dataclass
class BackupEntry:
    """Один сохранённый файл."""

    original: str
    backup: str
    sha256: str
    existed: bool
    mode: int | None = None


@dataclass
class BackupSet:
    """Набор копий одного запуска (одна транзакция)."""

    directory: Path
    entries: list[BackupEntry] = field(default_factory=list)

    def manifest_path(self) -> Path:
        return self.directory / "manifest.json"

    def save_manifest(self) -> None:
        data = {
            "created": datetime.now().isoformat(timespec="seconds"),
            "entries": [asdict(e) for e in self.entries],
        }
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.directory, 0o700)
        fd, tmp = tempfile.mkstemp(prefix=".manifest.", dir=str(self.directory))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                os.fchmod(fh.fileno(), 0o600)
                fh.write(json.dumps(data, ensure_ascii=False, indent=2))
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.manifest_path())
            dir_fd = os.open(self.directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    @classmethod
    def load(cls, directory: Path) -> "BackupSet":
        data = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
        entries = [BackupEntry(**e) for e in data.get("entries", [])]
        return cls(directory=directory, entries=entries)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


class BackupManager:
    """Копии перед изменениями + атомарная запись + восстановление."""

    def __init__(self, root: Path | None = None, stamp: str | None = None):
        self.root = root or Path(os.environ.get("ULIM_BACKUP_DIR", "/var/backups/ulim"))
        self.stamp = stamp or datetime.now().strftime("%Y%m%d-%H%M%S")
        self.backup_set = BackupSet(directory=self.root / self.stamp)

    def begin(self) -> None:
        """Начать отдельную транзакцию, сохранив предыдущие резервные копии."""
        if self.backup_set.entries or self.backup_set.directory.exists():
            self.stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f") + "-" + uuid.uuid4().hex[:6]
            self.backup_set = BackupSet(directory=self.root / self.stamp)

    def _copy_target(self, src: Path) -> Path:
        """Путь копии внутри каталога бэкапа.

        Linux: /etc/nginx/nginx.conf → <stamp>/etc/nginx/nginx.conf.
        Относительный путь или путь с диском (Windows) нельзя подставлять как
        есть: `directory / str(src)` для абсолютного пути даёт сам оригинал
        (копия в тот же файл), а «..» выводит за каталог бэкапа. Поэтому диск
        отбрасываем, разделители приводим к «/», а «..» удаляем.
        """
        _drive, rest = os.path.splitdrive(str(src))
        rest = rest.replace("\\", "/").lstrip("/")
        parts = [part for part in rest.split("/") if part not in ("", ".", "..")]
        if not parts:
            parts = ["файл"]
        # Отдельный каталог на каждую запись важен: если один файл меняют
        # несколько модулей в одной транзакции, промежуточный бэкап не должен
        # затереть исходное содержимое.
        index = len(self.backup_set.entries) + 1
        return self.backup_set.directory / f"entry-{index:04d}" / Path(*parts)

    # -- копирование -------------------------------------------------
    def backup(self, path: str | Path) -> BackupEntry:
        """Сохранить файл (или факт его отсутствия) до изменения."""
        # Атомарная замена пути-симлинка меняет саму ссылку, а не файл,
        # на который она указывает. Канонизируем цель до создания бэкапа.
        src = Path(path).resolve(strict=False)
        self.backup_set.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.backup_set.directory, 0o700)
        existed = src.exists()
        if existed and not (src.is_file() or src.is_dir()):
            raise OSError(f"неподдерживаемый тип файла для бэкапа: {src}")
        entry = BackupEntry(
            original=str(src),
            backup="",
            sha256=sha256_file(src) if existed and src.is_file() else "",
            existed=existed,
            mode=(src.stat().st_mode & 0o7777) if existed else None,
        )
        if existed:
            dest = self._copy_target(src)
            dest.parent.mkdir(parents=True, exist_ok=True)
            if src.is_dir():
                shutil.copytree(src, dest, dirs_exist_ok=True)
            else:
                shutil.copy2(src, dest)
            entry.backup = str(dest)
            log.info("бэкап: %s → %s", src, dest)
        else:
            log.info("файла ещё нет (запомнено для отката): %s", src)
        self.backup_set.entries.append(entry)
        # Манифест фиксируется до того, как write() начнёт менять оригинал.
        self.backup_set.save_manifest()
        return entry

    # -- запись ------------------------------------------------------
    def write(self, path: str | Path, content: str, mode: int = 0o644) -> bool:
        """Записать файл атомарно (с копией). False, если содержимое то же."""
        dest = Path(path).resolve(strict=False)
        if dest.is_file():
            old = dest.read_text(encoding="utf-8", errors="replace")
            if old == content:
                log.info("без изменений: %s", dest)
                return False
        self.backup(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=f".{dest.name}.", dir=str(dest.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, mode)
            os.replace(tmp, dest)
            dir_fd = os.open(dest.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        log.info("записано: %s (%04o)", dest, mode)
        return True

    # -- откат -------------------------------------------------------
    def restore_all(self) -> list[str]:
        """Вернуть все файлы набора к исходному состоянию. Возвращает ошибки."""
        errors: list[str] = []
        for entry in reversed(self.backup_set.entries):
            try:
                if not entry.existed:
                    Path(entry.original).unlink(missing_ok=True)
                    continue
                src = Path(entry.backup)
                dest = Path(entry.original)
                dest.parent.mkdir(parents=True, exist_ok=True)
                if src.is_dir():
                    # backup() складывает каталоги через copytree, поэтому откат
                    # должен быть симметричным: copy2 на каталоге падает.
                    # Каталог возвращаем точно: copytree поверх не удаляет
                    # файлы, созданные после бэкапа, а откат обязан вернуть
                    # исходное состояние.
                    if dest.exists():
                        shutil.rmtree(dest)
                    shutil.copytree(src, dest)
                else:
                    shutil.copy2(src, dest)
                if entry.mode is not None:
                    os.chmod(dest, entry.mode)
            except OSError as exc:  # откат не должен падать на полпути
                errors.append(f"{entry.original}: {exc}")
                log.error("откат %s: %s", entry.original, exc)
        return errors

    def save(self) -> Path:
        self.backup_set.save_manifest()
        return self.backup_set.directory
