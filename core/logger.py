"""Логирование ULIM.

Лог пишется в /var/log/ulim (или ULIM_LOG_DIR), если есть права; иначе
только на экран. Секреты в лог не попадают: команды логируются как есть,
но модули не должны передавать пароли в аргументах.
"""
from __future__ import annotations

import logging
import os
import sys
from datetime import datetime
from pathlib import Path

DEFAULT_LOG_DIR = Path(os.environ.get("ULIM_LOG_DIR", "/var/log/ulim"))

LOG_FORMAT = "%(asctime)s %(levelname)-7s %(name)s: %(message)s"
LOG_DATEFMT = "%Y-%m-%d %H:%M:%S"


def setup_logging(
    *,
    verbose: bool = False,
    log_dir: Path | None = None,
    console: bool = True,
) -> Path | None:
    """Настроить корневой логгер; вернуть путь к файлу лога (или None).

    Повторный вызов не дублирует обработчики.
    """
    logger = logging.getLogger("ulim")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    if logger.handlers:
        return getattr(logger, "log_file", None)

    level = logging.DEBUG if verbose else logging.INFO
    formatter = logging.Formatter(LOG_FORMAT, LOG_DATEFMT)

    if console:
        handler = logging.StreamHandler(sys.stderr)
        handler.setLevel(level)
        handler.setFormatter(formatter)
        logger.addHandler(handler)

    log_file: Path | None = None
    directory = log_dir or DEFAULT_LOG_DIR
    try:
        directory.mkdir(parents=True, exist_ok=True)
        log_file = directory / f"{datetime.now():%Y%m%d-%H%M%S}-ulim.log"
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    except OSError:
        log_file = None

    logger.log_file = log_file  # type: ignore[attr-defined]
    return log_file


def tail_log(path: Path, lines: int = 30) -> list[str]:
    """Последние строки лога (для экрана «Логи и диагностика»)."""
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:]
    except OSError:
        return []
