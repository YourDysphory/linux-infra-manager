"""Пользовательская топология сети: переопределение адресов интерфейсов.

Заданная сеть хранится в `conf/network.json` (или в файле из
`ULIM_NETWORK_FILE`) и накладывается на снимок системы ДО построения
топологии: все модули (dnsmasq, nginx, nat, bind, wireguard...) видят уже
заданную сеть, а не только реально настроенную.

Формат файла: {"enp0s8": "192.168.100.1/24", "enp0s9": "172.16.1.2/28"}
"""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path

OVERRIDE_ENV = "ULIM_NETWORK_FILE"


def override_path(root: Path | None = None) -> Path:
    """Путь к файлу заданной сети (env важнее каталога проекта)."""
    env = os.environ.get(OVERRIDE_ENV)
    if env:
        return Path(env)
    base = Path(root) if root else Path(__file__).resolve().parent.parent
    return base / "conf" / "network.json"


def normalize_cidr(text: str) -> str:
    """Проверить IPv4-адрес с маской. ValueError, если запись неверна."""
    raw = str(text).strip()
    if "/" not in raw:
        raise ValueError(f"неверный адрес {text!r}: нужна маска, например 192.168.100.1/24")
    try:
        iface = ipaddress.ip_interface(raw)
    except ValueError as exc:
        raise ValueError(f"неверный адрес {text!r}: нужен вид 192.168.100.1/24") from exc
    if iface.version != 4:
        raise ValueError(f"{text!r}: поддерживается только IPv4")
    return str(iface)


def load_overrides(path: Path) -> dict[str, str]:
    """Прочитать заданную сеть; битые записи пропускаются."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    result: dict[str, str] = {}
    for iface, value in data.items():
        try:
            result[str(iface)] = normalize_cidr(str(value))
        except ValueError:
            continue
    return result


def save_overrides(path: Path, overrides: dict[str, str]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(overrides, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def apply_overrides(snapshot, overrides: dict[str, str]) -> list[str]:
    """Наложить заданную сеть на снимок. Возвращает применённые записи.

    IPv4-адреса интерфейса заменяются заданным; IPv6 и остальные сведения
    (маршруты, соседи) не трогаются. Неизвестный интерфейс пропускается.
    """
    from core.network_discovery import IpAddr

    applied: list[str] = []
    for iface_name, cidr in overrides.items():
        iface = snapshot.interfaces.get(iface_name)
        if iface is None:
            continue
        try:
            new = ipaddress.ip_interface(cidr)
        except ValueError:
            continue
        kept = [item for item in iface.ips if item.family != 4]
        kept.insert(0, IpAddr(address=str(new.ip), prefix=new.network.prefixlen,
                              family=4, dynamic=False))
        iface.ips = kept
        applied.append(f"{iface_name}={cidr}")
    return applied
