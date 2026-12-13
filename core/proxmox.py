"""Обнаружение виртуальных машин Proxmox через локальный CLI или API."""
from __future__ import annotations

import configparser
import json
import logging
import os
import ssl
from dataclasses import dataclass
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from core.inventory import Node
from core.system import run, which

log = logging.getLogger("ulim.proxmox")
DEFAULT_CONFIG = Path(os.environ.get("ULIM_PROXMOX_CONFIG", Path(__file__).resolve().parent.parent / "conf" / "proxmox.conf"))


@dataclass(frozen=True)
class ProxmoxVM:
    vmid: int
    name: str
    node: str
    kind: str  # qemu|lxc
    status: str
    cpu_usage: float | None = None
    max_cpu: int | None = None
    memory: int | None = None
    max_memory: int | None = None
    disk: int | None = None
    max_disk: int | None = None


@dataclass(frozen=True)
class ProxmoxResult:
    source: str
    vms: tuple[ProxmoxVM, ...] = ()
    error: str = ""

    @property
    def available(self) -> bool:
        return not self.error and bool(self.source)


def match_ssh_node(vm: ProxmoxVM, nodes: list[Node]) -> Node | None:
    """Найти единственную SSH-запись по точному имени гостя или VMID."""
    matches = [node for node in nodes if node.name in (vm.name, str(vm.vmid))]
    return matches[0] if len(matches) == 1 else None


def parse_resources(payload: object) -> tuple[ProxmoxVM, ...]:
    """Преобразовать cluster/resources, не подменяя отсутствующие данные."""
    if not isinstance(payload, list):
        raise ValueError("ответ Proxmox должен быть списком ресурсов")
    result = []
    for item in payload:
        if not isinstance(item, dict) or item.get("type") not in ("qemu", "lxc"):
            continue
        try:
            vmid = int(item["vmid"])
        except (KeyError, TypeError, ValueError):
            continue
        result.append(ProxmoxVM(
            vmid=vmid,
            name=str(item.get("name") or f"VM-{vmid}"),
            node=str(item.get("node") or "unknown"),
            kind=str(item["type"]),
            status=str(item.get("status") or "unknown"),
            cpu_usage=_number(item.get("cpu")),
            max_cpu=_integer(item.get("maxcpu")),
            memory=_integer(item.get("mem")),
            max_memory=_integer(item.get("maxmem")),
            disk=_integer(item.get("disk")),
            max_disk=_integer(item.get("maxdisk")),
        ))
    return tuple(sorted(result, key=lambda vm: (vm.node, vm.vmid)))


def _number(value):
    try:
        return float(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _integer(value):
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def discover_proxmox(config_path: str | Path | None = None, timeout: float = 15) -> ProxmoxResult:
    """Обнаружить guests локально либо через настроенный HTTPS API.

    Для удалённого API задайте [proxmox] url, token_id и token_secret в
    conf/proxmox.conf. Проверка TLS включена; секреты не логируются.
    """
    # Символ % в API-токене иначе трактуется ConfigParser как интерполяция.
    config = configparser.ConfigParser(interpolation=None)
    path = Path(config_path) if config_path is not None else DEFAULT_CONFIG
    try:
        config.read(path, encoding="utf-8")
    except (OSError, configparser.Error) as exc:
        return ProxmoxResult("", error=f"не удалось прочитать {path}: {exc}")

    section = config["proxmox"] if config.has_section("proxmox") else {}
    if path.exists() and section.get("token_secret", "").strip():
        try:
            if path.stat().st_mode & 0o077:
                return ProxmoxResult("API Proxmox", error=(
                    f"права {path.stat().st_mode & 0o777:o} у файла с токеном; "
                    f"выполните chmod 600 {path}"
                ))
        except OSError as exc:
            return ProxmoxResult("API Proxmox", error=f"не удалось проверить права {path}: {exc}")
    url = os.environ.get("ULIM_PROXMOX_URL", section.get("url", "")).strip().rstrip("/")
    token_id = os.environ.get("ULIM_PROXMOX_TOKEN_ID", section.get("token_id", "")).strip()
    token_secret = os.environ.get("ULIM_PROXMOX_TOKEN_SECRET", section.get("token_secret", "")).strip()
    if url:
        if not (url.startswith("https://") and token_id and token_secret):
            return ProxmoxResult("API Proxmox", error="для API нужны HTTPS URL, token_id и token_secret")
        return _discover_api(url, token_id, token_secret,
                            section.get("ca_file", "").strip(), timeout)

    if Path("/etc/pve").is_dir() and which("pvesh"):
        out = run(["pvesh", "get", "/cluster/resources", "--type", "vm",
                   "--output-format", "json"], timeout=timeout)
        if out.returncode != 0:
            detail = (out.stderr or out.stdout).strip()[:300]
            return ProxmoxResult("локальный Proxmox", error=detail or "pvesh завершился с ошибкой")
        try:
            return ProxmoxResult("локальный Proxmox", parse_resources(json.loads(out.stdout)))
        except (json.JSONDecodeError, ValueError) as exc:
            return ProxmoxResult("локальный Proxmox", error=f"не удалось разобрать pvesh: {exc}")
    return ProxmoxResult("", error=(
        "Proxmox не обнаружен локально. Для удалённого узла настройте conf/proxmox.conf "
        "по образцу conf/proxmox.example. Обычное сканирование сети не раскрывает список ВМ."
    ))


def _discover_api(url: str, token_id: str, token_secret: str, ca_file: str,
                  timeout: float) -> ProxmoxResult:
    endpoint = url + "/api2/json/cluster/resources?" + urlencode({"type": "vm"})
    request = Request(endpoint, headers={
        "Authorization": f"PVEAPIToken={token_id}={token_secret}",
        "Accept": "application/json",
    })
    try:
        context = ssl.create_default_context(cafile=ca_file or None)
        with urlopen(request, timeout=timeout, context=context) as response:
            payload = json.loads(response.read().decode("utf-8"))
        if not isinstance(payload, dict) or "data" not in payload:
            raise ValueError("в ответе API отсутствует поле data")
        return ProxmoxResult("API Proxmox", parse_resources(payload["data"]))
    except HTTPError as exc:
        try:
            return ProxmoxResult("API Proxmox", error=f"HTTP {exc.code}: проверьте URL и права токена")
        finally:
            exc.close()
    except (URLError, OSError, TimeoutError, json.JSONDecodeError, ValueError) as exc:
        log.warning("ошибка обращения к API Proxmox: %s", type(exc).__name__)
        return ProxmoxResult("API Proxmox", error=f"ошибка API: {type(exc).__name__}: {exc}")


def format_bytes(value: int | None) -> str:
    if value is None:
        return "неизвестно"
    units = ("Б", "КиБ", "МиБ", "ГиБ", "ТиБ")
    amount = float(value)
    for unit in units:
        if amount < 1024 or unit == units[-1]:
            return f"{amount:.0f} {unit}" if unit == "Б" else f"{amount:.1f} {unit}"
        amount /= 1024
    return str(value)
