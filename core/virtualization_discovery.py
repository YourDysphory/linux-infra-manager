"""Обнаружение локальных гостей VirtualBox и libvirt/virsh."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from core.system import run, which


@dataclass(frozen=True)
class LocalVM:
    provider: str
    name: str
    vm_id: str = ""
    state: str = "unknown"
    addresses: tuple[str, ...] = ()
    guest_os: str = ""


@dataclass
class VirtualizationResult:
    vms: list[LocalVM] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


_KV = re.compile(r'^([A-Za-z0-9_/.]+)="(.*)"$')


def _machine_readable(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in text.splitlines():
        match = _KV.match(line.strip())
        if match:
            value = match.group(2).replace('\\"', '"').replace('\\\\', '\\')
            result[match.group(1)] = value
    return result


def _guest_addresses(values: dict[str, str]) -> tuple[str, ...]:
    found = set()
    for key, value in values.items():
        if key.endswith("/V4/IP"):
            try:
                found.add(str(ipaddress.ip_address(value)))
            except ValueError:
                continue
    return tuple(sorted(found, key=lambda item: ipaddress.ip_address(item)))


def _virtualbox(result: VirtualizationResult) -> None:
    out = run(["VBoxManage", "list", "vms"], timeout=15)
    if out.returncode != 0:
        detail = (out.stderr or out.stdout).strip()[-200:]
        result.warnings.append(f"VirtualBox: {detail or 'не удалось получить список ВМ'}")
        return
    result.sources.append("VirtualBox")
    listed = []
    for line in out.stdout.splitlines():
        match = re.match(r'^"(.*)"\s+\{([^}]+)\}\s*$', line.strip())
        if match:
            listed.append((match.group(2), match.group(1).replace('\\"', '"')))
    for vm_id, listed_name in listed:
        info = run(["VBoxManage", "showvminfo", vm_id, "--machinereadable"], timeout=10)
        values = _machine_readable(info.stdout) if info.returncode == 0 else {}
        name = values.get("name") or listed_name or vm_id
        state = values.get("VMState", "unknown").lower()
        result.vms.append(LocalVM(
            provider="VirtualBox",
            name=name,
            vm_id=vm_id,
            state=state,
            addresses=_guest_addresses(values) if state == "running" else (),
            # ostype — только выбранный при создании VM шаблон. Считаем ОС
            # обнаруженной, только если её сообщает Guest Additions.
            guest_os=(values.get("GuestInfo/OS/Product", "")
                      or values.get("GuestInfo/OS/Release", "")),
        ))


def _libvirt_addresses(name: str) -> tuple[str, ...]:
    found = set()
    for source in ("lease", "agent"):
        out = run(["virsh", "domifaddr", name, "--source", source], timeout=8)
        if out.returncode != 0:
            continue
        for token in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b", out.stdout):
            try:
                found.add(str(ipaddress.ip_interface(token).ip))
            except ValueError:
                continue
    return tuple(sorted(found, key=lambda item: ipaddress.ip_address(item)))


def _libvirt(result: VirtualizationResult) -> None:
    out = run(["virsh", "list", "--all", "--name"], timeout=15)
    if out.returncode != 0:
        detail = (out.stderr or out.stdout).strip()[-200:]
        result.warnings.append(f"libvirt: {detail or 'не удалось получить список доменов'}")
        return
    result.sources.append("libvirt")
    for name in (line.strip() for line in out.stdout.splitlines()):
        if not name:
            continue
        state_out = run(["virsh", "domstate", name], timeout=8)
        state = state_out.stdout.strip().lower() if state_out.returncode == 0 else "unknown"
        result.vms.append(LocalVM(
            provider="libvirt",
            name=name,
            vm_id=name,
            state=state,
            addresses=_libvirt_addresses(name) if state == "running" else (),
        ))


def discover_local_virtual_machines() -> VirtualizationResult:
    """Найти машины в локальных API гипервизоров, если CLI доступен."""
    result = VirtualizationResult()
    if which("VBoxManage"):
        _virtualbox(result)
    if which("virsh"):
        _libvirt(result)
    result.vms.sort(key=lambda vm: (vm.provider, vm.name.lower()))
    return result
