"""NFS-клиент: монтирование каталога NFS через systemd mount unit.

Сервер не угадывается: если он не задан, план предупреждает и ничего не пишет.
Указать: --set nfs-client:server=<ip> [--set nfs-client:remote_path=...]
        [--set nfs-client:mountpoint=/mnt/nfs]
"""
from __future__ import annotations

from modules.base import BaseModule, CheckResult, CommandAction, FileChange, ModulePlan

HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


def unit_name(mountpoint: str) -> str:
    """mnt-nfs.mount для /mnt/nfs (как systemd-escape пути)."""
    return mountpoint.strip("/").replace("/", "-") + ".mount"


def _detect_server(view) -> str:  # noqa: ANN001
    """NFS-сервер среди ARP-соседей: первый узел, у которого открыт 2049.

    ARP-таблица быстро пустеет: если соседей нет, будим подключённые
    подсети (/24 и меньше) широковещательным ping и читаем таблицу заново.
    """
    import ipaddress
    import socket

    from core.network_discovery import parse_neigh_json
    from core.system import run

    def probe(address: str) -> bool:
        try:
            with socket.create_connection((address, 2049), timeout=0.4):
                return True
        except OSError:
            return False

    for neighbour in getattr(view.snapshot, "neighbours", []):
        if probe(neighbour.address):
            return neighbour.address

    woken = False
    for iface in getattr(view.snapshot, "interfaces", {}).values():
        for addr in iface.ips:
            if addr.family != 4 or addr.scope != "global" or addr.prefix > 24:
                continue
            network = ipaddress.ip_network(addr.cidr, strict=False)
            run(["ping", "-c", "1", "-W", "1", "-b", str(network.broadcast_address)], timeout=3)
            woken = True
    if woken:
        out = run(["ip", "-j", "neigh"], timeout=10)
        for neighbour in parse_neigh_json(out.stdout or "[]"):
            if probe(neighbour.address):
                return neighbour.address
    return ""


class NfsClientModule(BaseModule):
    id = "nfs-client"
    title = "NFS-клиент"
    description = "Монтирование каталога по NFS"
    packages = {"dnf": ["nfs-utils"], "apt": ["nfs-common"],
                "alt": ["nfs-utils"], "default": ["nfs-utils"]}
    provides = ["files-client"]
    topology_keys = ["subnets"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        server = _detect_server(view)
        plan.settings.update({
            "server": server,
            "remote_path": "/srv/nfs/ulim",
            "mountpoint": "/mnt/nfs",
        })
        if server:
            plan.notes.append(f"Сервер NFS найден среди соседей: {server} (открыт 2049)")
        else:
            plan.warnings.append("Сервер не задан: укажите --set nfs-client:server=<ip>")
        networks = [str(net) for net in view.used_networks() if net.version == 4]
        plan.notes.append("Локальные сети: " + (", ".join(networks) or "нет"))
        plan.notes.append("Монтирование выполняется systemd-юнитом mnt-nfs.mount")
        # точка монтирования должна существовать до запуска .mount
        plan.commands.append(CommandAction(
            "создать точку монтирования /mnt/nfs", ["mkdir", "-p", "/mnt/nfs"],
        ))
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if not s.get("server"):
            return []
        unit = unit_name(s["mountpoint"])
        plan.settings["unit"] = unit
        content = HEADER + f"""[Unit]
Description=ULIM NFS mount {s['server']}:{s['remote_path']}

[Mount]
What={s['server']}:{s['remote_path']}
Where={s['mountpoint']}
Type=nfs
Options=defaults,_netdev

[Install]
WantedBy=multi-user.target
"""
        return [FileChange(path=f"/etc/systemd/system/{unit}", content=content,
                           reason="systemd mount unit для NFS")]

    def reconfigure(self, plan: ModulePlan) -> list[FileChange]:
        files = self.render(plan)
        self.service = plan.settings.get("unit")  # enable --now после записи
        return files

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        # render() заполняет plan.settings["unit"]; без этой строки
        # DeploymentEngine не знал, какой .mount включать, и юнит не создавался.
        files = super().prepare_apply(plan)
        self.service = plan.settings.get("unit") if plan.settings.get("server") else None
        if self.service:
            plan.service_actions = ["enable", "restart"]
        return files

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.system import run

        mountpoint = (plan.settings.get("mountpoint") if plan else None) or "/mnt/nfs"
        out = run(["mountpoint", "-q", mountpoint], timeout=5)
        results = [CheckResult(f"точка монтирования {mountpoint}", out.returncode == 0,
                               "смонтировано" if out.returncode == 0 else "не смонтировано")]
        unit = plan.settings.get("unit") if plan else None
        if unit:
            active = run(["systemctl", "is-active", unit], timeout=5)
            results.append(CheckResult(f"служба {unit}", active.returncode == 0,
                                       active.stdout.strip() or "inactive"))
        return results
