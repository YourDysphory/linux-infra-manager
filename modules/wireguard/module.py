"""WireGuard: VPN-сервер с автоматическим выбором подсети и порта.

План:
  * подсеть выбирается в 10.66.0.0/16 первой свободной /24, без пересечения
    с локальными сетями и другими VPN-конфигами;
  * UDP-порт — первый свободный из 51820..51900;
  * ключи читаются из конфигов, если уже настроено, иначе генерируются
    `wg genkey` (при отсутствии wireguard-tools конфиг готовится после
    установки пакетов — prepare_apply);
  * NAT/forwarding не включаются автоматически: это отдельное решение.
"""
from __future__ import annotations

import ipaddress
import tempfile
from pathlib import Path

from core.system import run
from core.topology import Conflict
from modules.base import BaseModule, CheckResult, FileChange, ModulePlan

WG_DIR = Path("/etc/wireguard")
IFACE = "ulim0"
SERVER_CONF = "/etc/wireguard/ulim0.conf"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


def generate_keypair(wg: str = "wg") -> tuple[str, str] | None:
    """Приватный и публичный ключи WireGuard (None, если инструмент недоступен)."""
    private = run([wg, "genkey"], timeout=10)
    if private.returncode != 0 or not private.stdout.strip():
        return None
    public = run([wg, "pubkey"], timeout=10, input_text=private.stdout)
    if public.returncode != 0 or not public.stdout.strip():
        return None
    return private.stdout.strip(), public.stdout.strip()


def _read_private(path: Path) -> str:
    """Приватный ключ из секции [Interface] конфига (или пусто)."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("PrivateKey"):
            return line.split("=", 1)[1].strip()
    return ""


def _derive_public(wg: str, private: str) -> str:
    """Публичный ключ, выведенный из приватного (`wg pubkey`)."""
    out = run([wg, "pubkey"], timeout=10, input_text=private + "\n")
    return out.stdout.strip() if out.returncode == 0 else ""


def _keys_from_config(wg: str, path: Path) -> tuple[str, str] | None:
    """(приватный, публичный) для СВОЕЙ стороны конфига.

    В конфиге есть только свой `PrivateKey`; `PublicKey` в `[Peer]` — ключ
    собеседника. Раньше публичный ключ брался из `[Peer]`, поэтому при
    повторном применении сервер и клиент получали ключи друг друга и туннель
    не поднимался. Публичный всегда выводим из своего приватного.
    """
    private = _read_private(path)
    if not private:
        return None
    public = _derive_public(wg, private)
    if not public:
        return None
    return private, public


def _pair_for_side(wg: str, path: Path) -> tuple[str, str] | None:
    """Ключи стороны: из конфига, иначе новые. Существующие не перевыпускаем.

    Если приватный ключ в конфиге есть, но `wg pubkey` не отработал, новые
    ключи не генерируем: иначе перезапись приватного ключа сломала бы уже
    настроенных пиров.
    """
    keys = _keys_from_config(wg, path)
    if keys is not None:
        return keys
    if _read_private(path):
        return None
    return generate_keypair(wg)


class WireguardModule(BaseModule):
    id = "wireguard"
    title = "WireGuard"
    description = "VPN-сервер WireGuard"
    packages = {"dnf": ["wireguard-tools"], "apt": ["wireguard-tools"], "default": ["wireguard-tools"]}
    config_paths = [SERVER_CONF]
    provides = ["vpn"]
    ports: list[tuple[int, str]] = []
    topology_keys = ["subnets", "ports"]

    def __init__(self):
        # в ALT wireguard-tools без wg-quick (только wg): тогда поднимаем
        # интерфейс своей unit-файлом
        self.has_wg_quick = bool(self.tool("wg-quick"))
        self.service = f"wg-quick@{IFACE}" if self.has_wg_quick else "ulim-wireguard"

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        subnet = view.free_subnet("10.66.0.0/16", 24)
        if subnet is None:
            plan.conflicts.append(Conflict(
                "no-free-subnet", "critical", "Нет свободной VPN-подсети /24 в 10.66.0.0/16",
            ))
            return plan
        server_ip = subnet.network_address + 1
        client_ip = subnet.network_address + 2
        port = view.free_udp_port(51820)
        if port is None:
            plan.conflicts.append(Conflict(
                "no-free-port", "critical",
                "Нет свободного UDP-порта в 51820..51900: занят другой службой",
            ))
            return plan
        primary = view.primary_interface()
        endpoint = ""
        if primary:
            v4 = [a for a in primary.ipv4() if a.scope == "global"]
            endpoint = v4[0].address if v4 else ""
        plan.settings.update({
            "interface": IFACE,
            "subnet": str(subnet),
            "server_ip": str(server_ip),
            "client_ip": str(client_ip),
            "listen_port": port,
            "endpoint": endpoint,
            "hostname": view.snapshot.system.hostname or "client",
        })
        plan.notes.append(f"VPN-подсеть: {subnet} (свободна, не пересекается с локальными сетями)")
        plan.notes.append(f"UDP-порт: {port}")
        if endpoint:
            plan.notes.append(f"Endpoint клиентов: {endpoint}:{port}")
            plan.assumptions.append(
                "Endpoint = адрес основного интерфейса; за NAT внешний адрес может отличаться"
            )
        else:
            plan.warnings.append("Не найден внешний IPv4: Endpoint клиента нужно указать вручную")
        plan.warnings.append("NAT/forwarding не включаются: при необходимости настройте отдельно")

        wg = self.tool("wg")
        if not wg:
            plan.warnings.append(
                "wireguard-tools не установлен: ключи и конфиги будут подготовлены после установки"
            )
            plan.settings["keys_pending"] = True
            return plan

        server_keys = _pair_for_side(wg, Path(SERVER_CONF))
        client_conf = WG_DIR / "clients" / f"{plan.settings['hostname']}.conf"
        client_keys = _pair_for_side(wg, client_conf)
        if not server_keys or not client_keys:
            plan.warnings.append("Не удалось получить ключи WireGuard")
            plan.settings["keys_pending"] = True
            return plan
        plan.settings["server_private"], plan.settings["server_public"] = server_keys
        plan.settings["client_private"], plan.settings["client_public"] = client_keys
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "subnet" not in s or s.get("keys_pending"):
            return []
        subnet = s["subnet"]
        prefix = ipaddress.ip_network(subnet, strict=False).prefixlen
        client_name = f"{s['hostname']}"
        # Дополнительный пир (связка двух роутеров/офисов): задаётся явно
        # --set wireguard:peer_public_key=... [peer_endpoint=...] [peer_allowed_ips=...]
        peer_block = ""
        if s.get("peer_public_key"):
            peer_block = (
                f"\n[Peer]\n# узел {s.get('peer_name', 'peer')}\n"
                f"PublicKey = {s['peer_public_key']}\n"
                f"AllowedIPs = {s.get('peer_allowed_ips') or subnet}\n"
            )
            if s.get("peer_endpoint"):
                peer_block += f"Endpoint = {s['peer_endpoint']}\n"
            peer_block += "PersistentKeepalive = 25\n"
        server = HEADER + f"""[Interface]
Address = {s['server_ip']}/{prefix}
ListenPort = {s['listen_port']}
PrivateKey = {s['server_private']}

[Peer]
# клиент {client_name}
PublicKey = {s['client_public']}
AllowedIPs = {s['client_ip']}/32
""" + peer_block
        endpoint = f"{s['endpoint']}:{s['listen_port']}" if s.get("endpoint") else "ВАШ_ВНЕШНИЙ_IP:порт"
        client = HEADER + f"""[Interface]
Address = {s['client_ip']}/{prefix}
DNS = {s['server_ip']}
PrivateKey = {s['client_private']}

[Peer]
PublicKey = {s['server_public']}
Endpoint = {endpoint}
AllowedIPs = {subnet}
PersistentKeepalive = 25
"""
        files = [
            FileChange(path=SERVER_CONF, content=server, mode=0o600, reason="конфиг сервера WireGuard"),
            FileChange(path=str(WG_DIR / "clients" / f"{client_name}.conf"), content=client,
                       mode=0o600, reason="конфиг клиента WireGuard"),
        ]
        if not self.has_wg_quick:
            files.extend(self._own_unit(IFACE))
        return files

    def reconfigure(self, plan: ModulePlan) -> list[FileChange]:
        """--set wireguard:subnet=... выравнивает адреса внутри подсети.

        Нужно для связки двух машин: на обеих задаётся одна подсеть
        (например, 10.66.0.0/24), адрес сервера .1/.2 и ключи пиров.
        """
        subnet = plan.settings.get("subnet")
        if subnet:
            try:
                net = ipaddress.ip_network(subnet, strict=False)
            except ValueError:
                net = None
            if net is not None:
                for key, offset in (("server_ip", 1), ("client_ip", 2)):
                    value = plan.settings.get(key)
                    try:
                        inside = value and ipaddress.ip_address(value) in net
                    except ValueError:
                        inside = False
                    if not inside:
                        plan.settings[key] = str(net.network_address + offset)
        return self.render(plan)

    @staticmethod
    def _own_unit(iface: str) -> list[FileChange]:
        """Unit и скрипт поднятия интерфейса без wg-quick (ALT)."""
        script_path = f"/etc/wireguard/{iface}-up.sh"
        script = f"""#!/bin/sh
# Управляется ULIM (linux-infra-manager). Не редактировать вручную.
set -e
CONF=/etc/wireguard/{iface}.conf
case "$1" in
up)
    ip link show {iface} >/dev/null 2>&1 || ip link add {iface} type wireguard
    ip link set {iface} up
    # старые адреса снимаются: иначе после смены подсети остаётся прежний
    ip addr flush dev {iface} scope global 2>/dev/null || true
    # Address - расширение wg-quick: wg setconf его не понимает
    grep -v '^Address' "$CONF" | wg setconf {iface} /dev/stdin
    # адрес добавляется после ip link set up: сразу после ip link add
    # ядро может ещё не принять его, а ошибка раньше глушилась
    for addr in $(sed -n 's/^Address *= *//p' "$CONF"); do
        ip addr add "$addr" dev {iface} || ip addr replace "$addr" dev {iface}
    done
    ;;
down)
    ip link del {iface} 2>/dev/null || true
    ;;
esac
"""
        unit = f"""[Unit]
Description=ULIM WireGuard {iface} (без wg-quick)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={script_path} up
ExecStop={script_path} down

[Install]
WantedBy=multi-user.target
"""
        return [
            FileChange(path=script_path, content=script, mode=0o700,
                       reason="скрипт поднятия WireGuard без wg-quick"),
            FileChange(path="/etc/systemd/system/ulim-wireguard.service", content=unit,
                       reason="unit WireGuard для ALT без wg-quick"),
        ]

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        """После установки wireguard-tools дорисовать ключи и конфиги."""
        if not plan.settings.get("keys_pending"):
            return plan.files
        wg = self.tool("wg")
        if not wg:
            return plan.files
        plan.settings.pop("keys_pending", None)
        server_keys = _pair_for_side(wg, Path(SERVER_CONF))
        client_conf = WG_DIR / "clients" / f"{plan.settings['hostname']}.conf"
        client_keys = _pair_for_side(wg, client_conf)
        if not server_keys or not client_keys:
            return plan.files
        plan.settings["server_private"], plan.settings["server_public"] = server_keys
        plan.settings["client_private"], plan.settings["client_public"] = client_keys
        return self.render(plan)

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        wg_quick = self.tool("wg-quick")
        if not wg_quick:
            return [CheckResult("wg-quick strip", None,
                                "wg-quick нет (ALT): конфиг проверится при запуске unit")]
        conf = next((f for f in files if f.path == SERVER_CONF), None)
        if conf is None:
            return []
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write(conf.content)
            tmp = fh.name
        try:
            out = self.run([wg_quick, "strip", tmp])
        finally:
            Path(tmp).unlink(missing_ok=True)
        return [CheckResult("wg-quick strip", out.returncode == 0, (out.stdout + out.stderr).strip()[-300:])]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service(self.service)]
        if self.tool("wg"):
            out = self.run(["wg", "show", IFACE])
            results.append(CheckResult(f"wg show {IFACE}", out.returncode == 0,
                                       out.stdout.splitlines()[0] if out.stdout else out.stderr.strip()))
        if plan and "listen_port" in plan.settings:
            results.append(validator.udp_listener(int(plan.settings["listen_port"])))
        if plan and "server_ip" in plan.settings:
            results.append(validator.interface_addr(IFACE, plan.settings["server_ip"]))
        return results
