"""nginx: веб-сервер / reverse proxy.

План адаптируется к машине:
  * адрес прослушивания и порт проверяются по реальным слушателям;
  * занятый порт (не nginx) → конфликт, а не молчаливая перезапись;
  * server_name берётся из FQDN машины;
  * корень сайта выбирается из существующих каталогов.
"""
from __future__ import annotations

import re
import tempfile
from pathlib import Path

from core.topology import Conflict
from modules.base import BaseModule, CheckResult, FileChange, ModulePlan, read_text

HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


def nginx_include_dir(conf_text: str | None = None, family: str | None = None) -> str:
    """Каталог include, который находится внутри http{} nginx.conf.

    ALT подключает modules-enabled.d на верхнем уровне (там нельзя server),
    conf-enabled.d — тоже на верхнем уровне, а sites-enabled.d — внутри http{};
    Fedora подключает conf.d внутри http{}.

    Если nginx ещё не установлен (nginx.conf нет), каталог выбирается по
    семейству дистрибутива: на ALT это sites-enabled.d, иначе conf.d.
    """
    text = read_text("/etc/nginx/nginx.conf") if conf_text is None else conf_text
    if family is None:
        from core.system import detect_system

        family = detect_system().distro_family
    http_pos = text.find("http {")
    scope = text[http_pos:] if http_pos >= 0 else ""
    for match in re.findall(r"include\s+(\S+?)/\*\.conf", scope):
        # каталог может появиться только с пакетом nginx, но включён он уже
        # в конфиг, поэтому пишем именно туда
        return match
    if family == "alt":
        return "/etc/nginx/sites-enabled.d"
    for candidate in (
        "/etc/nginx/conf.d",
        "/etc/nginx/conf-enabled.d",
        "/etc/nginx/sites-enabled.d",
        "/etc/nginx/sites-enabled",
    ):
        if Path(candidate).is_dir():
            return candidate
    return "/etc/nginx/conf.d"


def pick_web_port(port_owner: str, port_free: bool) -> tuple[int, list[str]]:
    """Выбрать порт: 80, если свободен или уже nginx; иначе 8080."""
    notes = []
    if port_free or port_owner == "nginx":
        if port_owner == "nginx":
            notes.append("tcp/80 уже слушает nginx: конфигурация обновится на том же порту")
        return 80, notes
    notes.append(f"tcp/80 занят ({port_owner}): предлагается 8080")
    return 8080, notes


def pick_root(candidates: list[str]) -> str:
    for path in candidates:
        if Path(path).is_dir():
            return path
    return candidates[0]


class NginxModule(BaseModule):
    id = "nginx"
    title = "nginx"
    description = "Веб-сервер / reverse proxy"
    packages = {"dnf": ["nginx"], "apt": ["nginx"], "default": ["nginx"]}
    service = "nginx"
    provides = ["http"]
    ports = [(80, "tcp")]
    topology_keys = ["subnets", "ports"]

    def __init__(self):
        self.conf_dir = nginx_include_dir()
        self.config_paths = [f"{self.conf_dir}/ulim-nginx.conf"]

    @property
    def conf_path(self) -> str:
        return self.config_paths[0]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        owner = view.port_owner(80, "tcp")
        port, notes = pick_web_port(owner, view.http_port_free(80))
        plan.settings["port"] = port
        plan.notes.extend(notes)
        if port != 80 and not view.http_port_free(port):
            plan.conflicts.append(Conflict(
                "port-conflict", "critical",
                f"tcp/{port} тоже занят ({view.port_owner(port, 'tcp')})",
            ))
        hostname = view.snapshot.system.hostname or "localhost"
        plan.settings["server_name"] = hostname
        plan.settings["root"] = pick_root(["/usr/share/nginx/html", "/var/www/html", "/srv/www"])
        plan.notes.append(f"Сайт: http://{hostname}:{port}/ (root {plan.settings['root']})")
        plan.settings["address"] = ""
        iface = view.lan_candidates()
        if iface:
            v4 = [a for a in iface[0].ipv4() if a.scope == "global"]
            plan.settings["address"] = v4[0].address if v4 else ""
            plan.notes.append(f"Доступен в сети через {iface[0].name} ({plan.settings['address']})")
        plan.notes.append(f"Конфиг: {self.conf_path} (каталог include из nginx.conf)")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "port" not in s:
            return []
        content = HEADER + f"""server {{
    listen {s['port']};
    listen [::]:{s['port']};
    server_name {s['server_name']} localhost;

    root {s['root']};
    index index.html;

    location / {{
        try_files $uri $uri/ =404;
    }}

    location = /ulim-status {{
        default_type text/plain;
        return 200 "ULIM nginx OK\\n";
    }}
}}
"""
        return [FileChange(path=self.conf_path, content=content,
                           reason="конфигурация виртуального хоста nginx")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        binary = self.tool("nginx")
        if not binary:
            return [CheckResult("nginx -t", None, "nginx не установлен (проверка после установки)")]
        site = next((f for f in files if f.path.endswith(".conf")), None)
        if site is None:
            return []
        with tempfile.TemporaryDirectory(prefix="ulim-nginx-") as tmp:
            site_path = Path(tmp) / "site.conf"
            site_path.write_text(site.content, encoding="utf-8")
            conf = Path(tmp) / "nginx.conf"
            conf.write_text(
                "worker_processes 1;\n"
                "error_log stderr;\n"
                f"pid {tmp}/nginx.pid;\n"
                "events {}\n"
                "http {\n"
                "  access_log off;\n"
                f"  include {site_path};\n"
                "}\n",
                encoding="utf-8",
            )
            out = self.run([binary, "-t", "-c", str(conf), "-p", tmp])
        return [CheckResult("nginx -t", out.returncode == 0, (out.stdout + out.stderr).strip())]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        port = (plan.settings.get("port") if plan else None) or 80
        results = []
        if self.tool("nginx"):
            out = self.run(["nginx", "-t"])
            results.append(CheckResult("nginx -t", out.returncode == 0,
                                       (out.stdout + out.stderr).strip()[-300:]))
        results.append(validator.service("nginx"))
        address = (plan.settings.get("address") if plan else "") or "127.0.0.1"
        results.append(validator.tcp_port(port, host=address))
        results.append(validator.http(f"http://{address}:{port}/ulim-status"))
        return results
