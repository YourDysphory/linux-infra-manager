"""Apache httpd: веб-сервер.

Адаптация:
  * на Fedora/ALT (dnf): /etc/httpd/conf.d/ulim-httpd.conf, служба httpd;
  * на Debian/Ubuntu (apt): /etc/apache2/conf-available/ulim.conf, служба apache2,
    включение через a2enconf;
  * занятый tcp/80 (и не наш процесс) → конфликт.
"""
from __future__ import annotations

from pathlib import Path

from core.topology import Conflict
from modules.base import BaseModule, CheckResult, CommandAction, FileChange, ModulePlan

HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


class HttpdModule(BaseModule):
    id = "httpd"
    title = "Apache httpd"
    description = "Веб-сервер Apache"
    packages = {"dnf": ["httpd"], "apt": ["apache2"], "alt": ["apache2"], "default": ["httpd"]}
    provides = ["http"]
    ports = [(80, "tcp")]
    topology_keys = ["ports", "subnets"]

    def __init__(self):
        # имя юнита и каталог конфигов зависят от дистрибутива, а не от
        # менеджера пакетов: в ALT тоже apt-get, но httpd и /etc/httpd
        self.service = self.detect_service("httpd", "httpd2", "apache2")
        if self.service == "apache2":
            self.config_paths = ["/etc/apache2/conf-available/ulim.conf"]
        else:
            self.config_paths = ["/etc/httpd/conf.d/ulim-httpd.conf"]

    @property
    def conf_path(self) -> str:
        return self.config_paths[0]

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        # юнит и каталог конфигов появляются только после установки пакета
        # (ALT: пакет apache2, юнит httpd2.service)
        self.service = self.detect_service("httpd", "httpd2", "apache2")
        if self.service == "apache2":
            self.config_paths = ["/etc/apache2/conf-available/ulim.conf"]
        else:
            self.config_paths = ["/etc/httpd/conf.d/ulim-httpd.conf"]
        return super().prepare_apply(plan)

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        owner = view.port_owner(80, "tcp")
        if owner and owner not in ("httpd", "httpd2", "apache2"):
            # Apache слушает 80 из дистрибутивного ports.conf: другой порт
            # невозможен без правки чужого конфига - честный критический конфликт
            plan.conflicts.append(Conflict(
                "port-conflict", "critical",
                f"tcp/80 занят ({owner}): Apache не сможет слушать 80",
            ))
        plan.settings["port"] = 80
        plan.settings["server_name"] = view.snapshot.system.hostname or "localhost"
        root = next((p for p in ("/var/www/html", "/usr/share/httpd/html", "/srv/www") if Path(p).is_dir()),
                    "/var/www/html")
        plan.settings["root"] = root
        plan.settings.setdefault("app_dir", "")
        plan.notes.append(f"Сайт: http://{plan.settings['server_name']}/ (root {root})")
        if self.service == "apache2":
            plan.commands.append(CommandAction(
                "включить конфигурацию Apache", ["a2enconf", "ulim"],
                rollback_argv=["a2disconf", "ulim"],
            ))
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "port" not in s:
            return []
        try:
            port = int(s.get("port", 80))
        except (TypeError, ValueError):
            port = 80
        if not 1 <= port <= 65535:
            port = 80
        content = HEADER + f"""<VirtualHost *:{port}>
    ServerName {s['server_name']}
    DocumentRoot {s['root']}
    <Directory {s['root']}>
        Require all granted
        AllowOverride None
    </Directory>
    ErrorLog /var/log/ulim-httpd-error.log
    CustomLog /var/log/ulim-httpd-access.log combined
</VirtualHost>
"""
        return [FileChange(path=self.conf_path, content=content, reason="виртуальный хост Apache")]

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        files = super().prepare_apply(plan)
        app_dir = str(plan.settings.get("app_dir") or "")
        root = str(plan.settings.get("root") or "/var/www/html")
        if app_dir:
            # каталог веб-приложения из Additional.iso копируется в DocumentRoot
            plan.commands.append(CommandAction(
                f"скопировать {app_dir} в {root}",
                ["cp", "-a", app_dir.rstrip("/") + "/.", root],
            ))
        return files

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        binary = self.tool("httpd") or self.tool("apache2ctl") or self.tool("apachectl")
        if not binary:
            return [CheckResult("httpd -t", None, "Apache не установлен (проверка после установки)")]
        # полный конфиг уже существует только при повторном запуске
        if not any(Path(f.path).exists() for f in files):
            return [CheckResult("httpd -t", None, "проверка после записи конфига (health)")]
        out = self.run([binary, "-t"])
        return [CheckResult("httpd -t", out.returncode == 0, (out.stdout + out.stderr).strip()[-400:])]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = []
        binary = self.tool("httpd") or self.tool("apache2ctl") or self.tool("apachectl")
        if binary:
            out = self.run([binary, "-t"])
            results.append(CheckResult("httpd -t", out.returncode == 0,
                                       (out.stdout + out.stderr).strip()[-300:]))
        results.append(validator.service(self.service or "httpd"))
        try:
            port = int((plan.settings.get("port") if plan else None) or 80)
        except (TypeError, ValueError):
            port = 80
        results.append(validator.tcp_port(port))
        results.append(validator.http(f"http://127.0.0.1:{port}/"))
        return results
