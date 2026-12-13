"""PHP-FPM: пул обработчика PHP.

План:
  * порт 9000, если свободен; иначе unix-сокет (без конфликта с другими службами);
  * пользователь пула выбирается из существующих (apache/www-data/nginx);
  * путь пула зависит от дистрибутива (php-fpm.d или /etc/php/<версия>/fpm/pool.d);
  * проверка синтаксиса: php-fpm -t -y <tmp>.
"""
from __future__ import annotations

import glob
from pathlib import Path
import pwd

from modules.base import BaseModule, CheckResult, FileChange, ModulePlan

HEADER = "; Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"
SOCKET = "/run/php-fpm/ulim.sock"


def fpm_binary() -> str | None:
    """Бинарь php-fpm (ALT: php8.3-fpm в /usr/sbin)."""
    for name in ("php-fpm", "php8.3-fpm", "php8.2-fpm", "php8.1-fpm"):
        path = glob.glob(f"/usr/sbin/{name}") + glob.glob(f"/usr/bin/{name}")
        if path:
            return path[0]
    matches = sorted(glob.glob("/usr/sbin/php*-fpm"))
    return matches[0] if matches else None


def pool_dir() -> str:
    """Каталог пулов: сначала тот, что реально подключает php-fpm.conf.

    В ALT /etc/php-fpm.d может существовать, но не входить в include -
    пул оттуда не загружается, и порт 9000 не слушается.
    """
    for pattern in ("/etc/php-fpm.conf", "/etc/fpm*/php-fpm.conf", "/etc/php/*/fpm/php-fpm.conf",
                    "/etc/php-fpm/php-fpm.conf"):
        for path in glob.glob(pattern):
            try:
                text = Path(path).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                stripped = line.strip()
                if not stripped.startswith("include"):
                    continue
                _, _, value = stripped.partition("=")
                for hit in glob.glob(value.strip()):
                    # include обычно указывает на *.conf: берём каталог
                    path = Path(hit)
                    directory = path if path.is_dir() else path.parent
                    if directory.is_dir():
                        return str(directory)
    for pattern in ("/etc/php-fpm.d", "/etc/fpm*/php-fpm.d", "/etc/php/*/fpm/pool.d"):
        matches = glob.glob(pattern)
        if matches:
            return matches[0]
    return "/etc/php-fpm.d"


def web_user() -> str:
    for name in ("apache", "www-data", "nginx"):
        try:
            pwd.getpwnam(name)
            return name
        except KeyError:
            continue
    return "nobody"


class PhpFpmModule(BaseModule):
    id = "php-fpm"
    title = "PHP-FPM"
    description = "Обработчик PHP для веб-сервера"
    packages = {"dnf": ["php-fpm"], "apt": ["php-fpm"],
                "alt": ["php8.3-fpm-fcgi"], "default": ["php-fpm"]}
    provides = ["php"]
    topology_keys = ["ports"]

    def __init__(self):
        # ALT: php8.3-fpm.service, Fedora/Debian: php-fpm
        self.service = self.detect_service("php-fpm", "php8.3-fpm", "php8.2-fpm", "php8.1-fpm")
        self.config_paths = [f"{pool_dir()}/ulim.conf"]

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        # пакет установлен только сейчас: юнит и каталог пулов уточняются
        self.service = self.detect_service("php-fpm", "php8.3-fpm", "php8.2-fpm", "php8.1-fpm")
        self.config_paths = [f"{pool_dir()}/ulim.conf"]
        plan.settings["config"] = self.config_paths[0]
        return super().prepare_apply(plan)

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        owner = view.port_owner(9000, "tcp")
        if view.port_free(9000, "tcp") or owner.startswith(("php-fpm", "php8")):
            listen = "127.0.0.1:9000"
            plan.notes.append("Пул слушает 127.0.0.1:9000")
        else:
            listen = SOCKET
            plan.notes.append(f"tcp/9000 занят ({view.port_owner(9000, 'tcp')}): пул на сокете {SOCKET}")
        plan.settings.update({
            "listen": listen,
            "user": web_user(),
            "config": self.config_paths[0],
        })
        plan.notes.append(f"Пул: {plan.settings['config']}, пользователь {plan.settings['user']}")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "listen" not in s:
            return []
        content = HEADER + f"""[ulim]
user = {s['user']}
group = {s['user']}
listen = {s['listen']}
listen.owner = {s['user']}
listen.group = {s['user']}
listen.mode = 0660
pm = dynamic
pm.max_children = 5
pm.start_servers = 2
pm.min_spare_servers = 1
pm.max_spare_servers = 3
"""
        return [FileChange(path=s["config"], content=content, reason="пул PHP-FPM")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        binary = fpm_binary()
        if not binary:
            return [CheckResult("php-fpm -t", None, "php-fpm не установлен")]
        conf = next((f for f in files if f.path.endswith("ulim.conf")), None)
        if conf is None:
            return []
        import tempfile
        from pathlib import Path

        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write(conf.content)
            tmp = fh.name
        try:
            out = self.run([binary, "-t", "-y", tmp])
        finally:
            Path(tmp).unlink(missing_ok=True)
        return [CheckResult("php-fpm -t", out.returncode == 0, (out.stdout + out.stderr).strip()[-400:])]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from pathlib import Path

        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service(self.service)]
        listen = ((plan.settings.get("listen") if plan else None) or "127.0.0.1:9000")
        if listen.startswith("unix:"):
            listen = listen[5:]
        if "/" in listen:
            results.append(CheckResult(f"сокет {listen}", Path(listen).exists(), "существует" if Path(listen).exists() else "нет"))
        else:
            port = int(listen.rsplit(":", 1)[-1])
            results.append(validator.tcp_port(port))
        return results
