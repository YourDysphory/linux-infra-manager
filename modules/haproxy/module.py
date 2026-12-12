"""HAProxy: балансировщик/обратный прокси.

План:
  * frontend на первом свободном порту 8080.. (не трогаем 80, если там веб-сервер);
  * backend указывает на локальный веб-сервер: порт из плана nginx/httpd,
    иначе реально слушающий 80, иначе 8000;
  * блок вставляется между маркерами ULIM, остальной haproxy.cfg сохраняется;
  * проверка синтаксиса: haproxy -c -f <tmp>.
"""
from __future__ import annotations

from pathlib import Path

from modules.base import BaseModule, CheckResult, FileChange, ModulePlan, merge_managed_block, read_text

CONFIG = "/etc/haproxy/haproxy.cfg"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


class HaproxyModule(BaseModule):
    id = "haproxy"
    title = "HAProxy"
    description = "Балансировщик / обратный прокси"
    packages = {"dnf": ["haproxy"], "apt": ["haproxy"], "default": ["haproxy"]}
    service = "haproxy"
    config_paths = [CONFIG]
    provides = ["loadbalancer"]
    topology_keys = ["ports", "subnets"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        frontend = 0
        for port in range(8080, 8100):
            if view.port_free(port, "tcp"):
                frontend = port
                break
        if frontend == 0:
            plan.warnings.append("Нет свободного порта 8080-8099 для frontend")
            return plan
        backend = 0
        # backend — локальный веб-сервер: порт из планов других модулей или
        # реально слушающий 80. Свой frontend исключаем: иначе backend
        # указывал бы на HAProxy и он ходил бы сам в себя.
        used = view.used_ports()
        planned = {
            port for (proto, port), owner in view.planned_ports.items()
            if proto == "tcp" and owner != self.id
        }
        for port in (80, 8080):
            if port == frontend:
                continue
            if ("tcp", port) in used or port in planned:
                backend = port
                break
        if backend == 0:
            fallback = 80 if 80 != frontend else 8080
            backend = fallback
            plan.warnings.append(
                f"Локальный веб-сервер не обнаружен: backend 127.0.0.1:{backend} "
                "(проверьте вручную или задайте --set haproxy:backend_port=...)"
            )
        plan.settings.update({"frontend_port": frontend, "backend_port": backend})
        # порт frontend должен быть виден firewall-модулям (ufw/firewalld)
        plan.settings["planned_ports"] = [["tcp", frontend]]
        plan.notes.append(f"Frontend: tcp/{frontend} → backend 127.0.0.1:{backend}")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "frontend_port" not in s:
            return []
        block = f"""frontend ulim_front
    bind *:{s['frontend_port']}
    default_backend ulim_back

backend ulim_back
    server local 127.0.0.1:{s['backend_port']}
"""
        original = read_text(CONFIG)
        if original.strip():
            content = merge_managed_block(original, self.id, block)
        else:
            content = HEADER + f"""global
    log stdout format raw local0
defaults
    mode http
    option httplog
    timeout connect 5s
    timeout client 30s
    timeout server 30s

""" + block
        return [FileChange(path=CONFIG, content=content, reason="frontend/backend ULIM")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        binary = self.tool("haproxy")
        if not binary:
            return [CheckResult("haproxy -c", None, "HAProxy не установлен")]
        conf = next((f for f in files if f.path == CONFIG), None)
        if conf is None:
            return []
        import tempfile

        with tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False) as fh:
            fh.write(conf.content)
            tmp = fh.name
        try:
            out = self.run([binary, "-c", "-f", tmp])
        finally:
            Path(tmp).unlink(missing_ok=True)
        return [CheckResult("haproxy -c", out.returncode == 0, (out.stdout + out.stderr).strip()[-400:])]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service("haproxy")]
        if plan and "frontend_port" in plan.settings:
            port = plan.settings["frontend_port"]
            results.append(validator.tcp_port(port))
            # 404 от backend по умолчанию — нормальный ответ HAProxy:
            # проверяем, что фронтенд отвечает, а не что есть страница
            results.append(validator.http(f"http://127.0.0.1:{port}/", accept_any=True))
        return results
