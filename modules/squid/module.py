"""Squid: кэширующий прокси-сервер.

План:
  * порт 3128 проверяется на занятость (если занят другим процессом — конфликт);
  * доступ разрешается только локальным подсетям интерфейсов (acl из реальных сетей);
  * конфиг-фрагмент пишется отдельно, include в основной squid.conf делает админ
    (путь основного конфига зависит от дистрибутива).
"""
from __future__ import annotations

import tempfile
from pathlib import Path

from core.topology import Conflict
from modules.base import BaseModule, CheckResult, FileChange, ModulePlan

CONFIG = "/etc/squid/ulim.conf"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"
PORT = 3128


class SquidModule(BaseModule):
    id = "squid"
    title = "Squid"
    description = "Кэширующий прокси-сервер"
    packages = {"dnf": ["squid"], "apt": ["squid"], "default": ["squid"]}
    service = "squid"
    config_paths = [CONFIG]
    provides = ["proxy"]
    ports = [(PORT, "tcp")]
    topology_keys = ["subnets", "ports"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        owner = view.port_owner(PORT, "tcp")
        if owner and owner != "squid":
            plan.conflicts.append(Conflict(
                "port-conflict", "critical", f"tcp/{PORT} занят ({owner})",
            ))
        networks = [str(net) for net in view.used_networks() if net.version == 4]
        plan.settings["networks"] = networks
        plan.settings["port"] = PORT
        plan.notes.append(f"Прокси: tcp/{PORT}")
        plan.notes.append(
            "Доступ: " + (", ".join(networks) if networks else "нет локальных подсетей")
        )
        plan.warnings.append(f"Подключите include \"{CONFIG}\" в squid.conf")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "port" not in s:
            return []
        # http_port в фрагменте не дублируем: основной squid.conf дистрибутива
        # уже содержит его, а второй bind на 3128 не поднимается.
        lines = [HEADER.rstrip()]
        for i, network in enumerate(s["networks"], 1):
            lines.append(f"acl ulim_net{i} src {network}")
        acls = " ".join(f"ulim_net{i}" for i in range(1, len(s["networks"]) + 1))
        if acls:
            # только объявленные здесь ACL: раньше в правиле стоял ещё
            # localnet, которого во фрагменте нет, и каждый `squid -k parse`
            # падал на неизвестном ACL — модуль нельзя было применить.
            lines += [
                f"http_access allow {acls}",
                "http_access deny all",
            ]
        else:
            lines.append("http_access deny all")
        lines += [
            "access_log /var/log/squid/ulim-access.log",
            "cache_log /var/log/squid/ulim-cache.log",
            "coredump_dir /var/spool/squid",
        ]
        return [FileChange(path=CONFIG, content="\n".join(lines) + "\n", reason="фрагмент конфигурации squid")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        binary = self.tool("squid")
        if not binary:
            return [CheckResult("squid -k parse", None, "squid не установлен")]
        conf = next((f for f in files if f.path == CONFIG), None)
        if conf is None:
            return []
        s_port = PORT
        # Фрагмент подключается через include в основной squid.conf (там уже
        # есть http_port). Для автономного `squid -k parse` директива нужна,
        # но только в проверочной копии — иначе squid слушал бы 3128 дважды.
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write(f"http_port {s_port}\n" + conf.content)
            tmp = fh.name
        try:
            out = self.run([binary, "-k", "parse", "-f", tmp])
        finally:
            Path(tmp).unlink(missing_ok=True)
        return [CheckResult("squid -k parse", out.returncode == 0, (out.stdout + out.stderr).strip()[-400:])]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service("squid"), validator.tcp_port(PORT)]
        try:
            import urllib.request

            proxy = urllib.request.ProxyHandler({
                "http": f"http://127.0.0.1:{PORT}",
                "https": f"http://127.0.0.1:{PORT}",
            })
            opener = urllib.request.build_opener(proxy)
            with opener.open("http://127.0.0.1/", timeout=5) as resp:
                results.append(CheckResult("прокси отвечает", True, f"HTTP {resp.status}"))
        except Exception as exc:  # прокси может ещё не иметь доступа к странице
            results.append(CheckResult("прокси отвечает", None, f"проверка вручную: {exc}"))
        return results
