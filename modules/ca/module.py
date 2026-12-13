"""Центр сертификации (openssl) для внутренних сервисов.

--set ca:common_name=hq-srv.au-team.irpo [ca:days=30] \
      [ca:san=DNS:web.au-team.irpo,DNS:docker.au-team.irpo] \
      [ca:key=gost|rsa] [ca:dir=/etc/ulim-ca]

Создаёт CA, выпускает серверный сертификат с SAN и ставит CA в доверенные
системы (ca-trust). ГОСТ: если установлен движок (openssl-gost-engine),
используются алгоритмы ГОСТ 2012-256; иначе RSA 2048 и честное предупреждение.
"""
from __future__ import annotations

from modules.base import BaseModule, CheckResult, CommandAction, ModulePlan

DEFAULT_DIR = "/etc/ulim-ca"
ANCHOR_DIR = "/etc/pki/ca-trust/source/anchors"


class CaModule(BaseModule):
    id = "ca"
    title = "Центр сертификации"
    description = "CA на openssl, ГОСТ при наличии движка"
    packages = {"dnf": ["openssl"], "apt": ["openssl", "openssl-gost-engine"],
                "alt": ["openssl"], "default": ["openssl"]}
    provides = ["pki"]
    topology_keys = []

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        hostname = view.snapshot.system.hostname or "localhost"
        plan.settings.update({
            "dir": DEFAULT_DIR,
            "common_name": hostname,
            "days": 30,
            "san": "",
            "key": "gost",
        })
        plan.notes.append(f"CA и серверный сертификат: {DEFAULT_DIR}")
        plan.notes.append("ГОСТ используется, если openssl находит движок gost; иначе RSA")
        return plan

    def render(self, plan: ModulePlan) -> list:
        """Конфигов нет: всё выполняется командами в prepare_apply."""
        return []

    def _engine_available(self) -> bool:
        if not self.tool("openssl"):
            return False
        out = self.run(["openssl", "engine", "gost"], timeout=10)
        return out.returncode == 0 and "gost" in (out.stdout + out.stderr).lower()

    def _key_args(self) -> tuple[list[str], str]:
        """Аргументы генерации ключа и его алгоритм."""
        if str(self.plan_key) == "gost" and self._engine_available():
            return (["-engine", "gost", "-algorithm", "gost2012_256",
                     "-pkeyopt", "paramset:A"], "gost2012_256")
        return (["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "RSA-2048")

    plan_key = "gost"

    def prepare_apply(self, plan: ModulePlan) -> list:
        self.plan_key = str(plan.settings.get("key") or "gost")
        s = plan.settings
        base = str(s.get("dir") or DEFAULT_DIR)
        ca_key, ca_crt = f"{base}/ca.key", f"{base}/ca.crt"
        srv_key, srv_csr = f"{base}/server.key", f"{base}/server.csr"
        srv_crt = f"{base}/server.crt"
        key_args, algorithm = self._key_args()
        if self.plan_key == "gost" and algorithm != "gost2012_256":
            plan.warnings.append(
                "ГОСТ-движок openssl не найден: выпуск на RSA 2048. "
                "Для ГОСТ: apt-get install openssl-gost-engine"
            )
        plan.notes.append(f"Алгоритм выпуска: {algorithm}")
        # ГОСТ-ключ читается openssl только с включённым движком,
        # а подпись требует явного дайджеста ГОСТ 2012-256
        eng = ["-engine", "gost", "-md_gost12_256"] if algorithm == "gost2012_256" else []
        san = str(s.get("san") or "")
        days = str(s.get("days") or 30)
        subject = f"/CN={s.get('common_name')}"
        commands = [
            CommandAction(f"создать каталог {base}", ["mkdir", "-p", base]),
            CommandAction(
                "создать ключ CA", ["openssl", "genpkey", *key_args, "-out", ca_key],
                check_argv=["test", "-f", ca_key],
            ),
            CommandAction(
                "создать самоподписанный сертификат CA",
                ["openssl", "req", *eng, "-x509", "-new", "-key", ca_key, "-days", "3650",
                 "-subj", subject, "-out", ca_crt],
                check_argv=["test", "-f", ca_crt],
            ),
            CommandAction(
                "ключ сервера", ["openssl", "genpkey", *key_args, "-out", srv_key],
                check_argv=["test", "-f", srv_key],
            ),
            CommandAction(
                "запрос на сертификат сервера",
                ["openssl", "req", *eng, "-new", "-key", srv_key, "-subj", subject,
                 "-out", srv_csr],
                check_argv=["test", "-f", srv_csr],
            ),
            CommandAction(
                "выпустить сертификат сервера",
                ["openssl", "x509", *eng, "-req", "-in", srv_csr, "-CA", ca_crt,
                 "-CAkey", ca_key, "-CAcreateserial", "-days", days,
                 "-copy_extensions", "copyall",
                 *(["-extfile", f"{base}/san.ext"] if san else []),
                 "-out", srv_crt],
                check_argv=["test", "-f", srv_crt],
            ),
            CommandAction(
                "доверять CA системе",
                ["cp", ca_crt, f"{ANCHOR_DIR}/ulim-ca.crt"],
                check_argv=["test", "-f", f"{ANCHOR_DIR}/ulim-ca.crt"],
            ),
            CommandAction("обновить доверенные сертификаты", ["update-ca-trust", "extract"],
                          check_argv=["test", "-f", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"]),
        ]
        if san:
            from modules.base import FileChange

            plan.files = [FileChange(path=f"{base}/san.ext",
                                     content="subjectAltName=" + san.replace(",", ",") + "\n",
                                     reason="SAN серверного сертификата")]
        plan.commands[:] = commands
        return plan.files

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        base = str((plan.settings.get("dir") if plan else None) or DEFAULT_DIR)
        results = []
        out = self.run(["openssl", "verify", "-CAfile", f"{base}/ca.crt", f"{base}/server.crt"],
                       timeout=10)
        if out.returncode != 0 and self._engine_available():
            # ГОСТ-подпись проверяется только с включённым движком
            out = self.run(["openssl", "verify", "-engine", "gost",
                            "-CAfile", f"{base}/ca.crt", f"{base}/server.crt"], timeout=10)
        results.append(CheckResult("сертификат сервера подписан CA", out.returncode == 0,
                                   (out.stdout + out.stderr).strip()[:300]))
        trust = self.run(["test", "-f", f"{ANCHOR_DIR}/ulim-ca.crt"])
        results.append(CheckResult("CA в доверенных", trust.returncode == 0,
                                   f"{ANCHOR_DIR}/ulim-ca.crt"))
        return results
