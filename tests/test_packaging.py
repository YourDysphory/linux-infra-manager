"""Тесты универсального пакетного слоя."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import packaging


class PackagingTest(unittest.TestCase):
    def test_managers_detected(self):
        managers = packaging.detect_managers()
        self.assertTrue(managers, "ни один менеджер пакетов не найден")
        ids = {m.id for m in managers}
        self.assertTrue(ids & {"apt", "dnf", "yum", "pacman", "zypper", "apk", "xbps", "eopkg", "emerge"})

    def test_install_argv(self):
        manager = packaging.PackageManager("test", "true", ("pkg", "add"), file_exts=(".rpm",))
        self.assertEqual(manager.install_argv(["a", "b"]), ["pkg", "add", "a", "b"])
        self.assertEqual(manager.file_argv("/tmp/x.rpm"), ["/tmp/x.rpm"])

    def test_known_and_unknown_package(self):
        self.assertTrue(packaging.is_installed("bash"))
        self.assertFalse(packaging.is_installed("ulim-точно-нет-такого-пакета"))

    def test_native_query_before_manager(self):
        # rpm/dpkg знают пакеты ALT и отвечают быстро; запрос менеджера
        # (apt-get/dnf) идёт последним, только если нативного нет.
        manager = packaging.PackageManager(
            "dnf", "dnf", ("dnf", "install", "-y"), query=("dnf", "list", "installed"),
        )
        with mock.patch.object(
            packaging, "_which",
            side_effect=lambda name: f"/usr/bin/{name}" if name in ("rpm", "dnf") else None,
        ):
            queries = packaging._query_binaries(manager)
        self.assertEqual(queries[0], ["rpm", "-q"])
        self.assertIn(["dnf", "list", "installed"], queries)

    def test_dry_run_install(self):
        ok, detail = packaging.install(["tree"], dry_run=True)
        self.assertTrue(ok)
        self.assertIn("dry-run", detail)

    def test_dry_run_rpm_file(self):
        with tempfile.NamedTemporaryFile(suffix=".rpm", delete=False) as fh:
            path = fh.name
        try:
            ok, detail = packaging.install_file(path, dry_run=True)
            self.assertTrue(ok, detail)
            self.assertIn("dry-run", detail)
        finally:
            Path(path).unlink(missing_ok=True)

    def test_unknown_extension_rejected(self):
        with tempfile.NamedTemporaryFile(suffix=".weird", delete=False) as fh:
            path = fh.name
        try:
            ok, detail = packaging.install_file(path, dry_run=True)
            self.assertFalse(ok)
            self.assertIn("менеджера", detail)
        finally:
            Path(path).unlink(missing_ok=True)

    def test_missing_file(self):
        ok, _detail = packaging.install_file("/nonexistent/x.rpm", dry_run=True)
        self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main()
