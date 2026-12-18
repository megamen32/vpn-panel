#!/usr/bin/env python3
"""Release admission and rollback fixtures, using private temporary files only."""
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "scripts/deploy-geo-autoheal.py"
spec = importlib.util.spec_from_file_location("geo_release", SOURCE)
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class ReleaseTests(unittest.TestCase):
    def test_release_paths_reject_links_directories_and_fifo_without_blocking(self):
        runner = """import importlib.util,sys
from pathlib import Path
spec=importlib.util.spec_from_file_location('release_fixture',sys.argv[1])
release=importlib.util.module_from_spec(spec);spec.loader.exec_module(release)
try:release.installed_manifest([Path(sys.argv[2])])
except RuntimeError:sys.exit(0)
sys.exit(1)
"""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            regular = root / "regular"
            regular.write_text("original")
            link, broken, fifo = root / "link", root / "broken", root / "fifo"
            link.symlink_to(regular)
            broken.symlink_to(root / "absent")
            os.mkfifo(fifo)
            for path in (link, broken, root, fifo):
                with self.subTest(path=path.name):
                    result = subprocess.run([sys.executable, "-c", runner, str(SOURCE), str(path)],
                                            capture_output=True, text=True, timeout=2)
                    self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(release.sha(root / "absent"), None)
            self.assertTrue(link.is_symlink())
            self.assertEqual(regular.read_text(), "original")

    def test_atomic_install_rejects_symlink_source_before_target_change(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, link, target = root / "source", root / "link", root / "target"
            source.write_text("candidate")
            link.symlink_to(source)
            target.write_text("installed")
            with self.assertRaises(RuntimeError):
                release.atomic_install(target, link, 0o644)
            self.assertEqual(target.read_text(), "installed")

    def test_rollback_preserves_concurrent_type_change_as_conflict(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path, backup, replacement = root / "gateway.py", root / "backup", root / "replacement"
            backup.mkdir()
            path.write_text("old")
            before = release.installed_manifest([path])
            (backup / path.name).write_text("old")
            path.write_text("our candidate")
            candidate = release.installed_manifest([path])
            replacement.write_text("our candidate")
            path.unlink()
            path.symlink_to(replacement)
            self.assertEqual(release.rollback([path], candidate, backup, before), [str(path)])
            self.assertTrue(path.is_symlink())
            self.assertEqual(replacement.read_text(), "our candidate")

    def test_readiness_requires_the_geographic_core_not_only_telegram(self):
        status = {"groups": {group: {"ready": True} for group in ("US", "DE", "FI", "WORLD")},
                  "telegram": {"enabled": True, "ready": True, "engine": "bez-domain"}}
        for geo in (None, {"engine": "bez-domain", "ready": False},
                    {"engine": "bez-domain", "ready": True, "error": "ValueError"}):
            with self.subTest(geo=geo):
                candidate = {**status, "geoEngine": geo}
                with patch.object(release.urllib.request, "urlopen", return_value=io.StringIO(json.dumps(candidate))), \
                     patch.object(release.time, "sleep", side_effect=RuntimeError("fixture stopped")):
                    with self.assertRaisesRegex(RuntimeError, "fixture stopped"):
                        release.wait_ready()
        status["geoEngine"] = {"engine": "bez-domain", "ready": True, "error": None}
        with patch.object(release.urllib.request, "urlopen", return_value=io.StringIO(json.dumps(status))):
            self.assertEqual(release.wait_ready()["geoEngine"], status["geoEngine"])

    def test_geographic_adapter_is_in_the_same_cas_and_rollback_bundle(self):
        self.assertEqual(release.FILES[release.LIB / "geo_gateway_adapter.py"], "scripts/geo_gateway_adapter.py")
        self.assertEqual(release.FILES[Path("/usr/lib/vpn-panel/plan-adapter.sh")], "deploy/shared/bez-plan-adapter.sh")
        self.assertEqual(release.FILES[release.LIB / "telegram-lane-self-heal.sh"], "scripts/telegram-lane-self-heal.sh")

    def test_engine_identity_requires_exact_source_and_shared_capabilities(self):
        revision = "a" * 40
        metadata = {"schema_version": 1, "engine": "bez-autoheal", "source_revision": revision,
                    "families": ["regional", "local_repair", "dual_edge", "openai_route", "codex_route", "geo_route"],
                    "capabilities": ["durable_path_sync"], "geo_max_input_bytes": 4 * 1024 * 1024}
        self.assertEqual(release.validate_engine_identity(metadata, revision), metadata)
        for field, value in (("source_revision", "b" * 40), ("families", ["geo_route"]),
                             ("capabilities", []), ("engine", "other"),
                             ("geo_max_input_bytes", 256 * 1024)):
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                release.validate_engine_identity({**metadata, field: value}, revision)

    def test_revision_change_is_rejected_before_replacement(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "gateway.py"
            path.write_text("old")
            expected = release.installed_manifest([path])
            path.write_text("another deployment")
            with self.assertRaises(RuntimeError):
                release.assert_manifest(expected, [path])
            self.assertEqual(path.read_text(), "another deployment")

    def test_rollback_restores_previous_bundle_and_removes_new_adapter(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            backup = root / "backup"
            backup.mkdir()
            gateway, adapter = root / "gateway.py", root / "adapter.py"
            gateway.write_text("old")
            gateway.chmod(0o640)
            (backup / gateway.name).write_text("old")
            before = release.installed_manifest([gateway, adapter])
            metadata = {str(gateway): {"mode": 0o640, "uid": os.getuid(), "gid": os.getgid()}}
            gateway.write_text("new")
            adapter.write_text("new adapter")
            candidate = release.installed_manifest([gateway, adapter])
            self.assertEqual(release.rollback([gateway, adapter], candidate, backup, before, metadata), [])
            self.assertEqual(gateway.read_text(), "old")
            self.assertEqual(gateway.stat().st_mode & 0o777, 0o640)
            self.assertFalse(adapter.exists())

    def test_rollback_does_not_overwrite_newer_concurrent_release(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path, backup = root / "gateway.py", root / "backup"
            backup.mkdir()
            path.write_text("old")
            before = release.installed_manifest([path])
            (backup / path.name).write_text("old")
            path.write_text("our candidate")
            candidate = release.installed_manifest([path])
            path.write_text("newer release")
            self.assertEqual(release.rollback([path], candidate, backup, before), [str(path)])
            self.assertEqual(path.read_text(), "newer release")


if __name__ == "__main__":
    unittest.main()
