#!/usr/bin/env python3
"""Release admission and rollback fixtures, using private temporary files only."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "scripts/deploy-geo-autoheal.py"
spec = importlib.util.spec_from_file_location("geo_release", SOURCE)
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class ReleaseTests(unittest.TestCase):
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
