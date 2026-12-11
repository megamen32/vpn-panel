import importlib.util
import os
from pathlib import Path
import stat
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("hy2_rollout", Path(__file__).resolve().parents[1] / "scripts/rollout-regional-hy2.py")
rollout = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rollout)


class PrivateConfigInstallTest(unittest.TestCase):
    def test_replacement_preserves_service_read_permissions_and_owner(self):
        with tempfile.TemporaryDirectory() as folder:
            source, target = Path(folder) / "candidate", Path(folder) / "live"
            source.write_text("new config")
            source.chmod(0o600)
            target.write_text("old config")
            target.chmod(0o640)
            before = target.stat()
            rollout.install_file(source, target)
            after = target.stat()
            self.assertEqual(target.read_text(), "new config")
            self.assertEqual(stat.S_IMODE(after.st_mode), 0o640)
            self.assertEqual((after.st_uid, after.st_gid), (before.st_uid, before.st_gid))


if __name__ == "__main__":
    unittest.main()
