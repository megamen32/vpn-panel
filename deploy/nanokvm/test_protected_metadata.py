"""Stock compatibility contract: stat -c absent, no real device or secrets."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from native_metadata_fixture import compile_metadata_fixture

ROOT = Path(__file__).resolve().parent
LIB = ROOT / "protected-metadata.sh"
UID = os.getuid()


class ProtectedMetadata(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.metadata_tool = compile_metadata_fixture(temp.name)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.root.chmod(0o700)
        self.file = self.root / "protected"
        self.file.write_bytes(b"fixture-only")
        self.file.chmod(0o600)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.stat_marker = self.root / "stat-called"
        self.find_marker = self.root / "find-called"
        stat = self.bin / "stat"
        stat.write_text('#!/bin/sh\n: > "$STAT_MARKER"\nexit 2\n')
        stat.chmod(0o700)
        self.env = {"PATH": str(self.bin) + ":/usr/bin:/bin",
                    "LC_ALL": "C", "STAT_MARKER": str(self.stat_marker),
                    "FIND_MARKER": str(self.find_marker)}
        self.shell = ["sh"]
        if os.environ.get("FIRSTBOOT_TEST_BUSYBOX") == "1":
            bb = Path("/usr/bin/busybox")
            self.assertTrue(bb.is_file())
            self.shell = [str(bb), "sh"]
            for applet in ("find", "id"):
                (self.bin / applet).symlink_to(bb)

    def tearDown(self):
        self.temp.cleanup()

    def check(self, path, kind, mode, owner=UID):
        result = subprocess.run(
            [*self.shell, "-c", '. "$1" || exit 1; metadata_tool=$2; shift 2; protected_metadata "$@"',
             "fixture", str(LIB), str(self.metadata_tool), str(path), str(owner), kind, mode],
            capture_output=True, env=self.env)
        self.assertFalse(self.stat_marker.exists())
        return result

    def assert_refused(self, result):
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, b"")

    def test_exact_owner_type_modes_and_single_inode_without_stat(self):
        self.assertEqual(self.check(self.root, "d", "700").returncode, 0)
        self.assertEqual(self.check(self.file, "f", "600").returncode, 0)
        self.file.chmod(0o644)
        self.assertEqual(self.check(self.file, "f", "644").returncode, 0)
        self.file.chmod(0o755)
        self.assertEqual(self.check(self.file, "f", "755").returncode, 0)

    def test_wrong_owner_mode_type_and_hardlink_refuse(self):
        self.assert_refused(self.check(self.file, "f", "600", owner=UID+1))
        for owner in ("", "root", "-0", "00"):
            self.assert_refused(self.check(self.file, "f", "600", owner=owner))
        self.assert_refused(self.check(self.file, "d", "600"))
        self.file.chmod(0o660)
        self.assert_refused(self.check(self.file, "f", "600"))
        self.file.chmod(0o4600)
        self.assert_refused(self.check(self.file, "f", "600"))
        self.file.chmod(0o600)
        os.link(self.file, self.root / "hardlink")
        self.assert_refused(self.check(self.file, "f", "600"))
        (self.root / "hardlink").unlink()
        self.assertEqual(self.check(self.file, "f", "600").returncode, 0)

    def test_missing_symlink_fifo_and_child_do_not_satisfy_target(self):
        self.assert_refused(self.check(self.root / "missing", "f", "600"))
        symlink = self.root / "link"
        symlink.symlink_to(self.file)
        self.assert_refused(self.check(symlink, "f", "600"))
        os.mkfifo(self.root / "fifo", 0o600)
        self.assert_refused(self.check(self.root / "fifo", "f", "600"))
        self.assert_refused(self.check(self.root, "f", "600"))
        self.root.chmod(0o755)
        (self.root / "child").mkdir(mode=0o700)
        self.assert_refused(self.check(self.root, "d", "700"))

    def test_no_find_predicates_needed_after_pinned_native_bootstrap(self):
        # The shared checker uses only the already verified native tool;
        # unavailable stat/find must not silently skip a hardlink check.
        self.shell = ["sh"]
        find = self.bin / "find"
        if find.is_symlink():
            find.unlink()
        find.write_text('#!/bin/sh\n: > "$FIND_MARKER"\nexit 2\n')
        find.chmod(0o700)
        self.assertEqual(self.check(self.file, "f", "600").returncode, 0)
        os.link(self.file, self.root / "hardlink")
        self.assert_refused(self.check(self.file, "f", "600"))
        self.assertFalse(self.find_marker.exists())

    def test_fixed_permission_input_not_option_injection(self):
        for kind, mode in [("l", "600"), ("f", "-600"), ("f", "+600"),
                           ("f", "600 -o -print"), ("f", "777")]:
            self.assert_refused(self.check(self.file, kind, mode))


if __name__ == "__main__":
    unittest.main()
