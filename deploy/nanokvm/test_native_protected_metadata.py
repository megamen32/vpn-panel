"""Native exact metadata and pinned bootstrap against fictional paths only."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from native_metadata_fixture import compile_metadata_fixture

HERE = Path(__file__).resolve().parent
FIRSTBOOT = HERE / "firstboot-enroll.sh"
SHARED = HERE / "protected-metadata.sh"
UID = os.getuid()


class NativeMetadata(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.harness_dir = Path(temp.name)
        cls.binary = compile_metadata_fixture(cls.harness_dir)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.root.chmod(0o700)
        self.package = self.root / "package"
        self.package.mkdir(mode=0o700)
        self.tool = self.package / "bez-gateway"
        shutil.copyfile(self.binary, self.tool)
        self.tool.chmod(0o755)
        self.pin = self.package / "protected-metadata.sha256"
        self.pin.write_text(hashlib.sha256(self.tool.read_bytes()).hexdigest() + "\n")
        self.pin.chmod(0o644)
        self.file = self.root / "protected"
        self.file.write_bytes(b"fixture-only")
        self.file.chmod(0o600)
        # Exact stock limitation: stat -c unavailable, find -links rejected.
        bindir = self.root / "bin"
        bindir.mkdir()
        stat = bindir / "stat"
        stat.write_text('#!/bin/sh\nexit 2\n')
        stat.chmod(0o700)
        host_find = shutil.which("find")
        find = bindir / "find"
        find.write_text('#!/bin/sh\nfor a in "$@"; do [ "$a" != -links ] || exit 2; done\nexec "' +
                        host_find + '" "$@"\n')
        find.chmod(0o700)
        self.env = {"PATH": str(bindir) + ":/usr/bin:/bin", "LC_ALL": "C"}

    def verify(self, path, owner=UID, kind="f", mode="600"):
        return subprocess.run([str(self.tool), "verify-protected-metadata",
                               str(path), str(owner), kind, mode],
                              capture_output=True, env=self.env)

    def assert_result(self, result, allowed):
        self.assertEqual(result.returncode == 0, allowed)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, b"")

    def test_exact_native_type_uid_mode_and_links(self):
        self.assert_result(self.verify(self.file), True)
        self.assert_result(self.verify(self.package, kind="d", mode="700"), True)
        self.assert_result(self.verify(self.file, owner=UID + 1), False)
        self.assert_result(self.verify(self.file, kind="d"), False)
        self.file.chmod(0o660)
        self.assert_result(self.verify(self.file), False)
        self.file.chmod(0o4600)
        self.assert_result(self.verify(self.file), False)
        self.file.chmod(0o600)
        os.link(self.file, self.root / "hardlink")
        self.assert_result(self.verify(self.file), False)
        (self.root / "hardlink").unlink()
        self.assert_result(self.verify(self.file), True)

    def test_refuse_symlink_ancestor_fifo_and_bad_literal_inputs(self):
        link = self.root / "link"
        link.symlink_to(self.file)
        self.assert_result(self.verify(link), False)
        dirlink = self.root / "dirlink"
        dirlink.symlink_to(self.package)
        self.assert_result(self.verify(dirlink / "bez-gateway", mode="755"), False)
        os.mkfifo(self.root / "fifo", 0o600)
        self.assert_result(self.verify(self.root / "fifo"), False)
        for path in ["relative", str(self.package) + "/../protected",
                     str(self.root) + "//protected", str(self.root) + "/./protected"]:
            self.assert_result(self.verify(path), False)
        for owner in ["", "root", "-0", "00", "4294967296"]:
            self.assert_result(self.verify(self.file, owner=owner), False)
        for mode in ["-600", "+600", "0600", "777"]:
            self.assert_result(self.verify(self.file, mode=mode), False)

    def bootstrap(self):
        # Exercise the identical root-owned entrypoint function in a fixture;
        # production callers use fixed /opt/bezvpn-package and UID zero.
        source = FIRSTBOOT.read_text()
        block = source.split("# BEGIN PINNED METADATA BOOTSTRAP\n", 1)[1]
        block = block.split("# END PINNED METADATA BOOTSTRAP\n", 1)[0]
        proc = subprocess.run(["sh", "-c", block + '\nbootstrap_metadata "$1" "$2"',
                               "fixture", str(self.package), str(UID)],
                              capture_output=True, env=self.env)
        return proc

    def test_pinned_bootstrap_works_with_stock_without_find_links(self):
        self.assert_result(self.bootstrap(), True)
        # A digest-only pin cannot be used with a different executable.
        self.pin.write_text("0" * 64 + "\n")
        self.assert_result(self.bootstrap(), False)
        self.pin.write_text(hashlib.sha256(self.tool.read_bytes()).hexdigest() + "\n")
        os.link(self.tool, self.root / "binary-hardlink")
        self.assert_result(self.bootstrap(), False)
        (self.root / "binary-hardlink").unlink()
        os.link(self.pin, self.root / "pin-hardlink")
        self.assert_result(self.bootstrap(), False)

    def test_sidecar_mode_symlink_and_tamper_refuse(self):
        self.pin.chmod(0o666)
        self.assert_result(self.bootstrap(), False)
        self.pin.chmod(0o644)
        self.pin.write_text(hashlib.sha256(self.tool.read_bytes()).hexdigest() + "\nextra\n")
        self.assert_result(self.bootstrap(), False)
        self.pin.unlink()
        self.pin.symlink_to(self.file)
        self.assert_result(self.bootstrap(), False)
        self.pin.unlink()
        self.pin.write_text(hashlib.sha256(self.tool.read_bytes()).hexdigest() + "\n")
        self.pin.chmod(0o644)
        self.tool.chmod(0o775)
        self.assert_result(self.bootstrap(), False)

    def test_all_trusted_entrypoints_use_same_fixed_bootstrap(self):
        def block(path):
            source=path.read_text()
            self.assertIn("bootstrap_metadata /opt/bezvpn-package 0 || exit 1",source)
            self.assertIn("metadata_tool=/opt/bezvpn-package/bez-gateway",source)
            return source.split("# BEGIN PINNED METADATA BOOTSTRAP\n",1)[1].split(
                "# END PINNED METADATA BOOTSTRAP\n",1)[0]
        expected=block(FIRSTBOOT)
        for name in ("nanokvm-reverse-ssh-worker","S95nanokvm-reverse-ssh"):
            self.assertEqual(block(HERE/"reverse-ssh-reference/client"/name),expected)

    def test_shared_shell_delegates_to_exact_native_checker(self):
        proc = subprocess.run(
            ["sh", "-c", '. "$1"; metadata_tool=$2; protected_metadata "$3" "$4" f 600',
             "fixture", str(SHARED), str(self.tool), str(self.file), str(UID)],
            capture_output=True, env=self.env)
        self.assert_result(proc, True)
        os.link(self.file, self.root / "hardlink")
        proc = subprocess.run(
            ["sh", "-c", '. "$1"; metadata_tool=$2; protected_metadata "$3" "$4" f 600',
             "fixture", str(SHARED), str(self.tool), str(self.file), str(UID)],
            capture_output=True, env=self.env)
        self.assert_result(proc, False)


if __name__ == "__main__":
    unittest.main()
