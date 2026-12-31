"""Network-free firstboot contract: a fake installer, no real device or secrets."""
import os
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from native_metadata_fixture import compile_metadata_fixture

LIB = Path(__file__).with_name("firstboot-enroll-lib.sh")
META = LIB.with_name("protected-metadata.sh")
ID = "11111111-2222-4333-8444-555555555555"
OTHER = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
FAKE_SUB = "https://vpn.bezrabotnyi.com/sub/fictional-only"
UID = os.getuid()


class Firstboot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.metadata_tool = compile_metadata_fixture(temp.name)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.state = self.root / "state"
        self.home = self.root / "home"
        self.service = self.root / "service"
        self.package = self.root / "package"
        self.package.mkdir(mode=0o700)
        self.uuid = self.root / "uuid"
        self.uuid.write_text(ID + "\n")
        self.calls = self.root / "calls"
        self.shell = ["sh"]
        self.path = "/usr/bin:/bin"
        if os.environ.get("FIRSTBOOT_TEST_BUSYBOX") == "1":
            bb = Path("/usr/bin/busybox")
            self.assertTrue(bb.is_file())
            bindir = self.root / "busybox-bin"
            bindir.mkdir()
            for applet in ("find", "id", "wc", "grep", "sha256sum", "dirname", "mkdir",
                           "rmdir", "readlink", "rm", "env"):
                (bindir / applet).symlink_to(bb)
            self.shell = [str(bb), "sh"]
            self.path = str(bindir) + ":" + self.path
        self.fake(False)

    def tearDown(self):
        self.temp.cleanup()

    def fake(self, fail):
        body = f"""#!/bin/sh
set -eu
[ "$1" = install ]
IFS= read -r line
[ "$line" = '{FAKE_SUB}' ]
echo called >> '{self.calls}'
echo "$line"
echo "$line" >&2
mkdir -m 700 '{self.home}'
"""
        if fail:
            body += "exit 1\n"
        else:
            body += f"""
umask 077
for f in settings.json config.json stored.json; do
  : > '{self.home}'/"$f"
done
printf '#!/bin/sh\n' > '{self.home}/service'
chmod 700 '{self.home}/service'
ln -s '{self.home}/service' '{self.service}'
"""
        gateway = self.package / "bez-gateway"
        gateway.write_text(body)
        gateway.chmod(0o700)
        xray = self.package / "xray"
        xray.write_text("fictional binary\n")
        xray.chmod(0o700)

    def run_op(self, op, gateway_sha=None):
        return subprocess.run(
            [*self.shell, "-c", '. "$1"; . "$2"; metadata_tool=$3; shift 3; enroll_main "$@"', "fixture",
             str(META), str(LIB), str(self.metadata_tool), op, str(self.state), str(self.home), str(self.service),
             str(self.package), str(UID), str(self.uuid),
             gateway_sha or hashlib.sha256((self.package / 'bez-gateway').read_bytes()).hexdigest(),
             hashlib.sha256((self.package / 'xray').read_bytes()).hexdigest()],
            text=True, capture_output=True, timeout=5,
            env={"PATH": self.path, "BEZ_HOME": "/nonexistent-fixture"},
        )

    def init(self):
        res = self.run_op("init")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), ID)

    def protected(self, path, text):
        path.write_text(text + "\n")
        path.chmod(0o600)

    def pending(self, identity=ID):
        self.protected(self.state / "pending-id", identity)
        self.protected(self.state / "subscription", FAKE_SUB)

    def test_device_id_generated_once(self):
        self.init()
        self.uuid.write_text(OTHER + "\n")
        self.init()
        self.assertEqual((self.state / "device-id").stat().st_mode & 0o777, 0o600)

    def test_missing_and_wrong_identity_refuse_before_invocation(self):
        self.init()
        self.assertNotEqual(self.run_op("enroll").returncode, 0)
        self.pending(OTHER)
        self.assertNotEqual(self.run_op("enroll").returncode, 0)
        self.assertFalse(self.calls.exists())

    def test_copied_home_or_legacy_init_refuses(self):
        self.init()
        self.pending()
        self.home.mkdir()
        self.assertNotEqual(self.run_op("enroll").returncode, 0)
        self.home.rmdir()
        self.service.symlink_to(self.root / "absent")
        self.assertNotEqual(self.run_op("enroll").returncode, 0)
        self.assertFalse(self.calls.exists())

    def test_nonprivate_symlink_multiline_or_foreign_url_refuses(self):
        self.init()
        self.pending()
        sub = self.state / "subscription"
        sub.chmod(0o644)
        self.assertNotEqual(self.run_op("enroll").returncode, 0)
        sub.unlink()
        target = self.root / "not-the-input"
        self.protected(target, FAKE_SUB)
        sub.symlink_to(target)
        self.assertNotEqual(self.run_op("enroll").returncode, 0)
        sub.unlink()
        self.protected(sub, FAKE_SUB + "\n" + FAKE_SUB)
        self.assertNotEqual(self.run_op("enroll").returncode, 0)
        self.protected(sub, "https://other.invalid/sub/fictional-only")
        self.assertNotEqual(self.run_op("enroll").returncode, 0)
        self.assertFalse(self.calls.exists())

    def test_wrong_package_digest_and_hardlinked_input_refuse(self):
        self.init()
        self.pending()
        self.assertNotEqual(self.run_op("enroll", "0" * 64).returncode, 0)
        sub = self.state / "subscription"
        os.link(sub, self.root / "other-link")
        self.assertNotEqual(self.run_op("enroll").returncode, 0)
        self.assertFalse(self.calls.exists())

    def test_unresolved_lock_refuses_and_missing_identity_cannot_reuse_input(self):
        self.init()
        self.pending()
        (self.state / ".lock").mkdir(mode=0o700)
        self.assertNotEqual(self.run_op("enroll").returncode, 0)
        (self.state / ".lock").rmdir()
        (self.state / "device-id").unlink()
        self.assertNotEqual(self.run_op("init").returncode, 0)
        self.assertFalse(self.calls.exists())

    def test_confirmed_install_consumes_input_and_repeat_is_noop(self):
        self.init()
        self.pending()
        result = self.run_op("enroll")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(FAKE_SUB, result.stdout + result.stderr)
        self.assertFalse((self.state / "subscription").exists())
        self.assertFalse((self.state / "pending-id").exists())
        self.assertEqual((self.state / "installed-id").read_text().strip(), ID)
        self.assertEqual(self.run_op("enroll").returncode, 0)
        self.assertEqual(self.calls.read_text(), "called\n")

    def test_uncertain_failure_does_not_repeat_or_erase_input(self):
        self.init()
        self.pending()
        self.fake(True)
        result = self.run_op("enroll")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(FAKE_SUB, result.stdout + result.stderr)
        self.assertTrue((self.state / "subscription").exists())
        self.assertTrue((self.state / "attempted-id").exists())
        self.assertNotEqual(self.run_op("enroll").returncode, 0)
        self.assertEqual(self.calls.read_text(), "called\n")


if __name__ == "__main__":
    unittest.main()
