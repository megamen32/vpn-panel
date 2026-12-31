"""Network-free stock NanoKVM firstboot preflight; effects are fictional."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from native_metadata_fixture import compile_metadata_fixture

LIB = Path(__file__).with_name("stock-firstboot-guard-lib.sh")
META = LIB.with_name("protected-metadata.sh")
UID = os.getuid()
EXPECTED = """permitrootlogin prohibit-password
passwordauthentication no
kbdinteractiveauthentication no
pubkeyauthentication yes
hostbasedauthentication no
permitemptypasswords no
authenticationmethods publickey
gssapiauthentication no
"""


class StockGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.metadata_tool = compile_metadata_fixture(temp.name)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.config = self.root / "sshd_config"
        self.config.write_text("PasswordAuthentication no\n# Match commented\n")
        self.config.chmod(0o600)
        self.sshd = self.root / "fake-sshd"
        self.sshd.write_text("""#!/bin/sh
set -eu
[ "$2" = -f ] && [ "$3" = "$FIXTURE_CONFIG" ] && [ "$#" -eq 3 ]
case "$1" in
 -t) [ "${FIXTURE_FAIL:-0}" = 0 ] || { printf 'fixture-secret' >&2; exit 1; };;
 -T) cat "$FIXTURE_POLICY";;
 *) exit 1;;
esac
""")
        self.sshd.chmod(0o700)
        self.policy = self.root / "policy"
        self.policy.write_text(EXPECTED)
        self.hostname_file = self.root / "hostname"
        self.hostname_file.write_text("gift-a\n")
        self.hostname_file.chmod(0o600)
        self.boot = self.root / "boot-hostname"
        self.boot.write_text("gift-a")
        self.etc = self.root / "etc-hostname"
        self.etc.write_text("gift-a")
        self.hosts = self.root / "hosts"
        self.hosts.write_text("127.0.0.1 localhost\n127.0.1.1 gift-a\n")
        self.etc.chmod(0o644)
        self.hosts.chmod(0o644)
        self.hostname = self.root / "fake-hostname"
        self.hostname.write_text("#!/bin/sh\n[ \"$#\" = 0 ] || exit 1\nprintf 'gift-a\\n'\n")
        self.hostname.chmod(0o700)
        self.env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C",
                    "FIXTURE_CONFIG": str(self.config), "FIXTURE_POLICY": str(self.policy)}
        self.shell = ["sh"]
        if os.environ.get("FIRSTBOOT_TEST_BUSYBOX") == "1":
            bb = Path("/usr/bin/busybox")
            self.assertTrue(bb.is_file())
            bindir = self.root / "busybox-bin"
            bindir.mkdir()
            for applet in ("find", "id", "wc", "grep", "awk", "cat", "dirname"):
                (bindir / applet).symlink_to(bb)
            self.shell = [str(bb), "sh"]
            self.env["PATH"] = str(bindir) + ":" + self.env["PATH"]

    def tearDown(self):
        self.temp.cleanup()

    def run_guard(self, function, paths):
        return subprocess.run(
            [*self.shell, "-c", '. "$1" || exit 1; . "$2" || exit 1; metadata_tool=$3; shift 3; "$@"', "fixture",
             str(META), str(LIB), str(self.metadata_tool), function, *map(str, paths)],
            capture_output=True, env=self.env, check=False)

    def ssh(self):
        return self.run_guard("verify_stock_ssh_policy", [self.config, self.sshd, UID])

    def host(self):
        return self.run_guard("verify_stock_hostname", [
            self.hostname_file, self.boot, self.etc, self.hosts, self.hostname, UID])

    def assert_refused(self, result):
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, b"")

    def test_exact_key_only_effective_stock_policy(self):
        self.assertEqual(self.ssh().returncode, 0)
        self.policy.write_text(EXPECTED.replace("prohibit-password", "without-password"))
        self.assertEqual(self.ssh().returncode, 0)

    def test_no_password_or_keyboard_interactive_even_after_vendor_root_passwd(self):
        for old, new in [
            ("permitrootlogin prohibit-password", "permitrootlogin yes"),
            ("passwordauthentication no", "passwordauthentication yes"),
            ("kbdinteractiveauthentication no", "kbdinteractiveauthentication yes"),
            ("pubkeyauthentication yes", "pubkeyauthentication no"),
            ("hostbasedauthentication no", "hostbasedauthentication yes"),
            ("authenticationmethods publickey", "authenticationmethods password"),
        ]:
            with self.subTest(old=old):
                self.policy.write_text(EXPECTED.replace(old, new))
                self.assert_refused(self.ssh())
        self.policy.write_text(EXPECTED + "passwordauthentication yes\n")
        self.assert_refused(self.ssh())
        self.policy.write_text(EXPECTED.replace("kbdinteractiveauthentication no\n", ""))
        self.assert_refused(self.ssh())

    def test_untrusted_or_context_dependent_config_and_failed_tool_refuse(self):
        for text in ["Include /etc/ssh/sshd_config.d/*.conf\n",
                     "  Match User root\n PasswordAuthentication yes\n",
                     "iNcLuDe=/tmp/other\n"]:
            self.config.write_text(text)
            self.assert_refused(self.ssh())
        self.config.write_text("PasswordAuthentication no\n")
        self.config.chmod(0o666)
        self.assert_refused(self.ssh())
        self.config.chmod(0o600)
        self.sshd.chmod(0o777)
        self.assert_refused(self.ssh())
        self.sshd.chmod(0o700)
        self.root.chmod(0o777)
        self.assert_refused(self.ssh())
        self.root.chmod(0o700)
        self.env["FIXTURE_FAIL"] = "1"
        self.assert_refused(self.ssh())

    def test_stock_hostname_requires_all_vendor_written_and_kernel_state(self):
        self.assertEqual(self.host().returncode, 0)
        self.boot.write_text("old-name")
        self.assert_refused(self.host())
        self.boot.write_text("gift-a")
        self.etc.write_text("old-name")
        self.assert_refused(self.host())
        self.etc.write_text("gift-a")
        self.hosts.write_text("127.0.0.1 localhost # gift-a\n127.0.1.1 gift-aa\n")
        self.assert_refused(self.host())
        self.hosts.write_text("127.0.1.1 gift-a\n")
        self.hostname.write_text("#!/bin/sh\nprintf 'old-name\\n'\n")
        self.assert_refused(self.host())

    def test_protected_expected_hostname_symlinks_and_malformed_input_refuse(self):
        for value in ["gift-a\nother\n", "-gift\n", "gift.a\n", "gift-a\x00\n"]:
            self.hostname_file.write_text(value)
            self.assert_refused(self.host())
        self.hostname_file.write_text("gift-a\n")
        self.hostname_file.chmod(0o644)
        self.assert_refused(self.host())
        self.hostname_file.chmod(0o600)
        self.boot.unlink()
        self.boot.symlink_to(self.etc)
        self.assert_refused(self.host())


if __name__ == "__main__":
    unittest.main()
