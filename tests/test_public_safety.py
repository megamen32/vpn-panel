import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check-public-safety.py"
SPEC = importlib.util.spec_from_file_location("check_public_safety", SCRIPT)
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)
# Built from parts: the whole address would stop the check on this very file.
HOME = ".".join(["192", "168", "231", "17"])


class Rules(unittest.TestCase):
    def test_only_private_hosts_outside_the_examples_count(self):
        text = f"{HOME} 10.77.0.20 100.64.77.12 192.0.2.10 8.8.8.8 1.2.3 999.1.1.1 v{HOME}.5"
        self.assertEqual(check.private_addresses(text), {HOME})

    def test_added_lines_carry_their_place(self):
        diff = ("diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1,2 +4,2 @@\n old\n-gone\n+new\n"
                "diff --git a/y b/y\n--- /dev/null\n+++ b/y\n@@ -0,0 +1,2 @@\n+++ b/z\n+last\n")
        self.assertEqual(list(check.added_lines(diff)),
                         [("x", 5, "new"), ("y", 1, "++ b/z"), ("y", 2, "last")])

    def test_a_real_value_matches_whole_and_in_any_case(self):
        real = check.real_value_pattern({"values": {"example.com": "home-lab.test", "a": "tiny"}})
        self.assertTrue(real.search("https://api.HOME-LAB.test/x"))
        self.assertFalse(real.search("home-lab.testing tiny"))


class Change(unittest.TestCase):
    def run_check(self, text, message="Change", *args):
        with tempfile.TemporaryDirectory() as folder:
            env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}

            def git(*argv):
                return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.org", *argv],
                                      cwd=folder, env=env, check=True, capture_output=True, text=True).stdout.strip()
            git("init", "-q")
            Path(folder, "a").write_text("router 192.168.1.1\n")
            git("add", "."), git("commit", "-qm", "Start")
            base = git("rev-parse", "HEAD")
            Path(folder, "a").write_text("router 192.168.1.1\n" + text)
            git("commit", "-qam", message)
            values = Path(folder, "values.json")
            values.write_text(json.dumps({"values": {"example.com": "home-lab.test"}}))
            return subprocess.run([sys.executable, str(SCRIPT), "--base", base, *args],
                                  cwd=folder, env=env, capture_output=True, text=True)

    def test_a_known_address_passes_and_a_new_one_does_not(self):
        self.assertEqual(self.run_check("again 192.168.1.1\n").returncode, 0)
        refused = self.run_check(f"new {HOME}\n")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("a:2: new private network address", refused.stdout)
        self.assertNotIn(HOME, refused.stdout)

    def test_real_values_are_refused_in_lines_and_messages(self):
        for text, message in (("home-lab.test\n", "Change"), ("x\n", "Fix home-lab.test")):
            refused = self.run_check(text, message, "--values", "values.json")
            self.assertEqual(refused.returncode, 1, refused.stderr)
            self.assertIn("real value", refused.stdout)
            self.assertNotIn("home-lab", refused.stdout)


if __name__ == "__main__":
    unittest.main()
