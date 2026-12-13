"""Actual installer shell with private router I/O and the real Rust executable."""
import hashlib
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/deploy-router-planner.sh"
HELPER = ROOT / "deploy/shared/bez-plan-adapter.sh"

MOCK = r'''import json,os,pathlib,re,shutil,subprocess,sys
root=pathlib.Path(os.environ['ROUTER_PLANNER_FIXTURE_ROOT']); command,*args=sys.argv[1:]
with (root/'calls.jsonl').open('a') as log:log.write(json.dumps([command,*args])+'\n')
prefixes=['/tmp/bez-plan-release-','/usr/lib/vpn-panel','/usr/bin/bez-plan','/usr/bin',
          '/root/vpn-panel-autoheal','/etc/sysupgrade.conf','/var/lock',
          '/lib/libgcc_s.so.1','/lib/ld-musl-mipsel-sf.so.1']
pattern='|'.join(re.escape(p) for p in sorted(prefixes,key=len,reverse=True))
def relocate(value):return re.sub(pattern,lambda m:str(root/'router')+m.group(),value)
if command=='ssh':
 while args and args[0]=='-o':args=args[2:]
 assert args.pop(0)=='owned-router'
 if args[:2]==['sh','-s']:
  body=relocate(sys.stdin.read())
  sys.exit(subprocess.run(['/bin/sh',*[relocate(arg) for arg in args[1:]]],input=body,text=True).returncode)
 assert len(args)==1
 sys.exit(subprocess.run(['/bin/sh','-c',relocate(args[0])],stdin=sys.stdin).returncode)
if command=='scp':
 assert args.pop(0)=='-O'
 while args and args[0]=='-o':args=args[2:]
 host,target=args.pop().split(':',1);assert host=='owned-router'
 target=pathlib.Path(relocate(target));assert target.is_relative_to(root)
 for name in args:shutil.copy2(name,target/pathlib.Path(name).name)
 if (root/'tamper-staged-receipt').exists():
  path=target/'build-receipt.json';receipt=json.loads(path.read_text());receipt['source_revision']='f'*40;path.write_text(json.dumps(receipt))
 if (root/'drift-live-receipt').exists():
  (root/'router/usr/lib/vpn-panel/planner-build-receipt.json').write_text('later receipt owner\n')
 sys.exit(0)
if command=='uname':print('mips');sys.exit(0)
if command=='flock':
 # Match the actual OpenWrt BusyBox interface while retaining real kernel locks.
 if len(args)!=2 or args[0] not in ('-n','-u') or not args[1].isdigit():sys.exit(2)
 os.execv(os.environ['ROUTER_PLANNER_REAL_FLOCK'],['flock',*args])
if command=='jsonfilter':
 path=pathlib.Path(args[args.index('-i')+1]);value=json.loads(path.read_text());key=args[args.index('-e')+1][2:]
 if path.name=='installed.json' and (root/'fail-installed-admission').exists():
  if (root/'replace-receipt-before-rollback').exists():
   (root/'router/usr/lib/vpn-panel/planner-build-receipt.json').write_text('later receipt owner\n')
  print('invalid-installed-source');sys.exit(0)
 if key.endswith('[*]'):
  for item in value[key[:-3]]:print(item)
 else:print(value[key])
 sys.exit(0)
raise SystemExit('unexpected mock command '+command)
'''


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else "absent"


class RouterPlannerDeployTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        value = os.environ.get("BEZ_PLAN_BIN")
        if not value or not Path(value).is_file():
            raise RuntimeError("Set BEZ_PLAN_BIN to the actual candidate Rust planner; this gate cannot skip")
        cls.engine = Path(value).resolve()
        result = subprocess.run([str(cls.engine), "engine-version", "--json"],
                                check=True, capture_output=True, text=True, timeout=5)
        metadata = json.loads(result.stdout)
        cls.revision = metadata.get("source_revision", "")
        if not re.fullmatch("[0-9a-f]{40}", cls.revision):
            raise RuntimeError("Router release fixture requires a source-tagged real Rust planner")
        if "durable_path_sync" not in metadata.get("capabilities", []):
            raise RuntimeError("Candidate Rust planner lacks the real durability boundary")

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="bez-router-installer-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.artifact = self.root / "artifact"
        self.artifact.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        (self.root / "mock.py").write_text(MOCK)
        self.flock = shutil.which("flock")
        self.assertIsNotNone(self.flock)
        for name in ("ssh", "scp", "uname", "jsonfilter", "flock"):
            path = self.bin / name
            path.write_text('#!/bin/sh\nexec python3 "$ROUTER_PLANNER_FIXTURE_ROOT/mock.py" ' + name + ' "$@"\n')
            path.chmod(0o700)
        for name in ("tmp", "usr/bin", "usr/lib/vpn-panel", "root", "etc", "var/lock", "lib"):
            (self.root / "router" / name).mkdir(parents=True, exist_ok=True)
        for name in ("libgcc_s.so.1", "ld-musl-mipsel-sf.so.1"):
            (self.root / "router/lib" / name).touch()
        self.binary = self.root / "router/usr/bin/bez-plan"
        self.helper = self.root / "router/usr/lib/vpn-panel/plan-adapter.sh"
        self.receipt = self.root / "router/usr/lib/vpn-panel/planner-build-receipt.json"
        shutil.copy2(self.engine, self.artifact / "bez-plan")
        shutil.copy2(HELPER, self.artifact / "plan-adapter.sh")
        self.source_receipt = self.artifact / "build-receipt.json"
        self.source_receipt.write_text(json.dumps({
            "schema": "bez.router-planner-build.v1", "target": "mipsel-unknown-linux-musl",
            "source_revision": self.revision, "binary_sha256": sha(self.artifact / "bez-plan"),
            "helper_sha256": sha(self.artifact / "plan-adapter.sh")}, sort_keys=True) + "\n")

    def expected(self):
        return [sha(path) for path in (self.binary, self.helper, self.receipt)]

    def previous(self):
        for path, content in ((self.binary, "previous executable\n"),
                              (self.helper, "previous helper\n"), (self.receipt, "previous receipt\n")):
            path.write_text(content)
        return self.expected()

    def run_installer(self, expected=None, mode="--apply"):
        return subprocess.run(["bash", str(SCRIPT), mode, str(self.artifact), *(expected or self.expected())],
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20,
                              env={**os.environ, "PATH": str(self.bin) + os.pathsep + os.environ["PATH"],
                                   "BEZ_ROUTER_REMOTE": "owned-router", "ROUTER_PLANNER_FIXTURE_ROOT": str(self.root),
                                   "ROUTER_PLANNER_REAL_FLOCK": self.flock})

    def test_busy_lock_wait_is_bounded_and_free_descriptor_remains_exclusive(self):
        body = re.search(r"\nlock_wait\(\) \{\n.*?\n\}", SCRIPT.read_text(), re.S).group(0)
        other = ROOT / "scripts/router-controller-update.sh"
        self.assertEqual(body, re.search(r"\nlock_wait\(\) \{\n.*?\n\}", other.read_text(), re.S).group(0))
        lock = self.root / "contention.lock"
        with lock.open("w") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            started = time.monotonic()
            result = subprocess.run(["sh", "-c", body + '\nexec 8>"$1"\nlock_wait 1 8\n',
                                     "lock-test", str(lock)], capture_output=True, text=True, timeout=4)
            elapsed = time.monotonic() - started
            self.assertNotEqual(result.returncode, 0, result.stderr)
            self.assertGreaterEqual(elapsed, 0.9)
            self.assertLess(elapsed, 3.5)
        result = subprocess.run(["sh", "-c", body + '\nset -e\nexec 8>"$1"\nlock_wait 0 8\n'
                                 'exec 9>"$1"\nif flock -n 9; then exit 3; fi\n'
                                 'flock -u 8\nflock -n 9\n', "lock-test", str(lock)],
                                capture_output=True, text=True, timeout=3)
        self.assertEqual(result.returncode, 0, result.stderr)

    def assert_installed(self):
        self.assertEqual(self.binary.read_bytes(), (self.artifact / "bez-plan").read_bytes())
        self.assertEqual(self.helper.read_bytes(), (self.artifact / "plan-adapter.sh").read_bytes())
        self.assertEqual(self.receipt.read_bytes(), self.source_receipt.read_bytes())

    def test_exact_native_bundle_installs_and_is_idempotent_only_with_its_receipt(self):
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_installed()
        self.assertIn("receipt=" + sha(self.source_receipt), result.stdout)
        backups = list((self.root / "router/root/vpn-panel-autoheal").iterdir())
        result = self.run_installer(["absent", "absent", "absent"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("already installed", result.stdout)
        self.assertEqual(list((self.root / "router/root/vpn-panel-autoheal").iterdir()), backups)
        self.assert_installed()

    def test_receipt_changed_after_local_admission_fails_before_target_replacement(self):
        expected = self.previous()
        (self.root / "tamper-staged-receipt").touch()
        result = self.run_installer(expected)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.expected(), expected)
        self.assertFalse((self.root / "router/root/vpn-panel-autoheal").exists())

    def test_existing_receipt_drift_is_part_of_the_same_target_cas(self):
        expected = self.previous()
        (self.root / "drift-live-receipt").touch()
        result = self.run_installer(expected)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("receipt changed since review", result.stderr)
        self.assertEqual(self.expected()[:2], expected[:2])
        self.assertEqual(self.receipt.read_text(), "later receipt owner\n")
        self.assertFalse((self.root / "router/root/vpn-panel-autoheal").exists())

    def test_matching_executable_and_helper_cannot_hide_a_changed_receipt(self):
        self.assertEqual(self.run_installer().returncode, 0)
        expected = self.expected()
        self.receipt.write_text("different receipt owner\n")
        result = self.run_installer(expected)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("already installed", result.stdout)
        self.assertEqual(self.receipt.read_text(), "different receipt owner\n")

    def test_reviewed_absent_receipt_can_be_repaired_for_an_existing_pair(self):
        shutil.copy2(self.artifact / "bez-plan", self.binary)
        shutil.copy2(self.artifact / "plan-adapter.sh", self.helper)
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("already installed", result.stdout)
        self.assert_installed()

    def test_receipt_source_symlink_and_fifo_are_rejected_before_transport(self):
        original = self.source_receipt.read_bytes()
        self.source_receipt.unlink()
        backing = self.root / "receipt-original.json"
        backing.write_bytes(original)
        for kind in ("symlink", "fifo"):
            with self.subTest(kind=kind):
                if kind == "symlink":
                    self.source_receipt.symlink_to(backing)
                else:
                    os.mkfifo(self.source_receipt, 0o600)
                result = self.run_installer()
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.root / "calls.jsonl").exists(), "invalid source must fail before SSH")
                self.source_receipt.unlink()

    def test_failed_install_restores_the_original_receipt_with_the_bundle(self):
        expected = self.previous()
        (self.root / "fail-installed-admission").touch()
        result = self.run_installer(expected)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.expected(), expected)
        self.assertIn("rollback evidence=", result.stderr)

    def test_rollback_preserves_a_later_receipt_owner(self):
        expected = self.previous()
        (self.root / "fail-installed-admission").touch()
        (self.root / "replace-receipt-before-rollback").touch()
        result = self.run_installer(expected)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.expected()[:2], expected[:2])
        self.assertEqual(self.receipt.read_text(), "later receipt owner\n")


if __name__ == "__main__":
    unittest.main()
