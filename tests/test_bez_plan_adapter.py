"""Focused POSIX boundary tests; policy is exercised by real-engine fixtures."""
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "deploy/shared/bez-plan-adapter.sh"
RESPONSE = {"schema_version": 1, "family": "local_repair", "action": "repair",
            "target": "haos_tproxy_policy", "reason": "fixture", "state": {"reserved": True}}


class PlanAdapterTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = self.root / "planner"
        self.engine.write_text("#!/usr/bin/env python3\nimport json, os, sys\n"
            "if sys.argv[1:3] == ['sync-path', '--']:\n"
            " fixture = os.environ.get('BEZ_TEST_SYNC')\n"
            " if fixture: os.execv(fixture, [fixture, sys.argv[3]])\n"
            " fd = os.open(sys.argv[3], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)\n"
            " try: os.fsync(fd)\n"
            " finally: os.close(fd)\n"
            " print('bez.durable-path-sync.v1'); sys.exit(0)\n"
            "print(" + repr(json.dumps(RESPONSE)) + ")\n")
        self.engine.chmod(0o700)
        self.state = self.root / "state.json"
        self.effect = self.root / "effect"
        self.sync = None

    def tearDown(self):
        self.temp.cleanup()

    def invoke(self, script=None, timeout=1):
        env = dict(os.environ, BEZ_PLAN_BIN=str(self.engine), BEZ_PLAN_TIMEOUT=str(timeout),
                   HELPER=str(HELPER), STATE=str(self.state), EFFECT=str(self.effect), TMPDIR=str(self.root))
        if self.sync is not None:
            env["BEZ_TEST_SYNC"] = str(self.sync)
        return subprocess.run(["sh", "-c", script or
            '. "$HELPER"; if bez_plan_call local_repair "{}" "$STATE"; then printf yes >"$EFFECT"; fi'],
            env=env, text=True, capture_output=True, timeout=5)

    def test_reservation_precedes_effect(self):
        result = self.invoke('. "$HELPER"; bez_plan_call local_repair "{}" "$STATE" && '
                             'test "$(cat "$STATE")" = \'{"reserved":true}\' && printf yes >"$EFFECT"')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(self.state.read_text()), {"reserved": True})
        self.assertTrue(self.effect.exists())

    def test_posix_background_boundary_preserves_real_json_stdin(self):
        self.engine.write_text("#!/usr/bin/env python3\nimport json,sys\n"
            "assert json.load(sys.stdin) == {'nonce': 'request-survives-dash'}\n"
            "print('accepted-real-input')\n")
        result = self.invoke(' . "$HELPER"; printf \'%s\' \'{"nonce":"request-survives-dash"}\' | bez_plan_bounded "$BEZ_PLAN_BIN"')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "accepted-real-input")

    def test_directory_state_blocks_effect(self):
        self.state.mkdir()
        self.invoke()
        self.assertFalse(self.effect.exists(), "directory is not an installed state reservation")
        self.assertEqual(list(self.state.iterdir()), [])

    def test_symlink_state_blocks_effect_and_read(self):
        original = self.root / "original"
        original.write_text('{"old":true}')
        self.state.symlink_to(original)
        self.invoke()
        self.assertFalse(self.effect.exists())
        result = self.invoke('. "$HELPER"; bez_plan_state "$STATE"')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(original.read_text(), '{"old":true}')

    def test_empty_and_directory_state_reads_fail(self):
        self.state.write_text("")
        self.assertNotEqual(self.invoke('. "$HELPER"; bez_plan_state "$STATE"').returncode, 0)
        self.state.unlink()
        self.state.mkdir()
        self.assertNotEqual(self.invoke('. "$HELPER"; bez_plan_state "$STATE"').returncode, 0)

    def test_missing_engine_has_no_effect(self):
        self.engine.unlink()
        self.invoke()
        self.assertFalse(self.effect.exists())
        self.assertFalse(self.state.exists())

    def install_sync_fixture(self, body):
        self.sync = self.root / "sync-fixture"
        self.sync.write_text("#!/usr/bin/env python3\nimport os, pathlib, signal, sys, time\n" + body)
        self.sync.chmod(0o700)

    def test_old_busybox_global_sync_is_never_invoked(self):
        marker = self.root / "global-sync"
        old_sync = self.root / "sync"
        old_sync.write_text("#!/usr/bin/env python3\nimport pathlib\npathlib.Path(" + repr(str(marker)) + ").touch()\nprint('Usage: sync')\n")
        old_sync.chmod(0o700)
        result = self.invoke('PATH="' + str(self.root) + ':$PATH"; . "$HELPER"; '
                             'bez_plan_call local_repair "{}" "$STATE" && printf yes >"$EFFECT"')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.effect.exists())
        self.assertFalse(marker.exists())

    def test_engine_without_durable_sync_capability_withholds_effect(self):
        self.engine.write_text("#!/usr/bin/env python3\nprint(" + repr(json.dumps(RESPONSE)) + ")\n")
        self.invoke()
        self.assertFalse(self.effect.exists())
        self.assertFalse(self.state.exists())

    def test_file_sync_failure_withholds_effect(self):
        self.install_sync_fixture("sys.exit(1)\n")
        self.invoke()
        self.assertFalse(self.effect.exists())
        self.assertFalse(self.state.exists())

    def test_parent_sync_failure_retains_reservation_and_withholds_effect(self):
        self.install_sync_fixture("if pathlib.Path(sys.argv[1]).is_dir(): sys.exit(1)\n"
                                  "print('bez.durable-path-sync.v1')\n")
        self.invoke()
        self.assertFalse(self.effect.exists())
        self.assertEqual(json.loads(self.state.read_text()), {"reserved": True})

    def test_file_sync_deadline_is_bounded_and_child_reaped(self):
        pidfile = self.root / "sync.pid"
        self.install_sync_fixture("signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                                  + "pathlib.Path(" + repr(str(pidfile)) + ").write_text(str(os.getpid()))\n"
                                  + "time.sleep(30)\n")
        started = time.monotonic()
        self.invoke()
        self.assertLess(time.monotonic() - started, 4)
        self.assertFalse(self.effect.exists())
        with self.assertRaises(ProcessLookupError):
            os.kill(int(pidfile.read_text()), 0)

    def test_hung_engine_is_bounded_and_reaped(self):
        pidfile = self.root / "engine.pid"
        self.engine.write_text("#!/usr/bin/env python3\nimport os, signal, time\n"
                               "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                               + "open(" + repr(str(pidfile)) + ", 'w').write(str(os.getpid()))\n"
                               + "time.sleep(30)\n")
        started = time.monotonic()
        result = self.invoke()
        self.assertLess(time.monotonic() - started, 4)
        self.assertFalse(self.effect.exists())
        self.assertIn("shared planner failed", result.stderr)
        with self.assertRaises(ProcessLookupError):
            os.kill(int(pidfile.read_text()), 0)
        self.assertFalse(list(self.root.glob("bez-plan.*")), "owned helper scratch leaked")


if __name__ == "__main__":
    unittest.main()
