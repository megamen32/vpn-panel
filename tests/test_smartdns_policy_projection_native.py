#!/usr/bin/env python3
"""Exercise the actual standby policy projection without a resolver or live effects."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HELPER = Path(__file__).resolve().parents[1] / "deploy/haos/transparent-smart-edge-addon/rootfs/usr/bin/apply-smartdns-policy.py"
ENGINE = "BEZ_SMARTDNS_POLICY_PROJECTION_ENGINE"


class NativePolicyProjection(unittest.TestCase):
    def run_projection(self, folder, patch, engine=None, *, target=None):
        config = Path(folder) / "config.json"
        original = {"directDns": {"host": "1.1.1.1"}, "rules": ["old"],
                    "edgeAuth": {"fixture": "local-only"}, "localDefaultRoute": "local"}
        config.write_text(json.dumps(original if target is None else target))
        snapshot = config.read_bytes()
        env = os.environ.copy()
        env.pop(ENGINE, None)
        if engine is not None:
            env[ENGINE] = engine
        result = subprocess.run([sys.executable, str(HELPER), "--project-only", "--config", str(config)],
                                input=json.dumps(patch), env=env, text=True, capture_output=True, timeout=10)
        return result, snapshot, config.read_bytes()

    def test_selected_missing_native_engine_fails_without_writing(self):
        with tempfile.TemporaryDirectory() as work:
            result, before, after = self.run_projection(work, {"rules": [], "policyRevision": "a" * 64},
                                                        str(Path(work) / "absent"))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("policy projection engine", result.stderr)
            self.assertEqual(before, after)

    def test_native_full_entrypoint_matches_legacy_and_keeps_target_identity(self):
        engine = os.environ.get("BEZ_SMARTDNS_POLICY_TEST_PLANNER_BIN")
        if not engine:
            self.skipTest("requires built bez-plan")
        with tempfile.TemporaryDirectory() as work:
            for patch in (
                {"policyRevision": "a" * 64, "rules": ["FAKE"], "edgeAuth": {"fixture": "do-not-copy"}},
                {"rules": [], "policyRevision": "b" * 64, "defaultRoute": None,
                 "localDefaultRoute": "direct", "sync": {"enabled": False}, "directDns": {"host": "127.0.0.1"}},
                {"rules": [], "policyRevision": "NO"},
            ):
                with self.subTest(patch=patch):
                    legacy, before, expected = self.run_projection(work, patch)
                    native, old, actual = self.run_projection(work, patch, engine)
                    self.assertEqual((legacy.returncode, legacy.stdout, legacy.stderr, before, expected),
                                     (native.returncode, native.stdout, native.stderr, old, actual))
                    self.assertEqual(json.loads(actual)["edgeAuth"], {"fixture": "local-only"})

    def test_worker_sees_only_presence_not_values(self):
        with tempfile.TemporaryDirectory() as work:
            engine = Path(work) / "fixture-engine"
            witness = Path(work) / "worker-invoked"
            engine.write_text("#!/usr/bin/env python3\n"
                              "import json, sys\n"
                              "from pathlib import Path\n"
                              f"Path({str(witness)!r}).touch()\n"
                              "assert sys.argv[1:] == ['smartdns-policy-projection', '--json']\n"
                              "assert json.load(sys.stdin) == {'defaultRoute': True, 'localDefaultRoute': False, 'sync': False}\n"
                              "print(json.dumps(['rules', 'policyRevision', 'defaultRoute']))\n")
            engine.chmod(0o700)
            result, _, actual = self.run_projection(work, {"rules": ["secret-fixture"], "policyRevision": "a" * 64,
                                                            "defaultRoute": None, "arbitrary": "unknown"}, str(engine))
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertTrue(witness.exists())
            self.assertIsNone(json.loads(actual)["defaultRoute"])
            self.assertNotIn("arbitrary", json.loads(actual))


if __name__ == "__main__":
    unittest.main()
