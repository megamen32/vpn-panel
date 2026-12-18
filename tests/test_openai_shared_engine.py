"""Owned I/O fixtures around the real Rust CLI; no production network calls."""
import argparse
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "deploy/haos/transparent-smart-edge-addon/rootfs/usr/lib/bez/openai_route.py"
spec = importlib.util.spec_from_file_location("openai_shared_adapter", SOURCE)
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)


class OpenAiEngineFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = os.environ.get("BEZ_PLAN_BIN", "")
        if not cls.engine or not os.access(cls.engine, os.X_OK):
            raise RuntimeError("BEZ_PLAN_BIN must identify the built real Rust bez-plan executable")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.config = self.root / "runtime.json"
        self.config.write_text('{"fixture":"generation-one"}')
        self.digest = hashlib.sha256(self.config.read_bytes()).hexdigest()
        self.state = self.root / "openai-state.json"
        self.history = self.state.with_suffix(".bez-history.json")
        self.now = 2_000_000_000
        self.active = "current"
        self.puts = []
        self.gets = 0
        self.generation_drift = False
        self.failed_postcheck = False
        self.observations = {18101: (True, 500), 18102: (True, 600)}
        self.args = argparse.Namespace(clash="http://owned-fixture", config=self.config,
            state=self.state, expected_digest=self.digest, observe_only=False,
            invalid_topology=False, lanes=["current:18101", "reserve:18102"])

    def tearDown(self):
        self.temp.cleanup()

    def selector(self, _url, target=None):
        if target is None:
            self.gets += 1
            if self.generation_drift and self.gets == 2:
                self.config.write_text('{"fixture":"generation-two"}')
            return self.active
        saved = json.loads(self.history.read_text())["history"]
        self.assertEqual(saved["pending"]["target"], target, "effect ran before opaque reservation")
        if self.state.exists():
            self.assertNotEqual(json.loads(self.state.read_text()).get("action"), "switch-pending")
        self.puts.append(target)
        self.active = target

    def check(self, port):
        if self.failed_postcheck and port == 18102 and self.active == "reserve" and self.puts:
            return {"ok": False, "latency_ms": None}
        ok, ms = self.observations[port]
        return {"ok": ok, "latency_ms": ms if ok else None}

    def run_round(self):
        with patch.object(adapter, "selector", self.selector), patch.object(adapter, "check", self.check), \
             patch.object(adapter, "country", lambda _port: "DE"), \
             patch.object(adapter.time, "time", lambda: self.now), \
             patch.dict(os.environ, {"BEZ_PLAN_BIN": self.engine}), contextlib.redirect_stdout(io.StringIO()):
            adapter.run(self.args)
        return json.loads(self.state.read_text()) if self.state.exists() else None

    def seed_mature_history(self):
        rows = {tag: [[self.now - (101 - index) * 60, True, latency,
                       self.now - (101 - index) * 60, None, "unmeasured", None, None, None, True]
                      for index in range(100)]
                for tag, latency in (("current", 500), ("reserve", 600))}
        self.history.write_text(json.dumps({"runtime": self.digest,
                                           "history": {"at": self.now - 120, "rows": rows}}))

    def test_confirmed_failure_beats_mature_historical_reliability(self):
        self.seed_mature_history()
        self.observations[18101] = (False, None)
        report = self.run_round()
        self.assertEqual(self.puts, ["reserve"])
        self.assertTrue(report["available"])
        self.assertTrue(report["selection_verified"])
        self.assertIsNone(json.loads(self.history.read_text())["history"]["pending"])

    def test_unknown_observations_hold_without_inventing_failures(self):
        self.run_round()
        self.now += 60
        self.observations = {18101: (None, None), 18102: (None, None)}
        report = self.run_round()
        self.assertEqual(self.puts, [])
        self.assertEqual(report["chosen"], "current")
        self.assertEqual(report["all_fail_rounds"], 0)
        self.assertTrue(report["available"])

    def test_all_confirmed_failures_block_through_engine(self):
        self.observations = {18101: (False, None), 18102: (False, None)}
        report = self.run_round()
        self.assertEqual(self.puts, [adapter.BLOCK])
        self.assertFalse(report["available"])
        self.assertTrue(report["selection_verified"])
        self.assertEqual(report["all_fail_rounds"], 1)

    def test_failed_promotion_rolls_back_once_to_verified_old_route(self):
        self.observations = {18101: (True, 3000), 18102: (True, 1000)}
        self.run_round()
        self.assertEqual(self.puts, [])
        self.now += 60
        self.failed_postcheck = True
        report = self.run_round()
        self.assertEqual(self.puts, ["reserve", "current"])
        self.assertEqual(report["chosen"], "current")
        self.assertEqual(report["action"], "rollback")
        self.assertTrue(report["available"])

    def test_runtime_generation_change_withholds_effect(self):
        self.observations[18101] = (False, None)
        self.generation_drift = True
        report = self.run_round()
        self.assertEqual(self.puts, [])
        self.assertEqual(report["chosen"], "current")
        self.assertFalse(report["selection_verified"])

    def test_reservation_failure_and_missing_engine_have_no_effect(self):
        self.observations[18101] = (False, None)
        with patch.object(adapter, "write_state", side_effect=OSError("owned fixture write failure")):
            with self.assertRaises(OSError):
                self.run_round()
        self.assertEqual(self.puts, [])
        self.engine = str(self.root / "missing-engine")
        with self.assertRaises(FileNotFoundError):
            self.run_round()
        self.assertEqual(self.puts, [])

    def test_invalid_topology_is_typed_core_block_without_probing(self):
        self.args.invalid_topology, self.args.lanes = True, []
        with patch.object(adapter, "check", side_effect=AssertionError("unexpected probe")):
            report = self.run_round()
        self.assertEqual(self.puts, [adapter.BLOCK])
        self.assertEqual(report["reason"], "selector-readback-confirmed")

    def test_observe_only_is_read_only(self):
        self.observations[18101] = (False, None)
        self.args.observe_only = True
        self.assertIsNone(self.run_round())
        self.assertEqual(self.puts, [])
        self.assertFalse(self.history.exists())


if __name__ == "__main__":
    unittest.main()
