"""Actual shared-engine admission, persistence and bounded I/O fixtures."""
import importlib.util
import concurrent.futures
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location("geo_gateway_under_test", SCRIPTS / "proxy5_auto_gateway.py")
gateway = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gateway)
import geo_gateway_adapter as adapter
from telegram_gateway_adapter import TelegramGatewayAdapter


class GeoAdapterTests(unittest.TestCase):
    def setUp(self):
        self.now = 10_000.0

    def state(self, **kwargs):
        engine = os.environ.get("BEZ_AUTOHEAL_ENGINE")
        if not engine or not Path(engine).is_file():
            self.fail("Set BEZ_AUTOHEAL_ENGINE to the actual candidate shared Rust planner")
        return gateway.GeoState(engine=engine, clock=lambda: self.now, **kwargs)

    @staticmethod
    def candidate(ident="a", port=21200):
        return {"id": ident, "type": "vps", "country": "US", "host": "127.0.0.1", "port": port}

    def qualify(self, state, candidates):
        state.set_candidates(candidates)
        for item in candidates:
            self.assertTrue(state.record(item["id"], gateway.ProbeResult(True, 10, "US", "8.8.8.8")))

    def test_missing_engine_cannot_use_python_selection(self):
        state = gateway.GeoState(engine="/missing-owned-fixture/bez")
        state.set_candidates([{"id": "a", "type": "vps", "country": "US",
                               "host": "127.0.0.1", "port": 21200}])
        state.record("a", gateway.ProbeResult(True, 10, "US", "8.8.8.8"))
        self.assertEqual(state.choices(), [])
        self.assertFalse(state.status()["geoEngine"]["ready"])
        self.assertIsNotNone(state.status()["geoEngine"]["error"])

    def test_rejected_catalog_cannot_partially_replace_endpoint_identity(self):
        state = gateway.GeoState(engine="/missing-owned-fixture/bez")
        candidate = self.candidate()
        state.set_candidates([candidate])
        oversized = [self.candidate(str(index), 20000 + index) for index in range(1025)]
        with self.assertRaises(ValueError):
            state.set_candidates(oversized)
        self.assertEqual(state.candidates, {"a": candidate})
        self.assertEqual(set(state.planner.bindings), {"a"})

    def test_hot_path_is_io_free_and_expired_admission_is_withheld(self):
        state = self.state()
        self.qualify(state, [self.candidate()])
        with patch.object(state.planner, "runner", side_effect=AssertionError("hot path invoked engine")):
            for _ in range(50):
                self.assertEqual([item["id"] for item in state.choices()], ["a"])
                self.assertTrue(state.status()["ready"])
            self.now += 1800.001
            self.assertEqual(state.choices(), [])
            self.assertFalse(state.status()["geoEngine"]["ready"])
        state._plan("view")
        self.assertEqual(state.choices(), [])
        self.assertTrue(state.status()["geoEngine"]["ready"])

    def test_failed_record_blocks_old_choice_until_core_accepts_new_failure(self):
        state = self.state()
        a, b = self.candidate(), self.candidate("b", 21201)
        self.qualify(state, [a, b])
        with patch.object(state.planner, "runner", side_effect=OSError("owned fixture")):
            self.assertTrue(state.mark_failed(a))
            self.assertFalse(state.drain_failures())
            self.assertEqual([item["id"] for item in state.choices()], ["b"])
            self.assertFalse(state.status()["ready"])
        state.set_candidates([a, b])
        self.assertEqual([item["id"] for item in state.choices()], ["b"])
        self.assertEqual(state.scores["a"]["history"], [1, 0])

    def test_failed_sample_holds_only_a_still_valid_unchanged_core_plan(self):
        state = self.state()
        self.qualify(state, [self.candidate()])
        with patch.object(state.planner, "runner", side_effect=OSError("owned fixture")):
            state._plan("sample")
            self.assertEqual([item["id"] for item in state.choices()], ["a"])
            self.now -= 1
            self.assertEqual(state.choices(), [])
            self.now += 1802
            self.assertEqual(state.choices(), [])

    def test_late_old_endpoint_results_cannot_qualify_or_fail_its_replacement(self):
        state = self.state()
        old, new = self.candidate(), self.candidate(port=21201)
        self.qualify(state, [old])
        self.assertTrue(state.mark_failed(old))
        self.assertEqual(state.choices(), [])
        state.set_candidates([new])
        self.assertEqual(state.planner.revoked, {})
        stale = state._observation(old, gateway.ProbeResult(True, 1, "US", "8.8.8.8"))
        self.assertTrue(state._record([stale]))
        self.assertEqual(state.choices(), [])
        self.assertTrue(state.record("a", gateway.ProbeResult(True, 20, "US", "8.8.8.8")))
        self.assertFalse(state.mark_failed(old))
        self.assertEqual(state.choices(), [new])
        with patch.object(state.planner, "runner", side_effect=OSError("owned fixture")):
            state.mark_failed(old)
            self.assertEqual(state.choices(), [new])

    def test_probe_started_before_connection_failure_cannot_resurrect_route(self):
        state = self.state()
        candidate = self.candidate()
        self.qualify(state, [candidate])
        snapshot = {"last_sync_at": self.now, "addresses": []}
        def late_probe(item):
            self.assertTrue(state.mark_failed(item))
            return gateway.ProbeResult(True, 1, "US", "8.8.8.8")
        with patch.object(gateway, "load_vps", return_value=[candidate]), \
             patch.object(gateway.urllib.request, "urlopen", return_value=io.StringIO(json.dumps(snapshot))), \
             patch.object(gateway, "probe_candidate", side_effect=late_probe):
            state.refresh()
        self.assertEqual(state.choices(), [])
        self.assertEqual(state.scores["a"]["history"], [1, 0])

    def test_two_real_same_millisecond_measurements_are_distinct_but_replay_is_not(self):
        state = self.state()
        candidate = self.candidate()
        state.set_candidates([candidate])
        sample = state._observation(candidate, gateway.ProbeResult(True, 10, "US", "8.8.8.8"))
        state._record([sample])
        state.record("a", gateway.ProbeResult(True, 20, "US", "8.8.8.8"))
        state._record([sample])
        self.assertEqual(state.scores["a"]["history"], [1, 1])
        self.assertEqual(state.scores["a"]["latency_ms"], 13)

    def test_large_legacy_pool_uses_four_mebibyte_contract_and_preserves_core_state(self):
        candidates = [{"id": f"p{index:03}", "type": "proxy5", "country": "US",
                       "host": f"8.8.{index // 250}.{index % 250 + 1}", "port": 8080}
                      for index in range(440)]
        legacy = {"version": 1, "candidates": candidates, "updated": self.now,
                  "selected": {"US": "p439", "WORLD": "p439"},
                  "scores": {item["id"]: {"history": [1] * 20, "last_success": self.now,
                                           "last_checked": self.now, "latency_ms": 100,
                                           "country": "US", "ok": True} for item in candidates}}
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "cache.json"
            path.write_text(json.dumps(legacy))
            state = self.state(state_file=str(path), sample_size=24)
            self.assertEqual(state.choices()[0]["id"], "p439")
            self.assertGreater(len(json.dumps(state.planner.cached).encode()), 256 * 1024)
            sample = state._plan("sample")
            self.assertLessEqual(len(sample["probes"]), 120)
            self.assertIn("p439", sample["probes"])
            state.save()
            self.assertIn("geo_core_state", json.loads(path.read_text()))
            restored = self.state(state_file=str(path))
            self.assertEqual(restored.cursor, state.cursor)
            self.assertEqual(restored.scores, state.scores)
            self.assertEqual(restored.choices(), state.choices())

    def test_corrupt_new_state_cannot_fall_back_to_older_positive_projection(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "cache.json"
            state = self.state(state_file=str(path))
            self.qualify(state, [self.candidate()])
            saved = json.loads(path.read_text())
            saved["geo_core_state"]["scores"]["a"]["last_success_ms"] = "invalid"
            path.write_text(json.dumps(saved))
            restored = self.state(state_file=str(path))
            self.assertEqual(restored.choices(), [])
            self.assertTrue(restored.status()["geoEngine"]["ready"])

    def test_active_geo_path_never_uses_legacy_python_tier_function(self):
        state = self.state()
        with patch.object(gateway, "failover_tier", side_effect=AssertionError("duplicate policy")):
            self.qualify(state, [self.candidate("to-de-httpupgrade")])
            self.assertTrue(state.status()["ready"])
            self.assertTrue(state.choices())

    def test_planner_process_output_and_pipe_lifetime_are_bounded(self):
        with tempfile.TemporaryDirectory() as temporary:
            engine = Path(temporary) / "fixture-engine"
            engine.write_text("#!" + sys.executable + "\nimport sys\nsys.stdout.write('x' * (4 * 1024 * 1024 + 1))\n")
            engine.chmod(0o700)
            with self.assertRaisesRegex(ValueError, "response exceeds"):
                adapter.run_plan(str(engine), {}, timeout=2)
            engine.write_text("#!" + sys.executable + "\nimport time\ntime.sleep(10)\n")
            started = time.monotonic()
            with self.assertRaises(subprocess.TimeoutExpired):
                adapter.run_plan(str(engine), {}, timeout=0.1)
            self.assertLess(time.monotonic() - started, 1)

    def test_successful_response_cannot_hide_early_stdin_close(self):
        with tempfile.TemporaryDirectory() as temporary:
            engine = Path(temporary) / "fixture-engine"
            engine.write_text("#!" + sys.executable + "\nimport os,sys\nos.close(0)\nsys.stdout.write('{}')\n")
            engine.chmod(0o700)
            with self.assertRaisesRegex(ValueError, "input.*closed"):
                adapter.run_plan(str(engine), {"fixture": "x" * (1024 * 1024)}, timeout=2)

    def test_invalid_json_after_exit_never_signals_a_reaped_process_group(self):
        with tempfile.TemporaryDirectory() as temporary:
            engine = Path(temporary) / "fixture-engine"
            engine.write_text("#!" + sys.executable + "\nimport sys\nsys.stdin.read()\nprint('{',flush=True)\n")
            engine.chmod(0o700)
            with patch.object(adapter.os, "killpg") as kill:
                with self.assertRaises(json.JSONDecodeError):
                    adapter.run_plan(str(engine), {}, timeout=2)
            kill.assert_not_called()

    def test_concurrent_failed_connects_queue_without_ipc_and_owner_drains_once(self):
        state = self.state()
        a, b = self.candidate(), self.candidate("b", 21201)
        self.qualify(state, [a, b])
        with patch.object(state.planner, "runner", side_effect=OSError("request path must not invoke engine")) as call:
            with concurrent.futures.ThreadPoolExecutor(max_workers=16) as executor:
                queued = list(executor.map(state.mark_failed, [a] * gateway.MAX_CLIENTS))
            self.assertEqual(call.call_count, 0)
        self.assertTrue(all(queued))
        self.assertEqual([item["id"] for item in state.choices()], ["b"])
        self.assertTrue(state.failure_event.is_set())
        with patch.object(state.planner, "runner", wraps=adapter.run_plan) as call:
            self.assertTrue(state.drain_failures())
            self.assertEqual(call.call_count, 1)
        self.assertEqual(state.scores["a"]["history"], [1, 0])
        self.assertEqual([item["id"] for item in state.choices()], ["b"])

    def test_pending_failure_during_slow_probe_preserves_other_rust_admissions(self):
        state = self.state()
        candidates = [{**self.candidate(ident, 21200 + index), "country": country, "failoverTier": tier}
                      for index, (ident, country, tier) in enumerate((("us", "US", 1), ("de", "DE", 2), ("fi", "FI", 0)))]
        state.set_candidates(candidates)
        for item in candidates:
            state.record(item["id"], gateway.ProbeResult(True, 10, item["country"], "8.8.8.8"))
        # Exercise the actual Telegram cached-admission guards. Protocol probes
        # are a separate real-native fixture; this test holds only geo I/O.
        telegram = TelegramGatewayAdapter(state.planner.engine,
            SCRIPTS.parent / "deploy/server-88/telegram-transparent-lane.json", clock=lambda: self.now)
        order = list(state.planner.cached["choices"]["WORLD"])
        self.assertEqual(order, ["fi", "us", "de"])
        telegram.plan = {"schema_version": 1, "selected": order[0], "eligible": order, "reason": "hold_healthy"}
        telegram.identities = {item["id"]: dict(item) for item in candidates}
        telegram.observations = {item["id"]: {"ok": True, "at": self.now, "streak": 2, "latency_ms": 10}
                                 for item in candidates}
        state.telegram = telegram
        entered, release, failures = threading.Event(), threading.Event(), []
        def slow_probe(item):
            if item["id"] == "us":
                entered.set()
                if not release.wait(5):
                    raise RuntimeError("owned probe fixture was not released")
            return gateway.ProbeResult(True, 10, item["country"], "8.8.8.8")
        def refresh():
            try:
                state.refresh()
            except BaseException as error:
                failures.append(error)
        with patch.object(gateway, "load_vps", return_value=candidates), \
             patch.object(gateway.urllib.request, "urlopen", return_value=io.StringIO(json.dumps({"last_sync_at": self.now, "addresses": []}))), \
             patch.object(gateway, "probe_candidate", side_effect=slow_probe), \
             patch.object(state, "refresh_telegram"), \
             patch.object(state.planner, "runner", wraps=adapter.run_plan) as invoke:
            owner = threading.Thread(target=refresh)
            owner.start()
            try:
                self.assertTrue(entered.wait(2))
                calls, expiry = invoke.call_count, state.planner.cached["valid_until_ms"]
                self.assertTrue(state.mark_failed(candidates[0]))
                self.assertEqual(state.choices("US"), [])
                self.assertEqual([x["id"] for x in state.choices("DE")], ["de"])
                self.assertEqual([x["id"] for x in state.choices("FI")], ["fi"])
                self.assertEqual([x["id"] for x in state.choices("WORLD")], ["fi", "de"])
                self.assertEqual([x["id"] for x in state.choices(host="149.154.167.51")], ["fi", "de"])
                status = state.status()
                self.assertFalse(status["groups"]["US"]["ready"])
                self.assertTrue(status["groups"]["DE"]["ready"] and status["groups"]["FI"]["ready"])
                self.assertTrue(status["telegram"]["ready"])
                self.assertEqual(status["telegram"]["selected"], "fi")
                self.assertTrue(status["geoEngine"]["pendingDecision"])
                self.assertEqual(state.planner.cached["valid_until_ms"], expiry)
                self.assertEqual(invoke.call_count, calls)
            finally:
                release.set()
                owner.join(5)
        self.assertFalse(owner.is_alive())
        self.assertEqual(failures, [])
        self.assertFalse(state.scores["us"]["ok"])
        self.assertEqual(state.scores["us"]["history"], [1, 0])
        self.assertEqual(state.choices("US"), [])
        self.assertFalse(state.status()["geoEngine"]["pendingDecision"])

    def test_unaccepted_positive_cannot_clear_a_pending_negative_admission(self):
        state = self.state()
        a, b = self.candidate(), self.candidate("b", 21201)
        self.qualify(state, [a, b])
        state.mark_failed(a)
        with patch.object(state.planner, "runner", side_effect=OSError("owned fixture")):
            self.assertFalse(state.record("a", gateway.ProbeResult(True, 10, "US", "8.8.8.8")))
            self.assertEqual([item["id"] for item in state.choices()], ["b"])
        self.assertTrue(state.drain_failures())
        self.assertEqual([item["id"] for item in state.choices()], ["a", "b"])
        self.assertEqual(state.planner.revoked, {})

    def test_failure_events_do_not_multiply_network_refresh_or_watchdog_heartbeats(self):
        now, waits = [0.0], []
        def wait(timeout):
            waits.append(timeout)
            if len(waits) == 1:
                now[0] = 1.0
                return True
            if len(waits) == 2:
                now[0] = 2.0
                return True
            if len(waits) == 3:
                now[0] = 30.0
                return False
            raise KeyboardInterrupt
        state = SimpleNamespace(failure_event=SimpleNamespace(wait=wait, clear=Mock()),
                                drain_failures=Mock(return_value=True), refresh=Mock(return_value=1),
                                refresh_error=None)
        with patch.object(gateway.time, "monotonic", side_effect=lambda: now[0]), \
             patch.object(gateway.time, "sleep", side_effect=AssertionError("unresponsive periodic sleep")), \
             patch.object(gateway, "notify_watchdog") as notify:
            with self.assertRaises(KeyboardInterrupt):
                gateway.refresh_forever(state, "fixture-config")
        state.refresh.assert_called_once_with("fixture-config")
        notify.assert_called_once_with()
        self.assertEqual(waits, [30.0, 29.0, 28.0, 30.0])

    def test_failed_owner_drain_does_not_repeat_for_each_event_before_periodic_retry(self):
        now, count = [0.0], [0]
        def wait(_timeout):
            count[0] += 1
            if count[0] <= 3:
                now[0] = float(count[0])
                return True
            if count[0] == 4:
                now[0] = 30.0
                return False
            raise KeyboardInterrupt
        state = SimpleNamespace(failure_event=SimpleNamespace(wait=wait, clear=Mock()),
                                drain_failures=Mock(return_value=False), refresh=Mock(return_value=1),
                                refresh_error=None)
        with patch.object(gateway.time, "monotonic", side_effect=lambda: now[0]), \
             patch.object(gateway, "notify_watchdog") as notify:
            with self.assertRaises(KeyboardInterrupt):
                gateway.refresh_forever(state)
        state.drain_failures.assert_called_once_with()
        state.refresh.assert_called_once_with(None)
        notify.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
