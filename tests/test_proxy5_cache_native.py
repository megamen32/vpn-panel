import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import proxy5_auto_gateway as gateway
from proxy5_cache_health_oracle import old_health


def entry(ident, **overrides):
    return {"id": ident, "type": "vps", "country": "US", "host": "127.0.0.1",
            "port": 22001, **overrides}


def score(**overrides):
    return {"history": [0, 1], "last_success": 90, "last_checked": 95,
            "latency_ms": 33.25, "country": "US", "ok": True, **overrides}


def cache():
    candidates = [entry("keep"), entry("duplicate"), entry("duplicate"), entry("old"),
                  entry("latency"), entry("country"), entry("malformed"), entry("cold"),
                  entry("private-proxy", type="proxy5")]
    scores = {
        "keep": score(history=[0] * 21 + [1], ignored="fixture-secret-like-data"),
        "duplicate": score(),
        "old": score(last_success=96, last_checked=95),
        "latency": score(latency_ms=60000),
        "country": score(country="RU"),
        "malformed": score(history=[True] + [1] * 22),
        "cold": {"history": [], "last_success": 0, "country": None, "latency_ms": None, "ok": False},
        "private-proxy": score(),
    }
    return {"version": 1, "candidates": candidates, "scores": scores,
            "selected": {"US": "keep", "DE": "duplicate", "WORLD": "cold", "ignored": "keep"},
            "updated": 98}


def restore_from_file(engine=None, data=None, *, default_engine="/fixture/non-network-engine"):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "legacy-cache.json"
        path.write_text(json.dumps(cache() if data is None else data))
        environment = {"BEZ_PROXY5_CACHE_ENGINE": str(engine)} if engine is not None else {}
        with mock.patch.dict(gateway.os.environ, environment, clear=True), mock.patch.object(gateway.GeoState, "_plan") as plan:
            obj = gateway.GeoState(state_file=str(path), engine=default_engine, clock=lambda: 100)
            plan.assert_called_once_with("view")
            return obj.candidates, obj.planner.state


class Proxy5CacheNativeTest(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("BEZ_PROXY5_CACHE_TEST_PLANNER_BIN"), "fixture requires the candidate Rust planner")
    def test_default_restores_valid_legacy_health_using_installed_engine(self):
        engine = os.environ["BEZ_PROXY5_CACHE_TEST_PLANNER_BIN"]
        with mock.patch.object(gateway.subprocess, "run", wraps=gateway.subprocess.run) as record:
            candidates, state = restore_from_file(default_engine=engine)
        record.assert_called_once()
        self.assertEqual(record.call_args.args[0], [engine, "proxy5-cache-health", "--json"])
        self.assertEqual(set(state["scores"]), {"keep", "cold"})
        self.assertEqual(state["selected"], {"US": "keep", "DE": None, "FI": None, "WORLD": "cold"})
        self.assertEqual(len(state["scores"]["keep"]["history"]), 20)
        self.assertEqual(state["updated_ms"], 98000)
        self.assertNotIn("duplicate", candidates)

    def test_missing_installed_engine_does_not_restore_stale_health(self):
        candidates, state = restore_from_file()
        self.assertIn("keep", candidates)
        self.assertEqual(state["scores"], {})
        self.assertEqual(state["updated_ms"], None)

    def test_malformed_installed_reply_keeps_candidates_but_no_health(self):
        for response in (b"[]", b'{"scores":{},"selected":{"US":"0"}}', b'{"scores":{"outside":{}},"selected":{}}'):
            with self.subTest(response=response), mock.patch.object(
                gateway.subprocess, "run", return_value=mock.Mock(stdout=response)
            ):
                candidates, state = restore_from_file()
                self.assertIn("keep", candidates)
                self.assertEqual(state["scores"], {})
                self.assertIsNone(state["updated_ms"])

    @unittest.skipUnless(os.environ.get("BEZ_PROXY5_CACHE_TEST_PLANNER_BIN"), "fixture requires the candidate Rust planner")
    def test_default_worker_keeps_long_ids_and_validates_entire_history(self):
        engine = os.environ["BEZ_PROXY5_CACHE_TEST_PLANNER_BIN"]
        data = cache()
        long_id = "very-long-" + "🚀" * 8000
        data["candidates"].append(entry(long_id))
        data["scores"][long_id] = score()
        data["selected"]["FI"] = long_id
        with mock.patch.object(gateway.subprocess, "run", wraps=gateway.subprocess.run) as record:
            _, state = restore_from_file(data=data, default_engine=engine)
        self.assertIn(long_id, state["scores"])
        self.assertEqual(state["selected"]["FI"], long_id)
        self.assertNotIn("malformed", state["scores"])
        record.assert_called_once()
        payload = json.loads(record.call_args.kwargs["input"])
        self.assertNotIn(long_id, payload["ids"])
        self.assertTrue(all(ident.isdecimal() for ident in payload["ids"]))

    def test_selected_missing_native_engine_does_not_restore_stale_health(self):
        candidates, state = restore_from_file("/fixture/does-not-exist")
        self.assertIn("keep", candidates)
        self.assertEqual(state["scores"], {})
        self.assertEqual(state["updated_ms"], None)


    @unittest.skipUnless(os.environ.get("BEZ_PROXY5_CACHE_TEST_PLANNER_BIN"), "fixture requires the candidate Rust planner")
    def test_native_restores_only_identical_valid_legacy_health(self):
        engine = os.environ["BEZ_PROXY5_CACHE_TEST_PLANNER_BIN"]
        data = cache()
        data["candidates"].extend([entry("overflow"), entry("future"), entry("negative")])
        data["scores"].update({
            "overflow": score(last_success=10**400),
            "future": score(last_checked=101),
            "negative": score(latency_ms=-1),
        })
        with mock.patch.object(gateway, "native_geo_cache_health", side_effect=lambda _, candidates, data, now, **kw: old_health(candidates, data, now)):
            expected = restore_from_file(data=data)
        self.assertEqual(set(expected[1]["scores"]), {"keep", "cold"})
        self.assertEqual(expected[1]["selected"], {"US": "keep", "DE": None, "FI": None, "WORLD": "cold"})
        self.assertEqual(len(expected[1]["scores"]["keep"]["history"]), 20)
        with mock.patch.object(gateway.subprocess, "run", wraps=gateway.subprocess.run) as record:
            self.assertEqual(restore_from_file(engine, data), expected)
        record.assert_called_once()
        self.assertEqual(record.call_args.args[0], [engine, "proxy5-cache-health", "--json"])
        payload = json.loads(record.call_args.kwargs["input"])
        self.assertNotIn("private-proxy", payload["ids"])
        self.assertNotIn("duplicate", payload["scores"])
        self.assertNotIn("fixture-secret-like-data", json.dumps(payload))
        self.assertNotIn("127.0.0.1", json.dumps(payload))

    def test_authoritative_modern_state_never_enters_legacy_worker(self):
        with mock.patch.object(gateway, "native_geo_cache_health", side_effect=lambda _, candidates, data, now, **kw: old_health(candidates, data, now)):
            candidates, modern = restore_from_file()
        data = cache()
        data["geo_core_state"] = modern
        with mock.patch.object(gateway, "native_geo_cache_health", side_effect=AssertionError("legacy worker invoked")):
            self.assertEqual(restore_from_file("/fixture/does-not-exist", data), (candidates, modern))


if __name__ == "__main__":
    unittest.main()
