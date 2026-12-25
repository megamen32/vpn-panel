import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

path = (Path(__file__).resolve().parents[1]
        / "deploy/haos/transparent-smart-edge-addon/rootfs/usr/lib/bez/openai_route.py")
spec = importlib.util.spec_from_file_location("haos_openai_observation", path)
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)


def curl_result(stdout, returncode=0):
    return subprocess.CompletedProcess(["fixture-curl"], returncode, stdout=stdout)


class OpenAiObservationTest(unittest.TestCase):
    def test_selected_missing_native_engine_never_reports_healthy_or_a_country(self):
        with tempfile.TemporaryDirectory() as directory:
            engine = str(Path(directory) / "missing")
            with mock.patch.dict(adapter.os.environ, {"BEZ_OPENAI_OBSERVATION_ENGINE": engine}):
                with mock.patch.object(adapter, "curl", return_value=curl_result("200 0.125")):
                    self.assertEqual(adapter.check(12345), {"ok": None, "latency_ms": None})
                with mock.patch.object(adapter, "curl", return_value=curl_result("loc=US\n")):
                    self.assertEqual(adapter.country(12345), "unknown")


    @unittest.skipUnless(os.environ.get("BEZ_OPENAI_TEST_PLANNER_BIN"), "fixture requires the candidate Rust planner")
    def test_native_decodes_the_same_health_and_country_as_the_python_adapter(self):
        engine = os.environ["BEZ_OPENAI_TEST_PLANNER_BIN"]
        for function, fixtures in (
            (adapter.check, [
                ("200 0.0015", 0), ("200 0.0025", 0), ("200 0.0035", 0),
                ("204 0.0001", 0), ("200 1e-3", 0),
                ("200 0", 0), ("200 NaN", 0), ("200 inf", 0), ("200 invalid", 0),
                ("429 0.200", 0), ("503 0.200", 0), ("403 0.200", 0),
                ("200 0.200", 28), ("000 0.001", 0), ("200", 0),
                ("200 0.200 extra", 0), ("invalid 0.200", 0),
            ]),
            (adapter.country, [
                ("loc=US\nip=192.0.2.1\nuag=fixture-agent\n", 0), ("loc=DE\r\n", 0),
                ("loc=US\nloc=US\n", 0), ("loc=XX\n", 0), ("loc=ZZ\n", 0),
                ("loc=us\n", 0), ("loc=US \n", 0), ("loc=US\n", 22), ("", 0),
            ]),
        ):
            for stdout, returncode in fixtures:
                with self.subTest(operation=function.__name__, stdout=stdout, returncode=returncode):
                    with mock.patch.object(adapter, "curl", return_value=curl_result(stdout, returncode)):
                        with mock.patch.dict(adapter.os.environ, {}, clear=True):
                            legacy = function(12345)
                        with mock.patch.dict(adapter.os.environ, {"BEZ_OPENAI_OBSERVATION_ENGINE": engine}):
                            self.assertEqual(function(12345), legacy)

    @unittest.skipUnless(os.environ.get("BEZ_OPENAI_TEST_PLANNER_BIN"), "fixture requires the candidate Rust planner")
    def test_apply_effect_only_confirms_definitive_double_failure(self):
        engine = os.environ["BEZ_OPENAI_TEST_PLANNER_BIN"]
        args = SimpleNamespace(clash="fixture-selector", config="fixture-config")
        runtime = (1, 2, 3)
        for replies, expected in (
            (("403 0.1", "403 0.1"), (False, True)),
            (("403 0.1", "429 0.1"), (None, False)),
            (("503 0.1",), (None, False)),
            (("200 0.1",), (True, False)),
        ):
            with self.subTest(replies=replies):
                def verify(engine_path):
                    environment = {"BEZ_OPENAI_OBSERVATION_ENGINE": engine_path} if engine_path else {}
                    with (
                        mock.patch.dict(adapter.os.environ, environment, clear=True),
                        mock.patch.object(adapter, "selector", side_effect=["old", None, "new"]) as selector,
                        mock.patch.object(adapter, "generation", return_value=runtime),
                        mock.patch.object(adapter, "curl", side_effect=[curl_result(reply) for reply in replies]) as probe,
                        mock.patch.object(adapter.time, "time", return_value=123),
                    ):
                        outcome = adapter.apply_effect(args, {"new": 12345}, runtime, "old", "new")
                    self.assertEqual(probe.call_count, len(replies))
                    self.assertEqual(selector.call_args_list, [
                        mock.call("fixture-selector"), mock.call("fixture-selector", "new"),
                        mock.call("fixture-selector"),
                    ])
                    return outcome
                legacy = verify(None)
                self.assertEqual((legacy["ok"], legacy["confirmed"]), expected)
                self.assertEqual(verify(engine), legacy)

    def test_native_country_boundary_only_sends_allowlisted_location_facts(self):
        trace = "ip=192.0.2.1\nuag=fixture-agent\nloc=US\nloc=fixture-secret-like-text\n"
        with (
            mock.patch.dict(adapter.os.environ, {"BEZ_OPENAI_OBSERVATION_ENGINE": "/fixture/bez-plan"}),
            mock.patch.object(adapter, "curl", return_value=curl_result(trace)),
            mock.patch.object(adapter, "native_observation", return_value="unknown") as native,
        ):
            self.assertEqual(adapter.country(12345), "unknown")
        native.assert_called_once_with("/fixture/bez-plan", {
            "kind": "country", "returncode": 0, "locations": ["US", None],
        })


if __name__ == "__main__":
    unittest.main()
