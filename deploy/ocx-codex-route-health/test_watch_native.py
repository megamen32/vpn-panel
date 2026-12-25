import copy
import importlib.util
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock

from test_watch import row

spec = importlib.util.spec_from_file_location("ocx_watch_native", Path(__file__).with_name("ocx-codex-route-watch.py"))
watch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watch)


class WatchRustEntryPointTest(unittest.TestCase):
    def test_selected_missing_native_engine_fails_without_refresh_or_fallback(self):
        fixture = json.dumps({**row(), "timestamp": 100000, "durationMs": 1500}).encode() + b"\n"
        executor = mock.Mock()
        with (
            mock.patch.dict(watch.os.environ, {"BEZ_OCX_EVENT_CLASSIFIER": "/no-bez-classifier-fixture"}),
            mock.patch.object(watch, "effective_route", return_value=None),
            mock.patch.object(watch, "reserve", return_value=True),
            mock.patch.object(watch.time, "time", return_value=101),
            mock.patch.object(watch.selectors, "DefaultSelector") as selector,
            mock.patch.object(watch, "os", SimpleNamespace(
                environ=os.environ, path=os.path, read=mock.Mock(side_effect=[fixture, b""])
            )),
        ):
            selector.return_value.__enter__.return_value.select.return_value = [True]
            fake_tail = SimpleNamespace(stdout=SimpleNamespace(fileno=lambda: 17))
            with self.assertRaisesRegex(RuntimeError, "OCX Rust event classifier"):
                watch.monitor(fake_tail, executor)
        executor.submit.assert_not_called()


    @unittest.skipUnless(os.environ.get("BEZ_OCX_TEST_PLANNER_BIN"), "fixture requires the candidate Rust planner")
    def test_candidate_binary_matches_the_python_oracle_and_the_real_monitor_path(self):
        planner = os.environ["BEZ_OCX_TEST_PLANNER_BIN"]
        fresh = {"reused": False, "terminalEvent": "response.completed", "relayedEvents": 3}
        silent_close = row(502)
        silent_close["attempts"][0]["errorCode"] = "upstream_server_error"
        foreign = row()
        foreign["routeDecision"]["selected"]["provider"] = "fixture-other-provider"
        final_attempt = copy.deepcopy(silent_close)
        final_attempt["attempts"].append(row(429)["attempts"][0])
        fixture = [
            row(), row(429), row(502), silent_close, foreign, final_attempt, row(sent=1),
            row(pongs=1), row(upstreamFrames=1), row(pings=True), row(pings=1.0),
            row(firstFrameMs="fixture-private"), row(200, **fresh),
            row(200, **{**fresh, "relayedEvents": True}), row(200, **{**fresh, "reused": 0}),
            None, {"attempts": [{"codexWsStage": {"terminalEvent": "fixture-prompt"}}]},
        ]
        rows = fixture * 9  # exercises two native batches and preserves ordering
        self.assertEqual(watch.classify_events(rows, planner), [watch.native_event(item) for item in rows])

        eligible = {**row(), "timestamp": 100000, "durationMs": 1500, "body": "fixture-content"}
        eligible["attempts"][0]["model"] = "fixture-model"
        facts = json.dumps(watch.event_facts(eligible))
        self.assertNotIn("fixture-", facts)
        for key in ("timestamp", "durationMs", "model", "routeDecision"):
            self.assertNotIn(key, facts)

        chunk = json.dumps(eligible).encode() + b"\n"
        executor = mock.Mock()
        with (
            mock.patch.dict(watch.os.environ, {"BEZ_OCX_EVENT_CLASSIFIER": planner}),
            mock.patch.object(watch, "native_event", side_effect=AssertionError("legacy classifier ran")),
            mock.patch.object(watch, "effective_route", return_value=None),
            mock.patch.object(watch, "reserve", return_value=True) as reserve,
            mock.patch.object(watch.time, "time", return_value=101),
            mock.patch.object(watch.selectors, "DefaultSelector") as selector,
            mock.patch.object(watch, "os", SimpleNamespace(
                environ=os.environ, path=os.path, read=mock.Mock(side_effect=[chunk, b""])
            )),
        ):
            selector.return_value.__enter__.return_value.select.return_value = [True]
            fake_tail = SimpleNamespace(stdout=SimpleNamespace(fileno=lambda: 17))
            with self.assertRaisesRegex(RuntimeError, "usage log follower exited"):
                watch.monitor(fake_tail, executor)
        reserve.assert_called_once_with("last-refresh", 60, 101)
        executor.submit.assert_called_once()
        self.assertEqual(executor.submit.call_args.args[1], "HAOS route refresh")


if __name__ == "__main__":
    unittest.main()
