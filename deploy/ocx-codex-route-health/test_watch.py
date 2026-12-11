import importlib.util
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("watch", Path(__file__).with_name("ocx-codex-route-watch.py"))
watch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watch)


def row(status=504, **ws):
    stage = {"sent": True, "upstreamFrames": 0, "relayedEvents": 0, "pongs": 0, "pings": 6,
             "firstFrameMs": None, "terminalEvent": None}
    stage.update(ws)
    return {"status": status, "inboundProtocol": "responses",
            "routeDecision": {"selected": {"provider": "openai"}},
            "attempts": [{"status": status, "adapter": "openai-responses", "codexWsStage": stage}]}


class WatchTest(unittest.TestCase):
    def test_stall_on_native_silent_upstream_timeout(self):
        self.assertEqual(watch.native_event(row()), "stall")
        self.assertIsNone(watch.native_event(row(429)))
        self.assertIsNone(watch.native_event(row(502)))
        self.assertIsNone(watch.native_event(row(sent=False)))
        self.assertIsNone(watch.native_event(row(upstreamFrames=1)))
        self.assertIsNone(watch.native_event(row(pongs=1)))
        self.assertIsNone(watch.native_event(row(pings=0)))
        foreign = row()
        foreign["routeDecision"]["selected"]["provider"] = "omniroute"
        self.assertIsNone(watch.native_event(foreign))
        self.assertIsNone(watch.native_event({"status":504}))
        self.assertIsNone(watch.native_event({"status":504,"inboundProtocol":"responses","routeDecision":[]}))
        self.assertIsNone(watch.native_event(None))

    def test_silent_upstream_502_requests_route_check(self):
        def close(**stage):
            event = row(502, **stage)
            event["attempts"][0]["errorCode"] = "upstream_server_error"
            return event

        self.assertEqual(watch.native_event(close()), "stall")
        for stage in ({"upstreamFrames": 4, "relayedEvents": 2}, {"pongs": 1},
                      {"sent": False}, {"pings": 0}, {"terminalEvent": "response.failed"},
                      {"terminalErrorStatus": 429}, {"closeCode": 1000}):
            with self.subTest(stage=stage):
                self.assertIsNone(watch.native_event(close(**stage)))
        local_429 = close()
        local_429["status"] = 429
        self.assertIsNone(watch.native_event(local_429))
        local_429["attempts"] = []
        self.assertIsNone(watch.native_event(local_429))

    def test_fresh_native_generation_only(self):
        successful = {"upstreamFrames": 11, "relayedEvents": 10, "terminalEvent": "response.completed"}
        self.assertEqual(watch.native_event(row(200, reused=False, **successful)), "success")
        self.assertIsNone(watch.native_event(row(200, reused=True, **successful)))
        self.assertIsNone(watch.native_event(row(200, reused=False, terminalEvent="response.failed")))

    def test_framing_handles_partial_invalid_and_oversized_lines(self):
        parser = watch.Lines()
        raw = json.dumps(row()).encode()
        self.assertEqual(list(parser.feed(raw[:16])), [])
        self.assertEqual(list(parser.feed(raw[16:] + b"\nxx\n")), [row()])
        self.assertEqual(list(parser.feed(b"a"*watch.MAX_RECORD)), [])
        self.assertEqual(list(parser.feed(b"a\n{}\n")), [{}])

    def test_restarts_have_no_fake_switch_and_cooldown_is_durable(self):
        r = watch.Route()
        r.observe("us-panel-auto", 10)
        self.assertIsNone(r.changed)
        r.observe(None, 11)
        r.observe("us-panel-auto", 12)
        self.assertIsNone(r.changed)
        r.observe("us-cloudflare", 13)
        self.assertEqual(r.changed, 13)
        r.observe("openai-us-blocked", 14)
        self.assertIsNone(r.changed)
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(watch, "STATE", Path(directory)):
            now = time.time()
            self.assertTrue(watch.reserve("last-refresh", 60, now))
            self.assertFalse(watch.reserve("last-refresh", 60, now+58))
            self.assertTrue(watch.reserve("last-refresh", 60, now+62))
            self.assertTrue(watch.reserve("last-canary", 900, now))
            self.assertFalse(watch.reserve("last-canary", 900, now+100))


if __name__ == "__main__":
    unittest.main()
