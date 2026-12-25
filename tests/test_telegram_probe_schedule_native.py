import importlib.util
import json
import os
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from telegram_probe_schedule_oracle import probe_schedule

path = Path(__file__).resolve().parents[1] / "scripts/telegram_gateway_adapter.py"
spec = importlib.util.spec_from_file_location("telegram_schedule_adapter", path)
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)


def gateway(engine, runner, *, override=True):
    with (
        mock.patch.object(adapter, "load_telegram_networks", return_value=()),
        mock.patch.dict(adapter.os.environ, {"BEZ_TELEGRAM_PROBE_SCHEDULER": engine} if override else {}, clear=True),
    ):
        result = adapter.TelegramGatewayAdapter("/unused-transport-engine" if override else engine, None, runner=runner, clock=lambda: 120)
    result.context = "fixture"
    result.initialized = True
    return result


def candidates():
    ids = list("abcdefghijkl")
    return ids, {ident: {"id": ident} for ident in ids}, dict.fromkeys(ids, {
        "ok": True, "country": "US", "last_success": 100,
    })


def full_pool():
    ids = [f"route-{index:04}-" + "x" * 117 for index in range(1024)]
    facts = {ident: {"ok": True, "at": 115 + index // 2, "streak": index % 3}
             for index, ident in enumerate(ids)}
    priority = [ids[500], ids[257], ids[500], ids[1000], "no-longer-available"]
    return ids, facts, priority


class TelegramProbeScheduleTest(unittest.TestCase):
    def test_normal_gateway_asks_its_installed_engine_to_schedule(self):
        absolute = "/fixture/installed/bez-autoheal"
        ids, _, _ = candidates()
        runner = mock.Mock(return_value=subprocess.CompletedProcess(
            [], 0, stdout=json.dumps({"schema_version": 1, "sample": [str(i) for i in range(8)], "cursor": 8})))
        with (
            mock.patch.object(adapter, "load_telegram_networks", return_value=()),
            mock.patch.dict(adapter.os.environ, {}, clear=True),
        ):
            routes = adapter.TelegramGatewayAdapter(absolute, None, runner=runner, clock=lambda: 120)
        self.assertEqual(routes._schedule(ids, [], {}, 0), (ids[:8], 8))
        runner.assert_called_once()
        self.assertEqual(runner.call_args.args[0], [absolute, "telegram-probe-schedule", "--json"])

    def test_explicit_engine_retains_legacy_raw_wire_ids(self):
        absolute = "/fixture/older/bez-plan"
        ids, _, _ = candidates()
        runner = mock.Mock(return_value=subprocess.CompletedProcess(
            [], 0, stdout=json.dumps({"schema_version": 1, "sample": ids[:8], "cursor": 8})))
        routes = gateway(absolute, runner)
        self.assertEqual(routes._schedule(ids, ["unknown", "a", "a"], {}, 0), (ids[:8], 8))
        self.assertEqual(runner.call_args.args[0], [absolute, "telegram-probe-schedule", "--json"])
        self.assertEqual(json.loads(runner.call_args.kwargs["input"])["available"], ids)
        self.assertEqual(json.loads(runner.call_args.kwargs["input"])["priority"], ["unknown", "a", "a"])

    def test_full_admitted_pool_preserves_order_within_wire_limit(self):
        ids, facts, priority = full_pool()
        self.assertTrue(all(len(ident) == 128 for ident in ids))

        def runner(args, **kwargs):
            request = json.loads(kwargs["input"])
            sample, cursor = probe_schedule(request["available"], request["priority"],
                                            request["observations"], request["cursor"])
            return subprocess.CompletedProcess(args, 0, stdout=json.dumps({
                "schema_version": 1, "sample": sample, "cursor": cursor,
            }))

        routes = gateway("/fixture/installed/bez-autoheal", runner, override=False)
        self.assertEqual(routes._schedule(ids, priority, facts, 111),
                         probe_schedule(ids, priority, facts, 111))

    def test_missing_native_engine_fails_before_probes_on_both_paths(self):
        for override in (False, True):
            with self.subTest(override=override), tempfile.TemporaryDirectory() as directory:
                missing = str(Path(directory) / "missing")
                runner = mock.Mock(side_effect=FileNotFoundError)
                routes = gateway(missing, runner, override=override)
                ids, snapshot, scores = candidates()
                with mock.patch.object(routes, "_probe", return_value=("a", None, "fixture")) as probe:
                    routes.refresh(snapshot, scores, ids, context="fixture")
                self.assertEqual(routes.error, "scheduler_unavailable")
                probe.assert_not_called()
                self.assertEqual(runner.call_args.args[0], [missing, "telegram-probe-schedule", "--json"])


    @unittest.skipUnless(os.environ.get("BEZ_TELEGRAM_TEST_AUTOHEAL_BIN"), "fixture requires the normal installed autoheal engine")
    def test_native_matches_oracle_and_actual_refresh_submits_only_its_sample(self):
        engine = os.environ["BEZ_TELEGRAM_TEST_AUTOHEAL_BIN"]
        operations = []

        def runner(args, **kwargs):
            operations.append(args[1])
            if args[1] == "telegram-probe-schedule":
                return subprocess.run(args, **kwargs)
            self.assertEqual(args[1:], ["gateway-plan", "--json"])
            return subprocess.CompletedProcess(args, 0, stdout=json.dumps({
                "schema_version": 1, "eligible": [], "selected": None, "reason": "unavailable",
            }))

        routes = gateway(engine, runner, override=False)
        ids, snapshot, scores = candidates()
        observations = {ident: {"ok": i != 4, "at": 115 + i // 2, "streak": i % 3}
                        for i, ident in enumerate(ids)}
        for cursor in (0, 1, 7, 111):
            for available, priority in (
                (ids, ["c", "a", "c", "b", "missing"]), (ids, []),
                (ids[:3], ids[:3]), ([], ["missing"]),
            ):
                with self.subTest(cursor=cursor, priority=priority):
                    self.assertEqual(
                        routes._schedule(available, priority, observations, cursor),
                        probe_schedule(available, priority, observations, cursor),
                    )

        largest, all_facts, mixed_priority = full_pool()
        self.assertEqual(routes._schedule(largest, mixed_priority, all_facts, 111),
                         probe_schedule(largest, mixed_priority, all_facts, 111))

        routes.plan = dict(routes.plan, eligible=["c", "a", "b"], selected="c")
        routes.observations = observations.copy()
        routes.identities = snapshot
        routes.cursor = 3
        expected, end_cursor = probe_schedule(ids, ["c", "a", "b"], observations, 3)
        operations.clear()
        with (
            mock.patch.object(routes, "_probe", side_effect=lambda candidate: (candidate["id"], None, "fixture")) as probe,
        ):
            routes.refresh(snapshot, scores, ids, context="fixture")
        self.assertCountEqual([call.args[0]["id"] for call in probe.call_args_list], expected)
        self.assertEqual(routes.cursor, end_cursor)
        self.assertEqual(operations, ["telegram-probe-schedule", "gateway-plan"])


if __name__ == "__main__":
    unittest.main()
