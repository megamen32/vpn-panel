#!/usr/bin/env python3
"""Adapter regression fixtures; Rust owns protocol validation and route policy."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

from telegram_probe_schedule_oracle import probe_schedule

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from telegram_gateway_adapter import TelegramGatewayAdapter
import proxy5_auto_gateway as gateway


class Clock:
    def __init__(self):
        self.value = 2_000_000.0
    def __call__(self):
        return self.value
    def sleep(self, seconds):
        self.value += seconds


class EngineFixture:
    """The fixture supplies outcomes; Rust policy itself has separate tests."""
    def __init__(self):
        self.failed_ports = set()
        self.requests = []
        self.broken = False
        self.plan = ["fi", "us"]
    def __call__(self, argv, **kwargs):
        request = json.loads(kwargs["input"])
        self.requests.append((argv, request, kwargs["timeout"]))
        assert kwargs["env"]["TOKIO_WORKER_THREADS"] == "2"
        if self.broken:
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        if argv[1] == "telegram-probe-schedule":
            sample, cursor = probe_schedule(request["available"], request["priority"],
                                            request["observations"], request["cursor"])
            data = {"schema_version": 1, "sample": sample, "cursor": cursor}
        elif argv[1] == "gateway-probe":
            ok = int(request["endpoint"].rsplit(":", 1)[1]) not in self.failed_ports
            data = {"schema_version": 1, "kind": "telegram_mtproto", "ok": ok,
                    "latency_ms": 20 if ok else None, "error": None if ok else "protocol"}
        else:
            ready = {c["id"] for c in request["candidates"]
                     if c["geo_ok"] and c["protocol_ok"] and c["protocol_success_streak"] >= 2}
            eligible = [ident for ident in self.plan if ident in ready]
            data = {"schema_version": 1, "selected": eligible[0] if eligible else None,
                    "eligible": eligible, "reason": "initial_selection" if eligible else "unavailable"}
        return subprocess.CompletedProcess(argv, 0, json.dumps(data), "")


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.clock, self.engine = Clock(), EngineFixture()
        self.adapter = TelegramGatewayAdapter(
            "/fixture/bez", ROOT / "deploy/server-88/telegram-transparent-lane.json",
            runner=self.engine, clock=self.clock, sleeper=self.clock.sleep)
        self.candidates = {
            "us": {"id": "us", "type": "vps", "country": "US", "host": "127.0.0.1", "port": 21201},
            "fi": {"id": "fi", "type": "vps", "country": "FI", "host": "127.0.0.1", "port": 21202},
        }
        self.scores = {ident: {"ok": True, "country": candidate["country"],
                               "last_success": self.clock(), "latency_ms": 25}
                       for ident, candidate in self.candidates.items()}
    def refresh(self):
        self.adapter.refresh(self.candidates, self.scores, ["us", "fi"])

    def test_uses_canonical_official_and_observed_addresses(self):
        for host in ("149.154.167.51", "91.108.56.130", "194.221.250.50", "95.161.64.100"):
            self.assertTrue(self.adapter.handles(host), host)
        for host in ("example.com", "127.0.0.1", "10.77.0.10", "8.8.8.8"):
            self.assertFalse(self.adapter.handles(host), host)

    def test_bootstrap_requires_two_spaced_real_probe_rounds(self):
        self.refresh()
        request = [r for argv, r, _ in self.engine.requests if argv[1] == "gateway-plan"][-1]
        self.assertTrue(all(c["protocol_success_streak"] == 2 for c in request["candidates"]))
        self.assertGreaterEqual(self.clock(), 2_000_001)
        probes = [(argv, r, timeout) for argv, r, timeout in self.engine.requests if argv[1] == "gateway-probe"]
        self.assertEqual(len(probes), 4)
        self.assertTrue(all(argv == ["/fixture/bez", "gateway-probe", "--json"] for argv, _, _ in probes))
        self.assertTrue(all(r["timeout_ms"] <= 10_000 and timeout <= 12 for _, r, timeout in probes))
        self.assertEqual([x["id"] for x in self.adapter.choices(self.candidates, self.scores)], ["fi", "us"])

    def test_https_success_does_not_override_protocol_failure(self):
        self.engine.failed_ports.add(21201)
        before = copy.deepcopy(self.scores)
        self.refresh()
        self.assertEqual(self.scores, before)
        self.assertEqual([x["id"] for x in self.adapter.choices(self.candidates, self.scores)], ["fi"])
        request = [r for argv, r, _ in self.engine.requests if argv[1] == "gateway-plan"][-1]
        bad = next(c for c in request["candidates"] if c["id"] == "us")
        self.assertTrue(bad["geo_ok"])
        self.assertFalse(bad["protocol_ok"])
        self.assertEqual(bad["protocol_success_streak"], 0)

    def test_candidate_replacement_and_stale_evidence_are_not_reused(self):
        self.refresh()
        self.candidates["fi"]["port"] = 21203
        self.assertEqual([x["id"] for x in self.adapter.choices(self.candidates, self.scores)], ["us"])
        self.clock.sleep(181)
        self.assertEqual(self.adapter.choices(self.candidates, self.scores), [])
        self.assertFalse(self.adapter.status(self.candidates, self.scores)["ready"])

    def test_engine_failure_never_falls_back_to_https_only(self):
        self.engine.broken = True
        self.refresh()
        self.assertEqual(self.adapter.choices(self.candidates, self.scores), [])
        self.assertIsNotNone(self.adapter.status(self.candidates, self.scores)["error"])

    def test_engine_unavailable_retains_only_unexpired_verified_evidence(self):
        self.refresh()
        self.engine.broken = True
        self.clock.sleep(30)
        self.refresh()
        self.assertTrue(self.adapter.choices(self.candidates, self.scores))
        self.clock.sleep(181)
        self.assertEqual(self.adapter.choices(self.candidates, self.scores), [])

    def test_all_protocol_failures_keep_gateway_alive_but_unready(self):
        self.engine.failed_ports.update((21201, 21202))
        self.refresh()
        self.assertFalse(self.adapter.status(self.candidates, self.scores)["ready"])
        self.assertEqual(self.adapter.choices(self.candidates, self.scores), [])
        self.assertTrue(all(score["ok"] for score in self.scores.values()))

    def test_connection_path_uses_cached_plan_without_spawning_processes(self):
        self.refresh()
        count = len(self.engine.requests)
        for _ in range(25):
            self.adapter.choices(self.candidates, self.scores)
            self.adapter.status(self.candidates, self.scores)
        self.assertEqual(len(self.engine.requests), count)

    def test_new_reserve_is_confirmed_before_large_pool_rotation(self):
        candidates = {f"route{i:03}": {"id": f"route{i:03}", "type": "vps", "country": "FI",
                                       "host": "127.0.0.1", "port": 22000 + i} for i in range(100)}
        scores = {ident: {"ok": True, "country": "FI", "last_success": self.clock(), "latency_ms": 25}
                  for ident in candidates}
        self.engine.plan = ["route008"]
        self.engine.failed_ports.update(port for port in range(22000, 22100) if port != 22008)
        for _ in range(3):
            before = len([1 for argv, _, _ in self.engine.requests if argv[1] == "gateway-probe"])
            self.adapter.refresh(candidates, scores, sorted(candidates))
            after = len([1 for argv, _, _ in self.engine.requests if argv[1] == "gateway-probe"])
            self.assertLessEqual(after - before, 8)
            self.clock.sleep(31)
        self.assertEqual([x["id"] for x in self.adapter.choices(candidates, scores)], ["route008"])

    def large_pool(self):
        self.candidates = {
            f"route{i:03}": {"id": f"route{i:03}", "type": "vps" if i == 0 else "proxy5",
                             "country": "FI", "host": "127.0.0.1", "port": 22000 + i}
            for i in range(440)
        }
        self.scores = {ident: {"ok": True, "country": "FI", "last_success": self.clock(),
                               "latency_ms": 25} for ident in self.candidates}
        self.engine.plan = ["route000"]
        self.engine.failed_ports = set(range(22001, 22440))

    def refresh_large_pool(self):
        # Geo remains healthy throughout the protocol outage. This is the
        # production distinction that must not send recovery behind discovery.
        for score in self.scores.values():
            score["last_success"] = self.clock()
        before = len(self.engine.requests)
        self.adapter.refresh(self.candidates, self.scores, sorted(self.candidates))
        return [int(request["endpoint"].rsplit(":", 1)[1])
                for argv, request, _ in self.engine.requests[before:]
                if argv[1] == "gateway-probe"]

    def test_last_active_route_recovers_in_two_rounds_in_440_candidate_pool(self):
        self.large_pool()
        self.refresh_large_pool()
        self.assertTrue(self.adapter.choices(self.candidates, self.scores))
        self.engine.failed_ports.add(22000)
        self.clock.sleep(31)
        self.refresh_large_pool()
        self.assertFalse(self.adapter.choices(self.candidates, self.scores))

        self.engine.failed_ports.remove(22000)
        for round_number in (1, 2):
            self.clock.sleep(31)
            ports = self.refresh_large_pool()
            self.assertLessEqual(len(ports), 8)
            self.assertIn(22000, ports, "the failed active route fell behind pool discovery")
            self.assertEqual(bool(self.adapter.choices(self.candidates, self.scores)),
                             round_number == 2, "recovery requires two separated successes")
        self.assertEqual(self.adapter.status(self.candidates, self.scores)["selected"], "route000")

    def test_prolonged_outage_keeps_retrying_active_without_starving_discovery(self):
        self.large_pool()
        self.refresh_large_pool()
        self.engine.failed_ports.add(22000)
        seen = set()
        # One remembered route leaves seven discovery slots. Even after more
        # than 30 minutes, it must retain retry priority and the other 439
        # candidates must all receive a probe within ceil(439 / 7) rounds.
        for _ in range(63):
            self.clock.sleep(31)
            ports = self.refresh_large_pool()
            self.assertLessEqual(len(ports), 8)
            self.assertIn(22000, ports)
            self.assertTrue(any(port != 22000 for port in ports))
            seen.update(ports)
            self.assertFalse(self.adapter.choices(self.candidates, self.scores))
        self.assertEqual(seen, set(range(22000, 22440)))

        self.engine.failed_ports.remove(22000)
        for round_number in (1, 2):
            self.clock.sleep(31)
            self.refresh_large_pool()
            self.assertEqual(bool(self.adapter.choices(self.candidates, self.scores)),
                             round_number == 2)

    def test_gateway_uses_protocol_plan_only_for_telegram_destinations(self):
        with mock.patch.object(gateway.time, "time", self.clock):
            state = gateway.GeoState(telegram=self.adapter)
            state.set_candidates(list(self.candidates.values()))
            for ident, candidate in self.candidates.items():
                state.record(ident, gateway.ProbeResult(True, 25, candidate["country"], "1.1.1.1"))
            self.adapter.refresh(state.candidates, state.scores, ["us", "fi"])
            self.assertEqual([x["id"] for x in state.choices("US", host="149.154.167.51")], ["fi", "us"])
            self.assertEqual([x["id"] for x in state.choices("US", host="example.com")], ["us"])
            self.assertEqual([x["id"] for x in state.choices("FI")], ["fi"])
            self.assertTrue(state.status()["telegram"]["ready"])

    def test_failed_probe_invalidates_last_plan_even_when_planner_fails(self):
        self.refresh()
        base_runner = self.adapter.runner
        def partial_failure(argv, **kwargs):
            if argv[1] == "gateway-plan":
                raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
            return base_runner(argv, **kwargs)
        self.adapter.runner = partial_failure
        self.engine.failed_ports.update((21201, 21202))
        self.clock.sleep(30)
        self.refresh()
        self.assertEqual(self.adapter.choices(self.candidates, self.scores), [])


if __name__ == "__main__":
    unittest.main()
