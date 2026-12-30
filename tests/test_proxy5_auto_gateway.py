"""Regression tests for loopback Proxy5 country-verifying AUTO gateway."""
import importlib.util
from pathlib import Path
import sys
from unittest import TestCase, main
from unittest.mock import patch
import socket
import threading
import time
import tempfile
import json
from types import SimpleNamespace

FILE = Path(__file__).parents[1] / "scripts/proxy5_auto_gateway.py"
sys.path.insert(0, str(FILE.parent))
spec = importlib.util.spec_from_file_location("proxy5_auto_gateway", FILE)
gateway = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gateway)


class TestGateway(TestCase):
    def pool(self, now=10000):
        return {"last_sync_at": now, "addresses": [
            {"ip": "64.49.38.197", "port": 8085, "protocol": "http",
             "present": True, "country": "US", "last_seen": now},
            {"ip": "199.96.166.198", "port": 8085, "protocol": "http",
             "present": True, "country": "US", "last_seen": now},
            {"ip": "185.96.37.17", "port": 8085, "protocol": "http",
             "present": True, "country": "RU", "last_seen": now},
            {"ip": "64.49.38.198", "port": 8085, "protocol": "http",
             "present": True, "country": "US", "last_seen": now - 9 * 86400},
            {"ip": "127.0.0.1", "port": 8085, "protocol": "http",
             "present": True, "country": "US", "last_seen": now},
        ]}

    def test_only_fresh_public_us_catalog(self):
        self.assertEqual(gateway.eligible(self.pool(), now=10000), [
            ("64.49.38.197", 8085), ("199.96.166.198", 8085),
        ])
        self.assertEqual(gateway.eligible(self.pool(), now=10000 + 4 * 86400), [])

    def test_ru_private_metadata_disallowed_even_if_xray_misroutes(self):
        for host in ["127.0.0.1", "localhost", "10.77.0.40",
                     "169.254.169.254", "foo.ru", "foo.xn--p1ai",
                     "thing.local", "10.0.0.1"]:
            self.assertFalse(gateway.destination_allowed(host), host)
        self.assertTrue(gateway.destination_allowed("telegram.org"))
        self.assertTrue(gateway.destination_allowed("www.youtube.com"))

    def test_geo_policy_allows_ru_domains_but_not_private_destinations(self):
        for host in ("example.ru", "example.xn--p1ai"):
            self.assertFalse(gateway.destination_allowed(host))
            self.assertTrue(gateway.destination_allowed(host, allow_ru_domains=True))
        for host in ("127.0.0.1", "10.77.0.40", "metadata.local", "localhost"):
            self.assertFalse(gateway.destination_allowed(host, allow_ru_domains=True))

    def test_real_exit_location_must_be_us_not_catalog_label(self):
        from types import SimpleNamespace
        for location, expected in [("US", True), ("FI", False), ("RU", False)]:
            with patch.object(gateway.subprocess, "run", return_value=SimpleNamespace(
                returncode=0, stdout=f"ip=64.49.38.197\nloc={location}\n")):
                self.assertEqual(gateway.probe_us(("64.49.38.197", 8085)), expected)

    def test_probe_result_keeps_latency_for_selection(self):
        from types import SimpleNamespace
        with patch.object(gateway.subprocess, "run", return_value=SimpleNamespace(
                returncode=0,
                stdout="ip=64.49.38.197\nloc=US\nproxy5_latency_ms=10.5\n")):
            result = gateway.probe_us_result(("64.49.38.197", 8085))
        self.assertTrue(result.ok)
        self.assertEqual(result.country, "US")
        self.assertAlmostEqual(result.latency_ms, 10500.0)

    def test_failed_candidate_requires_successful_probe_to_recover(self):
        state = gateway.PoolState()
        address = ("64.49.38.197", 8085)
        state.record_probe(address, ok=True, latency_ms=100, country="US")
        state.mark_failed(address)
        state.record_probe(address, ok=False, latency_ms=None, country=None)
        self.assertNotIn(address, state.choices())
        state.record_probe(address, ok=True, latency_ms=100, country="US")
        self.assertIn(address, state.choices())

    def test_choices_prefer_stable_low_latency_and_keep_unstable_reserve(self):
        state = gateway.PoolState()
        slow = ("198.51.100.20", 8085)
        fast = ("198.51.100.21", 8085)
        unstable = ("198.51.100.22", 8085)
        for _ in range(4):
            state.record_probe(slow, ok=True, latency_ms=180.0, country="US")
            state.record_probe(fast, ok=True, latency_ms=42.0, country="US")
        state.record_probe(unstable, ok=True, latency_ms=5.0, country="US")
        state.record_probe(unstable, ok=False, latency_ms=None, country=None)
        choices = state.choices()
        self.assertEqual(choices[0], fast)
        self.assertEqual(choices[1], slow)
        self.assertIn(unstable, choices)

    def test_refresh_checks_only_non_ru_catalog_candidates(self):
        self.assertEqual(gateway.eligible(self.pool(), now=10000), [
            ("64.49.38.197", 8085), ("199.96.166.198", 8085),
        ])
        self.assertNotIn(("185.96.37.17", 8085), gateway.eligible(self.pool(), now=10000))

    def test_no_unverified_or_stale_egress(self):
        state = gateway.PoolState()
        self.assertFalse(state.health()["ready"])
        state.verified = [("64.49.38.197", 8085)]
        state.last_verification = time.time() - gateway.MAX_VERIFIED_AGE - 1
        self.assertEqual(state.choices(), [])
        self.assertFalse(state.health()["ready"])

    def test_all_vps_use_public_then_tailnet_then_other_working_transport(self):
        state = gateway.GeoState()
        items = [
            {"id": name, "type": "vps", "country": "DE", "host": "127.0.0.1", "port": 21200 + i}
            for i, name in enumerate(("to-de-httpupgrade", "to-de-httpupgrade-tailnet", "to-de-ws"))
        ]
        state.set_candidates(items)
        for ident, latency in zip((item["id"] for item in items), (900, 40, 2)):
            state.record(ident, gateway.ProbeResult(True, latency, "DE", "192.0.2.15"))
        self.assertEqual([item["id"] for item in state.choices("DE")],
                         ["to-de-httpupgrade", "to-de-httpupgrade-tailnet", "to-de-ws"])
        state.record("to-de-httpupgrade", gateway.ProbeResult(False, None, None, None))
        self.assertEqual(state.status()["groups"]["DE"]["selected"], "to-de-httpupgrade-tailnet")
        state.record("to-de-httpupgrade-tailnet", gateway.ProbeResult(False, None, None, None))
        self.assertEqual(state.status()["groups"]["DE"]["selected"], "to-de-ws")
        state.record("to-de-httpupgrade", gateway.ProbeResult(True, 900, "DE", "192.0.2.15"))
        self.assertEqual(state.status()["groups"]["DE"]["selected"], "to-de-httpupgrade")

    def test_future_vps_can_supply_explicit_failover_tiers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "vps.json"
            path.write_text(json.dumps({"candidates": [
                {"id": "future-primary", "country": "US", "socksHost": "127.0.0.1", "socksPort": 21200, "failoverTier": 0},
                {"id": "future-overlay", "country": "US", "socksHost": "127.0.0.1", "socksPort": 21201, "failoverTier": 1},
                {"id": "future-backup", "country": "US", "socksHost": "127.0.0.1", "socksPort": 21202, "failoverTier": 2},
            ]}))
            candidates = gateway.load_vps(str(path))
            self.assertEqual([gateway.failover_tier(c) for c in candidates], [0, 1, 2])
            state = gateway.GeoState()
            state.set_candidates(candidates)
            for item in candidates:
                state.record(item["id"], gateway.ProbeResult(True, 100, "US", "192.0.2.10"))
            self.assertEqual([c["id"] for c in state.choices("US")], [c["id"] for c in candidates])
            bad = json.loads(path.read_text())
            bad["candidates"][0]["failoverTier"] = True
            path.write_text(json.dumps(bad))
            with self.assertRaises(ValueError):
                gateway.load_vps(str(path))

    def test_geo_persistence_failure_and_hysteresis(self):
        with tempfile.TemporaryDirectory() as directory:
            state = gateway.GeoState(state_file=str(Path(directory) / "state.json"))
            a = {"id": "a", "type": "vps", "country": "US", "host": "127.0.0.1", "port": 21200}
            b = {"id": "b", "type": "vps", "country": "DE", "host": "127.0.0.1", "port": 21201}
            c = {"id": "c", "type": "proxy5", "country": "SC", "host": "8.8.8.8", "port": 8080}
            state.set_candidates([a, b, c])
            state.record("a", gateway.ProbeResult(True, 100, "US", "8.8.8.8"))
            state.record("b", gateway.ProbeResult(True, 60, "DE", "8.8.4.4"))
            state.record("c", gateway.ProbeResult(True, 95, "FI", "1.1.1.1"))
            self.assertEqual(state.status()["groups"]["US"]["selected"], "a")
            self.assertEqual(state.status()["groups"]["FI"]["selected"], "c")
            self.assertEqual(state.status()["groups"]["WORLD"]["selected"], "b")
            state.record("a", gateway.ProbeResult(False, None, None, None))
            self.assertFalse(state.status()["groups"]["US"]["ready"])
            restored = gateway.GeoState(state_file=str(Path(directory) / "state.json"))
            restored.set_candidates([a, b, c])
            self.assertFalse(restored.status()["groups"]["US"]["ready"])
            self.assertEqual(restored.status()["groups"]["FI"]["selected"], "c")

    def test_persistence_error_preserves_live_scores_and_recovers(self):
        state = gateway.GeoState()
        candidate = {"id": "a", "type": "vps", "country": "US", "host": "127.0.0.1", "port": 21200}
        state.set_candidates([candidate])
        with patch.object(state, "save", side_effect=OSError(28, "disk full")):
            with self.assertLogs(level="ERROR"):
                state.record("a", gateway.ProbeResult(True, 100, "US", "8.8.8.8"))
            self.assertTrue(state.status()["groups"]["US"]["ready"])
            self.assertEqual(state.status()["persistenceError"], "OSError: 28")
        state.record("a", gateway.ProbeResult(True, 100, "US", "8.8.8.8"))
        self.assertIsNone(state.status()["persistenceError"])

    def test_refresh_worker_retries_and_heartbeats_only_after_success(self):
        state = gateway.GeoState()
        clock = [0.0]
        def elapsed(_timeout):
            if clock[0] >= 60:
                raise KeyboardInterrupt
            clock[0] += 30
            return False
        with patch.object(state, "refresh", side_effect=[RuntimeError("boom"), 1]) as refresh, \
             patch.object(state.failure_event, "wait", side_effect=elapsed), \
             patch.object(gateway.time, "monotonic", side_effect=lambda: clock[0]), \
             patch.object(gateway, "notify_watchdog") as notify, self.assertLogs(level="ERROR"):
            with self.assertRaises(KeyboardInterrupt):
                gateway.refresh_forever(state, "config.json")
        self.assertEqual(refresh.call_count, 2)
        notify.assert_called_once_with()
        self.assertIsNone(state.refresh_error)

    def test_watchdog_notification(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "notify")
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
                receiver.bind(path)
                receiver.settimeout(1)
                with patch.dict(gateway.os.environ, {"NOTIFY_SOCKET": path}):
                    gateway.notify_watchdog()
                self.assertEqual(receiver.recv(64), b"WATCHDOG=1")

    def test_catalog_excludes_unknown_and_ru_before_probe(self):
        snapshot = self.pool(now=time.time())
        snapshot["addresses"].append({"ip": "1.1.1.1", "port": 8080, "protocol": "http", "present": True, "country": "SC", "last_seen": snapshot["last_sync_at"]})
        candidates = gateway.non_ru_candidates(snapshot)
        self.assertEqual({x["country"] for x in candidates}, {"US", "SC"})

    def test_stale_and_probe_failure_exclude_even_when_other_candidate_is_fresh(self):
        state = gateway.GeoState()
        items = [{"id": x, "type": "vps", "country": "US", "host": "127.0.0.1", "port": 21200 + n} for n, x in enumerate(("old", "new"))]
        state.set_candidates(items)
        state.record("old", gateway.ProbeResult(True, 1, "US", "8.8.8.8"), now=time.time() - gateway.MAX_VERIFIED_AGE - 1)
        state.record("new", gateway.ProbeResult(True, 200, "US", "8.8.8.8"))
        self.assertEqual(state.status()["groups"]["US"]["selected"], "new")
        state.record("new", gateway.ProbeResult(False, None, None, None))
        self.assertFalse(state.status()["groups"]["US"]["ready"])

    def test_stickiness_then_meaningful_improvement_switches(self):
        state = gateway.GeoState()
        state.set_candidates([{"id": x, "type": "vps", "country": "US", "host": "127.0.0.1", "port": 21200 + n} for n, x in enumerate(("a", "b"))])
        state.record("a", gateway.ProbeResult(True, 100, "US", "8.8.8.8"))
        state.record("b", gateway.ProbeResult(True, 95, "US", "8.8.8.8"))
        self.assertEqual(state.status()["groups"]["US"]["selected"], "a")
        for _ in range(10):
            state.record("b", gateway.ProbeResult(True, 20, "US", "8.8.8.8"))
        self.assertEqual(state.status()["groups"]["US"]["selected"], "b")

    def test_outage_after_restart_preserves_last_known_good_and_stale(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "state.json")
            state = gateway.GeoState(state_file=path)
            state.set_candidates([{"id": "p", "type": "proxy5", "country": "US", "host": "8.8.8.8", "port": 8080}])
            state.record("p", gateway.ProbeResult(True, 100, "US", "8.8.8.8"))
            state = gateway.GeoState(state_file=path)
            with patch.object(gateway.urllib.request, "urlopen", side_effect=OSError()), patch.object(gateway, "probe_candidate", return_value=gateway.ProbeResult(True, 100, "US", "8.8.8.8")):
                state.refresh()
            self.assertTrue(state.status()["stale"])
            self.assertEqual(state.status()["groups"]["US"]["selected"], "p")

    def test_probe_uses_socks_and_actual_location(self):
        candidate = {"id": "v", "type": "vps", "country": "US", "host": "127.0.0.1", "port": 21200}
        with patch.object(gateway.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="ip=1.1.1.1\nloc=FI\nproxy5_latency_ms=0.12\n")) as run:
            result = gateway.probe_candidate(candidate)
        self.assertTrue(result.ok)
        self.assertEqual(result.country, "FI")
        self.assertEqual(result.latency_ms, 120)
        self.assertIn("--socks5-hostname", run.call_args.args[0])

    def test_bounded_discovery_rechecks_every_reserve(self):
        now = time.time()
        snapshot = {"last_sync_at": now, "addresses": [
            {"ip": f"8.8.8.{n}", "port": 8080, "protocol": "http", "present": True, "country": "US", "last_seen": now}
            for n in range(1, 6)]}
        class Response:
            def __enter__(self):
                import io
                return io.StringIO(json.dumps(snapshot))
            def __exit__(self, *args):
                pass
        state = gateway.GeoState(sample_size=2)
        with patch.object(gateway.urllib.request, "urlopen", side_effect=lambda *a, **kw: Response()), patch.object(gateway, "probe_candidate", return_value=gateway.ProbeResult(True, 10, "US", "1.1.1.1")) as probe:
            for _ in range(3):
                state.refresh()
        self.assertGreaterEqual(probe.call_count, 6)
        self.assertEqual(len(state.scores), 5)

    def test_vps_cold_start_and_selected_and_reserves_rechecked(self):
        now = time.time()
        snapshot = {"last_sync_at": now, "addresses": [
            {"ip": f"8.8.{n // 250}.{n % 250 + 1}", "port": 8080, "protocol": "http", "present": True, "country": "US", "last_seen": now}
            for n in range(100)]}
        import io
        def registry(*args, **kwargs):
            return io.StringIO(json.dumps(snapshot))
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "vps.json"
            config.write_text(json.dumps({"candidates": [{"id": "vps-us", "country": "US", "socksHost": "127.0.0.1", "socksPort": 21200}]}))
            state = gateway.GeoState(sample_size=2)
            def probe(item):
                return gateway.ProbeResult(True, 1 if item["id"] == "vps-us" else 100, "US", "1.1.1.1")
            with patch.object(gateway.urllib.request, "urlopen", side_effect=registry), patch.object(gateway, "probe_candidate", side_effect=probe) as call:
                state.refresh(str(config))
                self.assertEqual(state.status()["groups"]["US"]["selected"], "vps-us")
                first_ids = {entry.args[0]["id"] for entry in call.call_args_list}
                self.assertEqual(len(first_ids), 3)
                call.reset_mock()
                state.refresh(str(config))
                second_ids = {entry.args[0]["id"] for entry in call.call_args_list}
                self.assertTrue(first_ids <= second_ids)
                self.assertLessEqual(len(second_ids), 1 + 5 + 2)

    def test_vps_limit_is_enforced(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "vps.json"
            config.write_text(json.dumps({"candidates": [{"id": str(i), "country": "US", "socksHost": "127.0.0.1", "socksPort": 21200 + i} for i in range(33)]}))
            with self.assertRaises(ValueError):
                gateway.load_vps(str(config))

    def test_vps_mislabel_uses_actual_country_and_failure_requires_success(self):
        state = gateway.GeoState()
        item = {"id": "v", "type": "vps", "country": "US", "host": "127.0.0.1", "port": 21200}
        state.set_candidates([item])
        state.record("v", gateway.ProbeResult(True, 10, "FI", "1.1.1.1"))
        groups = state.status()["groups"]
        self.assertFalse(groups["US"]["ready"])
        self.assertEqual(groups["FI"]["selected"], "v")
        self.assertEqual(groups["WORLD"]["candidates"][0]["country"], "FI")
        state.record("v", gateway.ProbeResult(False, None, None, None))
        self.assertFalse(state.status()["groups"]["WORLD"]["ready"])
        state.record("v", gateway.ProbeResult(True, 10, "FI", "1.1.1.1"))
        self.assertTrue(state.status()["groups"]["WORLD"]["ready"])

    def test_vps_config_rejects_non_loopback(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "vps.json"
            config.write_text(json.dumps({"candidates": [{"id": "v", "country": "US", "socksHost": "8.8.8.8", "socksPort": 21200}]}))
            with self.assertRaises(ValueError):
                gateway.load_vps(str(config))

    def test_vps_socks_gateway_relays_traffic(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        def transport():
            conn, _ = listener.accept()
            with conn:
                self.assertEqual(conn.recv(3), b"\x05\x01\x00")
                conn.sendall(b"\x05\x00")
                header = conn.recv(5)
                self.assertEqual(header[:4], b"\x05\x01\x00\x03")
                data = b""
                while len(data) < header[4] + 2:
                    data += conn.recv(header[4] + 2 - len(data))
                conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                conn.sendall(conn.recv(20))
            listener.close()
        worker = threading.Thread(target=transport)
        worker.start()
        state = gateway.GeoState()
        state.set_candidates([{"id": "v", "type": "vps", "country": "US", "host": "127.0.0.1", "port": listener.getsockname()[1]}])
        state.record("v", gateway.ProbeResult(True, 100, "US", "8.8.8.8"))
        server = gateway.Gateway(("127.0.0.1", 0), state, "US")
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            with socket.create_connection(server.server_address, timeout=2) as client:
                client.sendall(b"\x05\x01\x00")
                self.assertEqual(client.recv(2), b"\x05\x00")
                client.sendall(b"\x05\x01\x00\x03\x0bexample.com\x01\xbb")
                self.assertEqual(client.recv(10)[:2], b"\x05\x00")
                client.sendall(b"hello")
                self.assertEqual(client.recv(5), b"hello")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(2)
            worker.join(2)



class TestGatewayRecovery(TestCase):
    def cached_pair(self):
        now = time.time()
        candidates = [
            {"id": ident, "type": "vps", "country": "US",
             "host": "127.0.0.1", "port": 21200 + index}
            for index, ident in enumerate(("good", "damaged"))
        ]
        scores = {
            item["id"]: {"history": [1], "last_success": now,
                         "last_checked": now, "latency_ms": 100,
                         "country": "US", "ok": True}
            for item in candidates
        }
        return {"version": 1, "candidates": candidates, "scores": scores,
                "selected": {"US": "damaged"}, "updated": now}

    def test_wait_ready_serves_descriptors_above_the_select_ceiling(self):
        import os
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard != resource.RLIM_INFINITY and hard < 1200:
            self.skipTest("descriptor limit is too low")
        resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, 1200), hard))
        held = []
        left = right = None
        try:
            while not held or held[-1] < 1024:
                held.append(os.open(os.devnull, os.O_RDONLY))
            left, right = socket.socketpair()
            self.assertGreaterEqual(left.fileno(), 1024)
            right.sendall(b"x")
            self.assertEqual(gateway.wait_ready([left], [left], 1), ([left], [left]))
        finally:
            for item in (left, right):
                if item:
                    item.close()
            for fd in held:
                os.close(fd)
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))

    def test_full_gateway_refuses_reports_once_and_recovers(self):
        import contextlib
        import io
        log = io.StringIO()
        with patch.object(gateway, "MAX_CLIENTS", 2), contextlib.redirect_stderr(log):
            server = gateway.Gateway(("127.0.0.1", 0), SimpleNamespace())
            threading.Thread(target=server.serve_forever, daemon=True).start()
            held = []
            def greet():
                client = socket.create_connection(server.server_address, timeout=2)
                client.sendall(b"\x05\x01\x00")
                try:
                    return client, client.recv(2)
                except ConnectionResetError:
                    return client, b""
            try:
                for _ in range(2):
                    client, answer = greet()
                    held.append(client)
                    self.assertEqual(answer, b"\x05\x00")
                for _ in range(2):
                    client, answer = greet()
                    client.close()
                    self.assertEqual(answer, b"")
                self.assertEqual(log.getvalue().count("connections busy"), 1)
                held.pop().close()
                deadline = time.monotonic() + 2
                answer = b""
                while answer != b"\x05\x00" and time.monotonic() < deadline:
                    client, answer = greet()
                    held.append(client)
                self.assertEqual(answer, b"\x05\x00")
            finally:
                for client in held:
                    client.close()
                server.shutdown()
                server.server_close()

    def test_unit_allows_descriptors_for_every_connection(self):
        unit = (FILE.parents[1] / "deploy/server-100/systemd/proxy5-auto-us.service").read_text()
        limit = int(unit.split("LimitNOFILE=", 1)[1].splitlines()[0])
        self.assertGreater(limit, gateway.MAX_CLIENTS * 8)

    def test_bad_cache_score_is_discarded_without_losing_valid_neighbor(self):
        corruptions = [
            ("last_success", "invalid"), ("last_success", True),
            ("last_success", float("nan")), ("last_success", float("inf")),
            ("last_checked", []), ("last_checked", -1),
            ("latency_ms", "slow"), ("latency_ms", float("inf")),
            ("history", [1, None]), ("history", "1"),
            ("ok", "true"), ("country", ["US"]),
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            for field, value in corruptions:
                with self.subTest(field=field, value=value):
                    snapshot = self.cached_pair()
                    snapshot["scores"]["damaged"][field] = value
                    path.write_text(json.dumps(snapshot))
                    state = gateway.GeoState(state_file=str(path))
                    self.assertEqual([x["id"] for x in state.choices()], ["good"])
                    self.assertTrue(state.status()["ready"])
                    state.set_candidates(snapshot["candidates"])
                    state.record("damaged", gateway.ProbeResult(True, 10, "US", "1.1.1.1"))
                    self.assertEqual({x["id"] for x in state.choices()}, {"good", "damaged"})

    def test_bad_cache_candidates_and_selection_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            for field, value in [("port", "21201"), ("host", "192.168.1.1"),
                                 ("country", ["US"]), ("failoverTier", "first"),
                                 ("type", "other")]:
                with self.subTest(field=field):
                    snapshot = self.cached_pair()
                    snapshot["candidates"][1][field] = value
                    snapshot["candidates"].append(None)
                    snapshot["selected"] = {"US": ["damaged"], "WORLD": {}}
                    path.write_text(json.dumps(snapshot))
                    state = gateway.GeoState(state_file=str(path))
                    self.assertEqual([x["id"] for x in state.choices()], ["good"])
                    self.assertTrue(state.status()["ready"])

    def test_bad_cache_envelope_does_not_restore_unverified_routes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            for field, value in [("scores", []), ("candidates", {}),
                                 ("version", 2), ("updated", float("nan"))]:
                with self.subTest(field=field):
                    snapshot = self.cached_pair()
                    snapshot[field] = value
                    path.write_text(json.dumps(snapshot))
                    state = gateway.GeoState(state_file=str(path))
                    status = state.status()
                    self.assertIsNone(status["updatedAt"])
                    self.assertEqual(state.choices(), [])
                    json.dumps(status, allow_nan=False)

    def test_socks_connect_success_is_sent_once_after_relay_failure(self):
        self.check_connect_attempts(
            [b"HTTP/1.1 200 OK\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n"],
            OSError("relay stopped"), expected_attempts=1,
        )

    def test_socks_may_retry_before_connect_success(self):
        self.check_connect_attempts(
            [b"HTTP/1.1 502 Bad Gateway\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n"],
            None, expected_attempts=2,
        )

    def check_connect_attempts(self, replies, relay_error, expected_attempts):
        from contextlib import ExitStack
        with ExitStack() as stack:
            client, request = socket.socketpair()
            stack.enter_context(client)
            stack.enter_context(request)
            upstreams = []
            for reply in replies:
                upstream, peer = socket.socketpair()
                stack.enter_context(upstream)
                stack.enter_context(peer)
                peer.sendall(reply)
                upstreams.append(upstream)
            client.settimeout(1)
            client.sendall(b"\x05\x01\x00\x05\x01\x00\x03\x0bexample.com\x01\xbb")
            state = gateway.GeoState()
            candidates = [
                {"id": str(i), "type": "proxy5", "country": "US",
                 "host": "1.1.1.1", "port": 8080 + i}
                for i in range(len(upstreams))
            ]
            handler = gateway.SocksHandler.__new__(gateway.SocksHandler)
            handler.request = request
            handler.server = SimpleNamespace(state=state, group="US")
            with patch.object(state, "choices", return_value=candidates), \
                 patch.object(gateway.socket, "create_connection", side_effect=upstreams) as connect, \
                 patch.object(handler, "relay", side_effect=relay_error) as relay:
                handler._handle()
            request.shutdown(socket.SHUT_WR)
            received = bytearray()
            while True:
                data = client.recv(128)
                if not data:
                    break
                received.extend(data)
            self.assertEqual(bytes(received),
                             b"\x05\x00" + b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            self.assertEqual(connect.call_count, expected_attempts)
            self.assertEqual(relay.call_count, 1)

    def test_relay_drains_request_half_close_and_delivers_response(self):
        from contextlib import ExitStack
        with ExitStack() as stack:
            client, request = socket.socketpair()
            upstream, peer = socket.socketpair()
            for sock in (client, request, upstream, peer):
                stack.enter_context(sock)
                sock.settimeout(0.7)
            handler = gateway.SocksHandler.__new__(gateway.SocksHandler)
            handler.request = request
            errors = []
            def transfer():
                try:
                    handler.relay(upstream)
                except OSError as exc:
                    errors.append(exc)
            worker = threading.Thread(target=transfer, daemon=True)
            worker.start()
            try:
                client.sendall(b"request")
                client.shutdown(socket.SHUT_WR)
                self.assertEqual(peer.recv(7), b"request")
                self.assertEqual(peer.recv(1), b"")
                peer.sendall(b"response")
                peer.shutdown(socket.SHUT_WR)
                self.assertEqual(client.recv(8), b"response")
                self.assertEqual(client.recv(1), b"")
                worker.join(1)
                self.assertFalse(worker.is_alive())
                self.assertEqual(errors, [])
            finally:
                for sock in (client, request, upstream, peer):
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                worker.join(1)

    def test_stalled_receiver_has_bounded_lifetime_and_keeps_reverse_flow(self):
        from contextlib import ExitStack
        with ExitStack() as stack:
            client, request = socket.socketpair()
            upstream, peer = socket.socketpair()
            for sock in (client, request, upstream, peer):
                stack.enter_context(sock)
                sock.settimeout(0.7)
            upstream.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            handler = gateway.SocksHandler.__new__(gateway.SocksHandler)
            handler.request = request
            done = threading.Event()
            errors = []
            def transfer():
                try:
                    handler.relay(upstream)
                except OSError as exc:
                    errors.append(exc)
                finally:
                    done.set()
            def flood():
                try:
                    client.sendall(b"x" * (1024 * 1024))
                except OSError:
                    pass
            with patch.object(gateway, "RELAY_WRITE_TIMEOUT", 0.2, create=True), \
                 patch.object(gateway, "RELAY_IDLE_TIMEOUT", 1.0, create=True):
                worker = threading.Thread(target=transfer, daemon=True)
                writer = threading.Thread(target=flood, daemon=True)
                worker.start()
                writer.start()
                try:
                    # Let one direction fill its local socket buffers.
                    time.sleep(0.03)
                    peer.sendall(b"reverse")
                    self.assertEqual(client.recv(7), b"reverse")
                    self.assertTrue(done.wait(0.6))
                    self.assertEqual(errors, [])
                finally:
                    for sock in (client, request, upstream, peer):
                        try:
                            sock.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                    worker.join(1)
                    writer.join(1)

if __name__ == "__main__":
    main()
