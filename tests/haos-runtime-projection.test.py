#!/usr/bin/env python3
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
sys.dont_write_bytecode = True
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy/haos/transparent-smart-edge-addon/rootfs/usr/bin/project-smartdns-config.py"
spec = importlib.util.spec_from_file_location("project_smartdns_config", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


OPTIONS = {"edge_ipv4": "203.0.113.1", "lan_dns_peers": [], "smartdns_sync_url": "http://panel.example.test/sync"}


class ProjectionTests(unittest.TestCase):
    def test_existing_router_cycle_is_durably_migrated(self):
        original = {
            "directDns": {"host": "10.77.0.10", "port": 53, "timeoutMs": 1500},
            "rules": [{"suffix": "example.com", "conditions": ["internalDns"]}],
            "policyRevision": "revision",
            "sync": {"url": "old", "token": "test-token"},
            "edgeProfiles": {"public": {"ipv4": "203.0.113.8"}},
        }
        base, runtime = module.project(original, {**OPTIONS, "dns_port": 53, "edge_ipv4": "203.0.113.1"})
        self.assertEqual(base["directDns"], runtime["directDns"])
        self.assertEqual(runtime["directDns"]["host"], "9.9.9.11")
        self.assertTrue(runtime["fallbackEnabled"])
        self.assertEqual(base["rules"], original["rules"])
        self.assertEqual(base["policyRevision"], "revision")
        self.assertEqual(runtime["sync"], {"url": OPTIONS["smartdns_sync_url"], "token": "test-token"})
        self.assertEqual(base["sync"], runtime["sync"])
        self.assertEqual(runtime["edgeProfiles"]["local"]["ipv4"], OPTIONS["edge_ipv4"])
        self.assertEqual(runtime["udpListen"]["port"], 53)
        self.assertEqual(runtime["edgeProfiles"]["public"], original["edgeProfiles"]["public"])
        self.assertEqual(original["directDns"]["host"], "10.77.0.10")

    def test_copied_standalone_listeners_are_retired_for_each_edge_target(self):
        original = {
            "loopbackDnsListen": {"host": "127.0.0.1", "port": 53, "profile": "local"},
            "publicDohListen": {"host": "127.0.0.1", "port": 53, "profile": "public"},
            "clients": {"fixture": {"enabled": True}},
            "rules": [{"id": "fixture"}],
        }
        for port in (53, 2053):
            with self.subTest(dns_port=port):
                base, runtime = module.project(original, {**OPTIONS, "dns_port": port})
                for field in ("loopbackDnsListen", "publicDohListen"):
                    self.assertNotIn(field, base)
                    self.assertNotIn(field, runtime)
                self.assertEqual(runtime["udpListen"], {"host": "0.0.0.0", "port": port, "profile": "local"})
                self.assertEqual(base["clients"], original["clients"])
                self.assertEqual(base["rules"], original["rules"])
        # The source seed is copied, never mutated; standalone100 does not use this projector.
        self.assertIn("loopbackDnsListen", original)

    def test_retired_public_alias_cannot_enable_or_override_target_listener(self):
        legacy = {"publicDohListen": {"host": "127.0.0.1", "port": 53}}
        _, disabled = module.project(legacy, {**OPTIONS, "public_dns_enabled": False})
        self.assertNotIn("publicDohListen", disabled)
        self.assertNotIn("publicDoHListen", disabled)
        _, enabled = module.project(legacy, {**OPTIONS, "public_dns_enabled": True, "public_doh_port": 18054})
        self.assertNotIn("publicDohListen", enabled)
        self.assertEqual(enabled["publicDoHListen"], {"host": "0.0.0.0", "port": 18054, "profile": "public"})

    def test_listener_only_migration_is_durable_backed_up_and_idempotent(self):
        (ROOT / ".tmp").mkdir(exist_ok=True)
        for port in (53, 2053):
            with self.subTest(dns_port=port), tempfile.TemporaryDirectory(prefix="dns-listener-migration-", dir=ROOT / ".tmp") as directory:
                directory = Path(directory)
                base_path, options_path, runtime_path = (directory / name for name in ("config.json", "options.json", "runtime.json"))
                options = {**OPTIONS, "dns_port": port}
                original, _ = module.project({"clients": {"fixture": {"enabled": True}}}, options)
                original["loopbackDnsListen"] = {"host": "127.0.0.1", "port": 53, "profile": "local"}
                base_path.write_text(json.dumps(original))
                options_path.write_text(json.dumps(options))
                command = ["python3", str(SCRIPT), str(base_path), str(options_path), str(runtime_path)]
                preview = json.loads(subprocess.run(command + ["--check"], check=True, capture_output=True, text=True).stdout)
                self.assertFalse(preview["upstreamMigration"])
                self.assertTrue(preview["listenerMigration"])
                self.assertEqual(preview["removedListenerFields"], ["loopbackDnsListen"])
                self.assertEqual(json.loads(base_path.read_text()), original)
                self.assertFalse(runtime_path.exists())
                applied = json.loads(subprocess.run(command, check=True, capture_output=True, text=True).stdout)
                self.assertFalse(applied["upstreamMigration"])
                self.assertTrue(applied["listenerMigration"])
                backup = Path(applied["backup"])
                self.assertEqual(json.loads(backup.read_text()), original)
                self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
                self.assertNotIn("loopbackDnsListen", json.loads(base_path.read_text()))
                runtime = json.loads(runtime_path.read_text())
                self.assertNotIn("loopbackDnsListen", runtime)
                self.assertEqual(runtime["udpListen"]["port"], port)
                again = json.loads(subprocess.run(command, check=True, capture_output=True, text=True).stdout)
                self.assertFalse(again["upstreamMigration"])
                self.assertFalse(again["listenerMigration"])
                self.assertIsNone(again["backup"])
                self.assertEqual(json.loads(runtime_path.read_text()), runtime)
                self.assertEqual(len(list(directory.glob("config.json.before-upstream-*"))), 1)

    def test_missing_site_settings_are_named(self):
        for key in OPTIONS:
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "missing add-on option " + key):
                module.project({"sync": {"url": "old"}}, {k: v for k, v in OPTIONS.items() if k != key})

    def test_configured_peer_addresses_are_excluded_even_if_public(self):
        common = {**OPTIONS, "lan_dns_peers": ["10.77.0.10", "2001:4860:4860:0::8888"]}
        base, runtime = module.project({}, common)
        self.assertEqual(base["lanDnsPeers"], ["10.77.0.10", "2001:4860:4860::8888"])
        self.assertEqual(runtime["lanDnsPeers"], base["lanDnsPeers"])
        with self.assertRaisesRegex(ValueError, "direct_dns_host"):
            module.project({}, {**common, "direct_dns_host": "2001:4860:4860::8888"})

    def test_explicit_recursive_or_unbootstrappable_upstream_rejected(self):
        for host in ("10.77.0.10", "10.77.0.12", "127.0.0.1", "203.0.113.1", "dns.example.com", "::1"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                module.project({}, {**OPTIONS, "direct_dns_host": host})
        with self.assertRaises(ValueError):
            module.project({}, {**OPTIONS, "direct_dns_host": "1.1.1.1", "fallback_dns_host": "1.1.1.1"})

    def test_standby_target_settings_are_preserved(self):
        options = {**OPTIONS, "direct_dns_host": "9.9.9.11", "fallback_dns_host": "1.1.1.1", "dns_port": 2053, "doh_port": 28053}
        base, runtime = module.project({}, options)
        self.assertEqual(base["directDns"]["host"], "9.9.9.11")
        self.assertEqual(runtime["fallbackDns"]["host"], "1.1.1.1")
        self.assertEqual(runtime["udpListen"]["port"], 2053)
        self.assertEqual(runtime["dohListen"]["port"], 28053)

    def test_disabling_public_profile_removes_all_public_listeners(self):
        config = {k: {"port": 1} for k in ("publicDoHListen", "publicDnsListen", "dotListen", "tls")}
        _, runtime = module.project(config, {**OPTIONS, "public_dns_enabled": False})
        for key in config:
            self.assertNotIn(key, runtime)

    def test_atomic_projection_is_idempotent_and_check_does_not_mutate(self):
        (ROOT / ".tmp").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="dns-projection-", dir=ROOT / ".tmp") as directory:
            directory = Path(directory)
            base, options, runtime = (directory / name for name in ("config.json", "options.json", "runtime.json"))
            base.write_text(json.dumps({"directDns": {"host": "10.77.0.10"}, "rules": []}))
            options.write_text(json.dumps(OPTIONS))
            command = ["python3", str(SCRIPT), str(base), str(options), str(runtime)]
            subprocess.run(command + ["--check"], check=True, capture_output=True)
            self.assertFalse(runtime.exists())
            self.assertEqual(json.loads(base.read_text())["directDns"]["host"], "10.77.0.10")
            subprocess.run(command, check=True, capture_output=True)
            subprocess.run(command, check=True, capture_output=True)
            self.assertEqual(len(list(directory.glob("config.json.before-upstream-*"))), 1)
            self.assertEqual(json.loads(base.read_text())["directDns"], json.loads(runtime.read_text())["directDns"])
            self.assertEqual(base.stat().st_mode & 0o777, 0o600)
            self.assertEqual(runtime.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
