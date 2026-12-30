#!/usr/bin/env python3
"""Behavioral deployment regressions; no production hosts or credentials."""
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "scripts/deploy-router-transparent-smart-edge.sh"
HELPER = ROOT / "deploy/haos/transparent-smart-edge-addon/rootfs/usr/bin/apply-smartdns-policy.py"


def shell_function(name):
    text = DEPLOY.read_text()
    return re.search(r"(?ms)^" + name + r"\(\) \{.*?^\}", text).group(0)


class RouterCanary(unittest.TestCase):
    def run_canary(self, failure):
        source = r'''
set -euo pipefail
router_ip=10.77.0.10
public_edge_ip=203.0.113.1
nslookup() {
  case "$1" in chatgpt.com) ip=203.0.113.1 ;; *) ip=198.51.100.10 ;; esac
  if [ "$1" = www.apple.com ]; then
    case "$FAILURE" in direct-dns) return 1 ;; direct-alias) ip=203.0.113.1 ;; esac
  fi
  printf 'Server: %s\nAddress: %s#53\n\nName: %s\nAddress: %s\n' "$router_ip" "$router_ip" "$1" "$ip"
}
curl() {
  case "$*" in
    *3125*) phase=world ;;
    *3126*) phase=fi ;;
    *3127*) phase=us ;;
    *3128*) phase=de ;;
    *www.apple.com/library/test/success.html*) phase=direct ;;
    *example.com*) phase=example ;;
    *account.minimax.io*) phase=minimax ;;
    *) phase=tls ;;
  esac
  if [ "$phase" = "$FAILURE" ]; then printf 000; return 7; fi
  case "$phase" in world|fi|us|de) printf 204 ;; *) printf 200 ;; esac
}
'''
        source += shell_function("dns_a_answers") + "\n" + shell_function("client_canary")
        # Exercise the actual apply/rollback branch with isolated transport stubs.
        source += r'''
action=--apply
configure_router_dns() { return 0; }
remote_run() {
  case "$1" in
    --public-alias-apply) printf 'applied backup=/fixture/owned-backup\n' ;;
    --rollback) printf 'fixture rollback: %s\n' "$2" >&2 ;;
  esac
}
'''
        source += '\ncase "$action" in\n' + DEPLOY.read_text().split('\ncase "$action" in\n', 1)[1]
        return subprocess.run(["bash", "-c", source], env={**os.environ, "FAILURE": failure}, capture_output=True, text=True)

    def test_every_required_lane_fails_and_restores_the_recorded_backup(self):
        for lane in ["tls", "world", "fi", "us", "de", "direct", "minimax", "direct-dns", "direct-alias"]:
            with self.subTest(lane=lane):
                result = self.run_canary(lane)
                self.assertNotEqual(result.returncode, 0, f"{lane} was silently accepted")
                self.assertIn("fixture rollback: /fixture/owned-backup", result.stderr)

    def test_all_required_lanes_succeed(self):
        result = self.run_canary("")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("LAN canary OK", result.stdout)
        self.assertNotIn("fixture rollback:", result.stderr)

    def test_unrelated_example_https_outage_does_not_roll_back(self):
        result = self.run_canary("example")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("LAN canary OK", result.stdout)
        self.assertNotIn("fixture rollback:", result.stderr)

    def test_cleanup_does_not_hide_installer_failure(self):
        source = r'''
set -euo pipefail
panel_dir=/fixture
router=fixture-router
haos_ip=10.77.0.12
router_ip=10.77.0.10
public_edge_ip=203.0.113.1
router_dns_script=/fixture/configure-smart-dns.sh
router_dns_pool_script=/fixture/smart-dns-pool.sh
router_dns_rules=/fixture/rules
sudo() { return 0; }
scp() { return 0; }
sh() { case "$*" in *--check*|*-n*) return 0 ;; *) return 42 ;; esac; }
rm() { return 0; }
mkdir() { return 0; }
export -f sh rm mkdir
ssh() {
  cmd="${*: -1}"
  case "$cmd" in
    *configure-smart-dns.sh*) bash -c "$cmd" ;;
    *) return 0 ;;
  esac
}
'''
        source += shell_function("configure_router_dns")
        source += '\nconfigure_router_dns\n'
        result = subprocess.run(["bash", "-c", source], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)


class PolicyProjection(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("policy_apply", HELPER)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)

    def test_project_preserves_target_topology_and_private_options(self):
        target = {"directDns": {"host": "9.9.9.11", "port": 53}, "httpProxy": {"host": "127.0.0.1", "port": 24128}, "udpListen": {"port": 2053}, "edgeAuth": {"token": "target-token"}, "rules": []}
        source = {"directDns": {"host": "10.77.0.10"}, "httpProxy": {"host": "bad"}, "udpListen": {"port": 53}, "edgeAuth": {"token": "foreign-token"}, "rules": [{"domain": "example.org", "route": "proxy"}], "policyRevision": "a" * 64}
        actual = self.module.project_policy(target, source)
        for key in ["directDns", "httpProxy", "udpListen", "edgeAuth"]:
            self.assertEqual(actual[key], target[key])
        self.assertEqual(actual["rules"], source["rules"])
        self.assertEqual(actual["policyRevision"], source["policyRevision"])

    def test_cycle_is_rejected_before_target_files_change(self):
        for host in ["10.77.0.10", "10.77.0.12", "10.77.0.40"]:
            with self.subTest(host=host), self.assertRaises(ValueError):
                self.module.project_policy({"directDns": {"host": host}, "rules": []}, {"rules": [], "policyRevision": "a" * 64})

    def test_projected_target_keeps_its_sync_and_excludes_its_dns_peers(self):
        policy = {"rules": [], "policyRevision": "a" * 64, "sync": {"url": "http://other.example.test"}}
        target = {
            "directDns": {"host": "9.9.9.11"},
            "lanDnsPeers": ["9.9.9.9"],
            "sync": {"url": "http://panel.example.test/sync", "token": "fixture"},
        }
        self.assertEqual(self.module.project_policy(target, policy)["sync"], target["sync"])
        with self.assertRaisesRegex(ValueError, "outside the LAN serving pool"):
            self.module.project_policy({**target, "directDns": {"host": "9.9.9.9"}}, policy)

    def test_invalid_revision_is_rejected(self):
        with self.assertRaises(ValueError):
            self.module.project_policy({"directDns": {"host": "9.9.9.11"}}, {"rules": [], "policyRevision": "stale"})

    def test_atomic_write_rejects_changed_precondition(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "config.json"
            path.write_text('{"revision":"newer"}\n')
            with self.assertRaises(RuntimeError):
                self.module.atomic_write(path, b'{"revision":"older"}\n', expected=b'{}\n')
            self.assertEqual(json.loads(path.read_text())["revision"], "newer")

    def apply_fixture(self, directory, revision=None):
        value = {"directDns": {"host": "9.9.9.11", "port": 53}, "rules": [],
                 "policyRevision": revision or "b" * 64, "sync": {"url": "http://old.invalid"}}
        config, runtime = Path(directory) / "config.json", Path(directory) / "runtime.json"
        config.write_bytes(self.module.encoded(value))
        runtime.write_bytes(self.module.encoded(value))
        args = SimpleNamespace(config=config, runtime=runtime, expected_revision="a" * 64,
                               previous_revision=value["policyRevision"], bootstrap_identity=False,
                               project_only=False, pid=12345, timeout=0.03)
        payload = {"rules": [], "policyRevision": "a" * 64, "sync": {"url": "http://new.invalid"}}
        status = {"ok": True, "appliedPolicyRevision": value["policyRevision"], "policyReloadGeneration": 0}
        return args, payload, status

    def test_apply_requires_successful_hup_generation_and_exact_consumed_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            args, payload, status = self.apply_fixture(td)

            def signal_resolver(pid, sig):
                if sig:
                    status.update(appliedPolicyRevision=json.loads(args.runtime.read_bytes())["policyRevision"],
                                  policyReloadGeneration=status["policyReloadGeneration"] + 1,
                                  policyConfigurationFingerprint=hashlib.sha256(args.runtime.read_bytes()).hexdigest())

            with patch.object(self.module, "read_status", side_effect=lambda runtime: status.copy()), patch.object(self.module.os, "kill", side_effect=signal_resolver):
                result = self.module.apply(args, payload)
            self.assertEqual(result["policyReloadGeneration"], 1)
            self.assertEqual(result["appliedPolicyRevision"], "a" * 64)
            self.assertEqual(json.loads(args.config.read_bytes())["directDns"]["host"], "9.9.9.11")

    def test_unchanged_revision_without_hup_ack_fails_and_restores_both_files(self):
        with tempfile.TemporaryDirectory() as td:
            args, payload, status = self.apply_fixture(td, "a" * 64)
            original = {p: p.read_bytes() for p in (args.config, args.runtime)}
            with patch.object(self.module, "read_status", return_value=status), patch.object(self.module.os, "kill"), patch.object(self.module.time, "sleep"):
                with self.assertRaisesRegex(RuntimeError, "did not acknowledge"):
                    self.module.apply(args, payload)
            for path, data in original.items():
                self.assertEqual(path.read_bytes(), data)

    def test_stale_job_cannot_overwrite_a_different_live_revision(self):
        with tempfile.TemporaryDirectory() as td:
            args, payload, status = self.apply_fixture(td)
            original = args.config.read_bytes()
            status["appliedPolicyRevision"] = "c" * 64
            with patch.object(self.module, "read_status", return_value=status), patch.object(self.module.os, "kill") as kill:
                with self.assertRaisesRegex(RuntimeError, "stale"):
                    self.module.apply(args, payload)
            self.assertEqual(args.config.read_bytes(), original)
            kill.assert_not_called()

    def test_rollback_does_not_replace_a_newer_uncoordinated_writer(self):
        with tempfile.TemporaryDirectory() as td:
            args, payload, status = self.apply_fixture(td)
            newer = self.module.encoded({"policyRevision": "c" * 64})

            def signal_resolver(pid, sig):
                if sig:
                    args.runtime.write_bytes(newer)

            with patch.object(self.module, "read_status", return_value=status), patch.object(self.module.os, "kill", side_effect=signal_resolver), patch.object(self.module.time, "sleep"):
                with self.assertRaises(RuntimeError):
                    self.module.apply(args, payload)
            self.assertEqual(args.runtime.read_bytes(), newer)


class PolicyStoreMigration(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("store_migration", ROOT / "scripts/migrate-smart-dns-policy-store.py")
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)

    def test_private_store_migration_is_idempotent_and_preserves_backup(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            legacy = base / "smart-dns-policy.json"
            data = b'{"rules":[]}\n'
            legacy.write_bytes(data)
            checked = self.module.migrate(base, os.getuid(), os.getgid())
            self.assertFalse(checked["applied"])
            self.assertFalse((base / "smart-dns").exists())
            result = self.module.migrate(base, os.getuid(), os.getgid(), True)
            self.assertTrue(legacy.is_symlink())
            self.assertEqual(legacy.read_bytes(), data)
            self.assertEqual(Path(result["backupPath"]).read_bytes(), data)
            self.assertEqual((base / "smart-dns").stat().st_mode & 0o777, 0o750)
            self.assertEqual(legacy.stat().st_mode & 0o777, 0o600)
            repeated = self.module.migrate(base, os.getuid(), os.getgid(), True)
            self.assertTrue(repeated["alreadyMigrated"])
            self.assertNotIn("backupPath", repeated)

    def test_conflicting_target_refuses_without_changing_original(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            legacy = base / "smart-dns-policy.json"
            legacy.write_text('{"rules":[]}')
            (base / "smart-dns").mkdir()
            target = base / "smart-dns/policy.json"
            target.write_text('{"rules":[{"id":"newer"}]}')
            with self.assertRaisesRegex(ValueError, "differs"):
                self.module.migrate(base, os.getuid(), os.getgid(), True)
            self.assertFalse(legacy.is_symlink())
            self.assertEqual(json.loads(target.read_text())["rules"][0]["id"], "newer")


class StandbyRelease(unittest.TestCase):
    def test_explicit_independent_profile_changes_only_owned_network_options(self):
        source = (ROOT / "scripts/deploy-server44-smart-edge-standby.sh").read_text()
        program = re.search(r"python3 - \"\$work/data\" .*? <<'PY'\n(.*?)\nPY", source, re.S).group(1)
        defaults_path = ROOT / "deploy/server-44/smart-edge-standby/options.json"
        for profile in ["preserve", "independent"]:
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as td:
                base = Path(td)
                original = {"dns_port": 2053, "custom_option": "keep", "direct_dns_host": "9.9.9.11",
                            "direct_dns_port": 53, "direct_dns_timeout_ms": 3000,
                            "fallback_dns_host": "1.1.1.1", "fallback_dns_enabled": True}
                (base / "options.json").write_text(json.dumps(original))
                (base / "config.json").write_text(json.dumps({"directDns": {"host": "9.9.9.11", "port": 53}}))
                result = subprocess.run(["python3", "-", td, str(defaults_path), "existing", profile], input=program, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                actual = json.loads((base / "options.json").read_text())
                self.assertEqual(actual["custom_option"], "keep")
                self.assertEqual(actual["dns_port"], 2053)
                self.assertEqual(actual["direct_dns_host"], "8.8.8.8" if profile == "independent" else "9.9.9.11")
                self.assertEqual(actual["fallback_dns_host"], "9.9.9.9" if profile == "independent" else "1.1.1.1")
                self.assertEqual(actual["direct_dns_timeout_ms"], 2000 if profile == "independent" else 3000)

    def test_reads_version_from_archived_addon_without_shell_quote_loss(self):
        source = (ROOT / "scripts/deploy-server44-smart-edge-standby.sh").read_text()
        assignment = next(line for line in source.splitlines() if line.startswith("source_version="))
        with tempfile.TemporaryDirectory() as td:
            for value in ['"0.1.37"', "'0.1.37'", "0.1.37"]:
                with self.subTest(value=value):
                    (Path(td) / "config.yaml").write_text(f"version: {value}\n")
                    result = subprocess.run(["bash", "-c", 'addon="$1"\n' + assignment + '\nprintf "%s" "$source_version"', "fixture", td], capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, "0.1.37", result.stderr)


if __name__ == "__main__":
    unittest.main()
