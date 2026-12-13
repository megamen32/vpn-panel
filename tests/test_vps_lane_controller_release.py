"""Owned Docker-model fixtures for the real controller-only release transaction."""
import copy
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "deploy/vps-lane/controller_release.py"
spec = importlib.util.spec_from_file_location("vps_lane_release", SOURCE)
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)
REVISION = "a" * 40
IMAGE = "sha256:" + "b" * 64


def timestamp():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class DockerModel:
    def __init__(self, folder):
        self.folder = folder
        self.rows = {}
        self.calls = []
        self.counter = 0
        self.failure = None
        self.metadata_revision = REVISION
        self.controller_metadata_revision = REVISION
        self.status_revision = REVISION
        self.restart_count = 0
        self.remove_failure = None
        self.old = self.add(release.CONTROLLER)
        self.xray = self.add(release.XRAY)
        self.capture = self.add(release.CAPTURE)

    def add(self, name, *, label=None):
        self.counter += 1
        ident = f"{self.counter:064x}"
        self.rows[ident] = {
            "Id": ident, "Name": "/" + name, "Image": IMAGE,
            "State": {"Running": True, "StartedAt": "2026-12-10T01:00:00Z", "ExitCode": 0}, "RestartCount": 0,
            "Config": {"Image": "existing-image", "Entrypoint": ["/lane/controller"], "Cmd": None,
                       "Env": ["PATH=/bin", "HAOS_TAIL=1", "VPN_LANE_TAIL_CONFIG=/lane/tail-config.json"],
                       "Labels": {"original": "preserve", **({release.LABEL: label} if label else {})},
                       "WorkingDir": "/root", "User": ""},
            "HostConfig": {"NetworkMode": "host", "AutoRemove": False, "VolumesFrom": None,
                           "Binds": [str(self.folder) + ":/lane:ro"], "RestartPolicy": {"Name": "unless-stopped"},
                           "LogConfig": {"Type": "json-file", "Config": {"max-file": "3"}}},
            "Mounts": [{"Type": "bind", "Source": str(self.folder), "Destination": "/lane", "RW": False, "Propagation": "rprivate"},
                       {"Type": "bind", "Source": "/owned/tailscale", "Destination": "/tailscale", "RW": False, "Propagation": "rprivate"},
                       {"Type": "volume", "Name": "existing-volume", "Source": "/owned/volume", "Destination": "/etc/xray", "RW": True}],
        }
        return ident

    def inspect(self, value):
        for row in self.rows.values():
            if row["Id"] == value or row["Name"].lstrip("/") == value:
                return copy.deepcopy(row)
        return None

    def create(self, name, config):
        self.calls.append(("create", name))
        if self.inspect(name):
            raise RuntimeError("name occupied")
        ident = self.add(name)
        row = self.rows[ident]
        row["Config"] = {key: copy.deepcopy(value) for key, value in config.items() if key != "HostConfig"}
        row["HostConfig"] = copy.deepcopy(config["HostConfig"])
        row["State"]["Running"] = False
        row["State"]["StartedAt"] = "0001-01-01T00:00:00Z"
        row["Mounts"] = []
        for mount in config["HostConfig"]["Mounts"]:
            row["Mounts"].append({"Type": mount["Type"], "Source": mount["Source"], "Name": mount["Source"] if mount["Type"] == "volume" else "",
                                  "Destination": mount["Target"], "RW": not mount["ReadOnly"],
                                  "Propagation": mount.get("BindOptions", {}).get("Propagation", "")})
        if "-candidate-" in name and self.failure in ("create_ack", "create_foreign"):
            fault, self.failure = self.failure, None
            if fault == "create_foreign":
                row["Config"]["Labels"] = {"another-owner": "yes"}
            raise TimeoutError("create acknowledgement lost")
        return {"Id": ident}

    def action(self, ident, action):
        self.calls.append((action, ident))
        row = self.rows[ident]
        if action.startswith("stop?"):
            row["State"]["Running"] = False
            if self.failure == "stop_ack":
                self.failure = None
                raise TimeoutError("stop acknowledgement lost")
        elif action.startswith("rename?name="):
            name = action.partition("=")[2]
            if name == release.CONTROLLER and self.failure == "foreign_canonical":
                self.failure = None
                self.add(name)
            other = self.inspect(name)
            if other and other["Id"] != ident:
                raise RuntimeError("name occupied")
            row["Name"] = "/" + name
            if self.failure == "rename_ack":
                self.failure = None
                raise TimeoutError("rename acknowledgement lost")
        elif action == "start":
            row["State"]["Running"] = True
            row["State"]["StartedAt"] = timestamp()
            if row["Name"].startswith("/vps-lane-admission-"):
                row["State"]["Running"] = False
            elif ident != self.old:
                if self.failure == "start_failure":
                    self.failure = None
                    raise RuntimeError("candidate failed")
                row["RestartCount"] = self.restart_count
                env = dict(item.split("=", 1) for item in row["Config"]["Env"])
                state = self.folder / "planner-state"
                for target in json.loads((self.folder / "targets.json").read_text()):
                    report = {"schema_version": 1, "engine": "bez-vps-lane-adapter", "source_revision": self.status_revision,
                              "release_id": env["BEZ_RELEASE_ID"], "target": target["Name"], "context": "lane:" + target["Name"],
                              "checked_at_ms": int(time.time() * 1000), "observed_current": target["Tags"][0],
                              "current_is_override": True, "planner_family": "ordered_lane", "reason": "hold"}
                    release.atomic(state / (target["Name"] + ".status.json"), release.canonical(report))
        else:
            raise AssertionError(action)

    def remove(self, ident, *, volumes=False):
        self.calls.append(("remove", ident, volumes))
        if self.remove_failure == "retain" and self.rows[ident]["Name"].startswith("/vps-lane-admission-"):
            raise TimeoutError("owned cleanup rejected")
        del self.rows[ident]
        if self.remove_failure == "ack":
            self.remove_failure = None
            raise TimeoutError("delete acknowledgement lost")

    def request(self, method, path, *, raw=False):
        self.calls.append((method, path))
        ident = path.split("/")[2]
        row = self.rows[ident]
        is_controller = row["Config"]["Entrypoint"] == ["/candidate/controller"]
        value = release.canonical({"schema_version": 1,
                                   "engine": "bez-vps-lane-adapter" if is_controller else "bez-autoheal",
                                   "source_revision": self.controller_metadata_revision if is_controller else self.metadata_revision,
                                   "families": ["ordered_lane"]})
        return bytes([1, 0, 0, 0]) + len(value).to_bytes(4, "big") + value


class ControllerReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.folder = Path(self.temporary.name)
        self.profile = {"name": "existing-profile", "folder": str(self.folder), "mount": str(self.folder), "arch": "amd64",
                        "ssh": ["root@fixture.invalid"], "needs_sudo": False}
        self.targets = [{"Name": "vpn2", "Tags": ["direct", "relay"], "Ports": [19850, 19851], "IP": "192.0.2.1"}]
        for name in release.CONFIG_FILES:
            (self.folder / name).write_bytes(json.dumps(self.targets).encode() if name == "targets.json" else b"preserved config")
        (self.folder / "controller").write_bytes(b"old-controller")
        (self.folder / "controller").chmod(0o755)
        self.docker = DockerModel(self.folder)
        self.before = release.inspect_release(self.docker, self.profile)
        self.artifacts = {"controller": b"reviewed-controller", "bez-plan": b"reviewed-planner"}
        self.receipt = {"schema": release.SCHEMA, "source_revision": REVISION, "arch": "amd64",
                        "controller_sha256": release.digest(self.artifacts["controller"]),
                        "planner_sha256": release.digest(self.artifacts["bez-plan"]),
                        "controller_source_sha256": "c" * 64, "tail_source_sha256": "d" * 64}
        original_acceptance = release.acceptance
        self.acceptance = patch.object(release, "acceptance", side_effect=lambda *a, **k: original_acceptance(*a, **{**k, "timeout": 0.05}))
        self.acceptance.start()
        self.addCleanup(self.acceptance.stop)

    def apply(self, migration=None):
        return release.apply_remote(self.docker, self.profile, self.before, self.receipt, self.artifacts, migration)

    def missing_default_tail(self):
        (self.folder / "tail-config.json").unlink()
        self.docker.rows[self.docker.old]["Config"]["Env"] = ["PATH=/bin", "HAOS_TAIL=1"]
        self.before = release.inspect_release(self.docker, self.profile)
        return release.derive_tail_migration({
            "addresses": {"vpn2": ["192.0.2.1", "100.64.0.5", "existing-outbound"]},
            "tailDirect": {"100.64.0.8": ["443", "8443"]},
            "unrelatedSetting": "must not reach generated config",
        })

    def journal(self):
        return json.loads(next((self.folder / "controller-releases").glob("*/receipt.json")).read_text())

    def assert_transport_preserved(self, *, tail_sha=None):
        for name in (release.XRAY, release.CAPTURE):
            self.assertEqual(release.container_identity(self.docker.inspect(name)), self.before["containers"][name])
        ids = {self.docker.xray, self.docker.capture}
        self.assertFalse(any(len(call) >= 2 and call[1] in ids for call in self.docker.calls))
        for name in release.CONFIG_FILES:
            expected = tail_sha if name == "tail-config.json" and tail_sha is not None else self.before["files"][name]
            self.assertEqual(release.file_hash(self.folder / name), expected)

    def assert_old_restored(self):
        old = self.docker.inspect(release.CONTROLLER)
        self.assertEqual(old["Id"], self.docker.old)
        self.assertTrue(old["State"]["Running"])
        self.assertEqual((self.folder / "controller").read_bytes(), b"old-controller")
        self.assertFalse((self.folder / "bez-plan").exists())
        self.assert_transport_preserved()

    def test_success_preserves_transport_tail_environment_mounts_and_old_container(self):
        result = self.apply()
        self.assertEqual(result["status"], "installed")
        active = self.docker.inspect(release.CONTROLLER)
        self.assertNotEqual(active["Id"], self.docker.old)
        old = self.docker.inspect(self.docker.old)
        self.assertFalse(old["State"]["Running"])
        self.assertEqual(old["Name"], "/" + result["previous_name"])
        self.assertIn("HAOS_TAIL=1", active["Config"]["Env"])
        self.assertIn("VPN_LANE_TAIL_CONFIG=/lane/tail-config.json", active["Config"]["Env"])
        mounts = {item["Destination"]: item for item in active["Mounts"]}
        self.assertFalse(mounts["/lane"]["RW"])
        self.assertFalse(mounts["/tailscale"]["RW"])
        self.assertTrue(mounts["/state"]["RW"])
        self.assertEqual(mounts["/etc/xray"]["Name"], "existing-volume")
        self.assertEqual(active["HostConfig"]["LogConfig"], old["HostConfig"]["LogConfig"])
        self.assertEqual(result["readiness"][0]["release_id"], result["release_id"])
        self.assert_transport_preserved()

    def test_mount_enumeration_order_does_not_change_owner_or_abort_release(self):
        original_inspect = self.docker.inspect
        calls = 0

        def reordered(value):
            nonlocal calls
            row = original_inspect(value)
            if row is not None and row["Mounts"]:
                calls += 1
                count = calls % len(row["Mounts"])
                row["Mounts"] = row["Mounts"][count:] + row["Mounts"][:count]
            return row

        with patch.object(self.docker, "inspect", side_effect=reordered):
            result = self.apply()
            self.assertEqual(result["status"], "installed")
            self.assert_transport_preserved()
        self.assertGreater(calls, 10)

    def test_mount_content_or_multiplicity_drift_is_not_normalized(self):
        original = self.docker.inspect(release.CONTROLLER)
        variants = []
        for field, value in (("Source", "/another-owner"), ("Destination", "/changed"),
                             ("RW", True), ("Propagation", "rshared")):
            row = copy.deepcopy(original)
            row["Mounts"][0][field] = value
            variants.append(row)
        duplicate = copy.deepcopy(original)
        duplicate["Mounts"].append(copy.deepcopy(duplicate["Mounts"][-1]))
        variants.append(duplicate)
        reordered_env = copy.deepcopy(original)
        reordered_env["Config"]["Env"].reverse()
        variants.append(reordered_env)
        for row in variants:
            with self.subTest(mounts=row["Mounts"], env=row["Config"]["Env"]):
                self.assertNotEqual(release.container_identity(row),
                                    release.container_identity(original))
                self.docker.rows[self.docker.old] = row
                with self.assertRaises(RuntimeError):
                    self.apply()
                self.assertEqual(self.docker.calls, [])
        self.docker.rows[self.docker.old] = original

    def test_wrong_planner_revision_stops_before_existing_controller_and_cleans_owned_probe(self):
        self.docker.metadata_revision = "f" * 40
        with self.assertRaises(RuntimeError):
            self.apply()
        self.assert_old_restored()
        self.assertFalse(any(call[0].startswith("stop?") for call in self.docker.calls))
        self.assertEqual(len(self.docker.rows), 3)
        self.assertTrue(all(call[2] for call in self.docker.calls if call[0] == "remove"))

    def test_lost_create_acknowledgement_reconciles_exact_owned_candidate(self):
        self.docker.failure = "create_ack"
        self.assertEqual(self.apply()["status"], "installed")
        self.assert_transport_preserved()

    def test_lost_delete_acknowledgement_reconciles_absence_without_replaying(self):
        self.docker.remove_failure = "ack"
        self.assertEqual(self.apply()["status"], "installed")
        self.assert_transport_preserved()

    def test_admission_cleanup_failure_remains_failure_with_original_diagnostics(self):
        self.docker.remove_failure = "retain"
        self.docker.controller_metadata_revision = "f" * 40
        with self.assertRaises(RuntimeError):
            self.apply()
        self.assert_old_restored()
        journal = self.journal()
        self.assertEqual(journal["status"], "rollback_conflict")
        self.assertIn("cleanup", journal["failure"])
        self.assertIn("engine source or ordered-lane capability differs", journal["failure"])
        self.assertTrue(journal["rollback_conflicts"])

    def test_foreign_candidate_after_ambiguous_create_is_never_removed(self):
        self.docker.failure = "create_foreign"
        with self.assertRaises(RuntimeError):
            self.apply()
        self.assert_old_restored()
        foreign = [row for row in self.docker.rows.values() if "another-owner" in row["Config"]["Labels"]]
        self.assertEqual(len(foreign), 1)
        self.assertFalse(any(call[0] == "remove" and call[1] == foreign[0]["Id"] for call in self.docker.calls))

    def test_candidate_failure_restores_bundle_and_exact_old_id_only(self):
        self.docker.failure = "start_failure"
        with self.assertRaises(RuntimeError):
            self.apply()
        self.assert_old_restored()
        self.assertEqual(self.journal()["status"], "rolled_back")

    def test_after_rename_error_reconciles_old_container_name_and_preserves_transport(self):
        self.docker.failure = "rename_ack"
        with self.assertRaises(RuntimeError):
            self.apply()
        self.assert_old_restored()

    def test_after_atomic_replace_error_still_restores_replaced_bytes(self):
        real_atomic = release.atomic
        faulted = False
        def faulty(path, value, mode=0o600):
            nonlocal faulted
            real_atomic(path, value, mode)
            if path == self.folder / "controller" and value == self.artifacts["controller"] and not faulted:
                faulted = True
                raise OSError("after replacement")
        with patch.object(release, "atomic", side_effect=faulty), self.assertRaises(RuntimeError):
            self.apply()
        self.assertTrue(faulted)
        self.assert_old_restored()

    def test_foreign_canonical_owner_is_preserved_and_original_stays_available_stopped(self):
        self.docker.failure = "foreign_canonical"
        with self.assertRaises(RuntimeError):
            self.apply()
        foreign = self.docker.inspect(release.CONTROLLER)
        self.assertNotEqual(foreign["Id"], self.docker.old)
        self.assertNotIn(release.LABEL, foreign["Config"]["Labels"])
        self.assertTrue(foreign["State"]["Running"])
        self.assertFalse(self.docker.inspect(self.docker.old)["State"]["Running"])
        self.assertEqual(self.journal()["status"], "rollback_conflict")
        self.assert_transport_preserved()

    def test_topology_drift_at_admission_withholds_controller_stop(self):
        real_admit = release.admit
        def drift(*args, **kwargs):
            value = real_admit(*args, **kwargs)
            (self.folder / "config.json").write_bytes(b"later topology owner")
            return value
        with patch.object(release, "admit", side_effect=drift), self.assertRaises(RuntimeError):
            self.apply()
        self.assertFalse(any(call[0].startswith("stop?") for call in self.docker.calls))
        self.assertEqual((self.folder / "config.json").read_bytes(), b"later topology owner")
        self.assertTrue(self.docker.inspect(self.docker.old)["State"]["Running"])

    def test_initial_restart_counter_cannot_pass_even_with_fresh_matching_status(self):
        self.docker.restart_count = 3
        with self.assertRaises(RuntimeError):
            self.apply()
        self.assert_old_restored()

    def test_stale_status_cannot_substitute_for_new_shared_engine_round(self):
        self.docker.status_revision = "e" * 40
        with self.assertRaises(RuntimeError):
            self.apply()
        self.assert_old_restored()

    def test_nonregular_state_directory_is_rejected_before_controller_stop(self):
        os.mkfifo(self.folder / "planner-state")
        started = time.monotonic()
        with self.assertRaises(RuntimeError):
            self.apply()
        self.assertLess(time.monotonic() - started, 1)
        self.assertFalse(any(call[0].startswith("stop?") for call in self.docker.calls))
        self.assert_old_restored()

    def test_config_receipt_and_artifact_admission_reject_drift_without_live_actions(self):
        for change in ("artifact", "current", "host"):
            with self.subTest(change=change):
                before, artifacts, profile = copy.deepcopy(self.before), dict(self.artifacts), dict(self.profile)
                if change == "artifact":
                    artifacts["controller"] += b"changed"
                elif change == "current":
                    before["containers"][release.CONTROLLER]["id"] = "f" * 64
                else:
                    profile["name"] = "different-profile"
                with self.assertRaises(RuntimeError):
                    release.apply_remote(self.docker, profile, before, self.receipt, artifacts)
                self.assertEqual(self.docker.calls, [])
        self.assert_old_restored()

    def test_missing_haos_tail_uses_only_canonical_mapping_and_receipts_its_absent_cas(self):
        migration = self.missing_default_tail()
        result = self.apply(migration)
        tail_path = self.folder / "tail-config.json"
        raw = tail_path.read_bytes()
        self.assertEqual(json.loads(raw), {
            "routes": {"192.0.2.1": "100.64.0.5"}, "direct": {"100.64.0.8": ["443", "8443"]},
        })
        self.assertEqual(tail_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(tail_path.stat().st_nlink, 1)
        sha = release.digest(raw)
        self.assertEqual(result["status"], "installed")
        self.assertEqual(result["tail_config_migration"], {
            "source": "operatorTools.vpsLane", "before_sha256": None,
            "candidate_sha256": sha, "targets_sha256": self.before["files"]["targets.json"],
        })
        self.assertEqual(result["candidate_files"]["tail-config.json"], sha)
        self.assert_transport_preserved(tail_sha=sha)
        self.assertEqual(self.docker.inspect(self.docker.old)["Name"], "/" + result["previous_name"])
        self.assertFalse(self.docker.inspect(self.docker.old)["State"]["Running"])

    def test_missing_tail_without_canonical_source_rejects_before_any_controller_action(self):
        self.missing_default_tail()
        with self.assertRaisesRegex(RuntimeError, "canonical operatorTools"):
            self.apply()
        self.assertEqual(self.docker.calls, [])
        self.assertFalse((self.folder / "controller-releases").exists())
        self.assert_old_restored()

    def test_canonical_tail_binding_must_match_inspected_target_bytes(self):
        migration = self.missing_default_tail()
        migration["target_bindings"]["vpn2"] = "192.0.2.2"
        with self.assertRaisesRegex(RuntimeError, "inspected lane targets"):
            self.apply(migration)
        self.assertEqual(self.docker.calls, [])
        self.assert_old_restored()

    def test_existing_tail_file_is_not_rewritten_by_canonical_migration(self):
        migration = release.derive_tail_migration({"addresses": {"vpn2": ["192.0.2.1", "100.64.0.5", "direct"]}})
        result = self.apply(migration)
        self.assertNotIn("tail_config_migration", result)
        self.assertNotIn("tail-config.json", result["candidate_files"])
        self.assert_transport_preserved()

    def test_explicit_custom_tail_path_does_not_create_default_file(self):
        self.missing_default_tail()
        self.docker.rows[self.docker.old]["Config"]["Env"].append("VPN_LANE_TAIL_CONFIG=/tailscale/operator-tail.json")
        self.before = release.inspect_release(self.docker, self.profile)
        result = self.apply()
        self.assertEqual(result["status"], "installed")
        self.assertNotIn("tail_config_migration", result)
        self.assertFalse((self.folder / "tail-config.json").exists())
        self.assert_transport_preserved()

    def test_tail_created_by_release_returns_to_absent_on_candidate_failure(self):
        migration = self.missing_default_tail()
        self.docker.failure = "start_failure"
        with self.assertRaisesRegex(RuntimeError, "rolled_back"):
            self.apply(migration)
        self.assertFalse((self.folder / "tail-config.json").exists())
        self.assertEqual(self.journal()["status"], "rolled_back")
        self.assert_old_restored()

    def test_later_tail_owner_during_admission_prevents_controller_stop(self):
        migration = self.missing_default_tail()
        real_admit = release.admit
        def drift(*args, **kwargs):
            result = real_admit(*args, **kwargs)
            (self.folder / "tail-config.json").write_bytes(b"later operator configuration")
            return result
        with patch.object(release, "admit", side_effect=drift), self.assertRaises(RuntimeError):
            self.apply(migration)
        self.assertFalse(any(call[0].startswith("stop?") for call in self.docker.calls))
        self.assertEqual((self.folder / "tail-config.json").read_bytes(), b"later operator configuration")
        self.assertTrue(self.docker.inspect(self.docker.old)["State"]["Running"])
        self.assert_transport_preserved(tail_sha=release.digest(b"later operator configuration"))

    def test_absent_link_cas_never_overwrites_a_later_tail_owner(self):
        migration = self.missing_default_tail()
        real_link = release.os.link
        def collision(source, destination, **kwargs):
            self.assertEqual(Path(destination), self.folder / "tail-config.json")
            Path(destination).write_bytes(b"later owner at atomic publication")
            return real_link(source, destination, **kwargs)
        with patch.object(release.os, "link", side_effect=collision), self.assertRaisesRegex(RuntimeError, "rollback_conflict"):
            self.apply(migration)
        self.assertEqual((self.folder / "tail-config.json").read_bytes(), b"later owner at atomic publication")
        self.assertEqual(self.journal()["status"], "rollback_conflict")
        self.assertFalse(any(row["Name"].startswith("/vps-lane-controller-candidate-") for row in self.docker.rows.values()))
        self.assert_transport_preserved(tail_sha=release.digest(b"later owner at atomic publication"))

    def test_after_tail_publication_sync_failure_removes_only_owned_file(self):
        migration = self.missing_default_tail()
        real_sync = release.sync_dir
        faulted = False
        def sync_failure(path):
            nonlocal faulted
            real_sync(path)
            if Path(path) == self.folder and (self.folder / "tail-config.json").exists() and not faulted:
                faulted = True
                raise OSError("after tail publication fsync")
        with patch.object(release, "sync_dir", side_effect=sync_failure), self.assertRaisesRegex(RuntimeError, "rolled_back"):
            self.apply(migration)
        self.assertTrue(faulted)
        self.assertFalse((self.folder / "tail-config.json").exists())
        self.assert_old_restored()


class TailConfigTests(unittest.TestCase):
    def test_canonical_tail_derivation_rejects_non_tailnet_and_broader_allowlists(self):
        valid = {"addresses": {"vpn2": ["192.0.2.1", "100.64.0.5", "direct"]}}
        invalid = [
            {"addresses": {"vpn2": ["192.0.2.1", "192.0.2.5", "direct"]}},
            {**valid, "tailDirect": {"192.0.2.8": ["443"]}},
            {**valid, "tailDirect": {"100.64.0.8": ["0"]}},
            {**valid, "tailDirect": {"100.64.0.8": ["65536"]}},
            {**valid, "tailDirect": {"100.64.0.8": [443]}},
            {"addresses": {"vpn2": ["192.0.2.1", "100.64.0.5", "direct"],
                           "other": ["192.0.2.1", "100.64.0.6", "relay"]}},
        ]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                release.derive_tail_migration(value)
        with self.assertRaises(RuntimeError):
            release.validate_tail_config({"routes": {"192.0.2.1": "100.64.0.5"}, "direct": {}, "fallback": "any"})


class StartedAtTests(unittest.TestCase):
    def test_docker_nanoseconds_and_offset_convert_to_exact_integer_milliseconds(self):
        for value, expected in (
                ("2026-12-13T14:05:03.310814056Z", 1797170703310),
                ("2026-12-13T14:05:03.999999999Z", 1797170703999),
                ("2026-12-13T14:05:03.000000001Z", 1797170703000),
                ("2026-12-13T14:05:03.3Z", 1797170703300),
                ("2026-12-13T14:05:03.310814Z", 1797170703310),
                ("2026-12-13T14:05:03Z", 1797170703000),
                ("2026-12-13T17:05:03.310814056+03:00", 1797170703310)):
            with self.subTest(value=value):
                self.assertEqual(release.started_ms({"State": {"StartedAt": value}}), expected)

    def test_malformed_or_unbounded_precision_cannot_be_truncated_into_valid_time(self):
        for value in ("2026-12-13T14:05:03.310814BADZ", "2026-12-13T14:05:03.3108140567Z",
                      "2026-12-13T14:05:03.310814056", "2026-12-13T14:05:03Zextra",
                      "2026-12-13T14:05:03.Z", "2026-13-13T14:05:03Z", None):
            with self.subTest(value=value):
                with self.assertRaises((RuntimeError, ValueError, TypeError)):
                    release.started_ms({"State": {"StartedAt": value}})


class ExactSourceBuildTests(unittest.TestCase):
    def test_build_uses_exact_git_objects_and_embeds_revision_despite_dirty_worktree(self):
        self.assertIsNotNone(shutil.which("git"), "release fixture requires Git")
        self.assertIsNotNone(shutil.which("go"), "release fixture requires the existing Go toolchain")
        with tempfile.TemporaryDirectory(prefix="bez-owned-lane-git-") as temporary:
            repo = Path(temporary)
            source = repo / "deploy/vps-lane"
            source.mkdir(parents=True)
            original = b'package main\nimport "fmt"\nvar sourceRevision="unset"\nfunc main(){fmt.Print(sourceRevision)}\n'
            (source / "controller.go").write_bytes(original)
            (source / "tail.go").write_bytes(b"package main\n")
            def git(*args):
                return subprocess.run(["git", "-C", str(repo), "-c", "commit.gpgsign=false", "-c", "user.name=Owned fixture",
                                       "-c", "user.email=fixture@example.invalid", *args], capture_output=True, check=True, timeout=5).stdout.decode().strip()
            git("init", "-q")
            git("add", "deploy")
            git("commit", "-qm", "owned exact-source fixture")
            revision = git("rev-parse", "HEAD")
            planner = repo / "planner"
            subprocess.run(["go", "build", "-p=2", "-o", str(planner), "controller.go", "tail.go"], cwd=source,
                           env={**os.environ, "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "amd64", "GO111MODULE": "off", "GOWORK": "off", "GOTOOLCHAIN": "local", "GOMAXPROCS": "2", "GOFLAGS": ""},
                           check=True, timeout=90)
            (source / "controller.go").write_bytes(b"dirty worktree must not compile\n")
            receipt, artifacts = release.build(repo, revision, planner, "amd64")
            self.assertEqual(receipt["source_revision"], revision)
            self.assertEqual(receipt["controller_source_sha256"], release.digest(original))
            self.assertEqual(receipt["planner_sha256"], release.digest(planner.read_bytes()))
            candidate = repo / "candidate"
            candidate.write_bytes(artifacts["controller"])
            candidate.chmod(0o700)
            self.assertEqual(subprocess.check_output([str(candidate)], timeout=5).decode(), revision)


if __name__ == "__main__":
    unittest.main()
