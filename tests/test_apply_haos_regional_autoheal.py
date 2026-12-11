#!/usr/bin/env python3
"""Regression checks for deploy boundaries; no network or production writes."""
import copy
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

HELPER = Path(__file__).resolve().parents[1] / "scripts/apply-haos-regional-autoheal.py"
spec = importlib.util.spec_from_file_location("autoheal_deploy", HELPER)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def fixtures(runtime=False):
    original = {
        "log": {"level": "warn"},
        "inbounds": [{"tag": "lan-ru-http", "type": "http", "listen": "0.0.0.0",
                      "listen_port": 23130, "users": [{"username": "fixture", "password": "fixture"}]}],
        "route": {"final": "world-auto", "rules": [
            {"domain_suffix": ["openai.com"], "outbound": "ai-route"},
            {"inbound": ["lan-ru-http"], "outbound": "direct"}]},
        "experimental": {"clash_api": {"external_controller": "127.0.0.1:19095"}},
        "outbounds": [{"type": "direct", "tag": "direct"}] +
                     [{"type": "vless", "tag": r + "-old", "uuid": "fixture-" + r} for r in ["de", "us", "fi"]] +
                     [{"type": "urltest", "tag": r + "-regional", "outbounds": [r + "-old"], "interval": "10s"}
                      for r in ["de", "us", "fi"]] +
                     [{"type": "urltest", "tag": "world-auto", "outbounds": ["de-old", "us-old", "fi-old"]}],
    }
    if runtime:
        original["outbounds"].append({"type": "selector", "tag": "openai-us-route",
                                       "outbounds": ["us-old", "fi-old", "de-old"], "default": "us-old"})
        original["outbounds"].append({"type": "selector", "tag": "openai-codex-route",
                                       "outbounds": ["openai-us-route", "us-old", "fi-old", "de-old"],
                                       "default": "openai-us-route"})
        original["inbounds"].append({"type": "http", "tag": "openai-us-probe-0",
                                      "listen": "127.0.0.1", "listen_port": 19094})
        original["route"]["rules"].append({"inbound": ["openai-us-probe-0"], "outbound": "us-old"})
    candidate = copy.deepcopy(original)
    for tag, port in mod.TAGS.items():
        candidate["outbounds"].append({
            "type": "vless", "tag": tag, "server": "10.77.0.11", "server_port": port, "uuid": "fixture",
            "tls": {"enabled": True, "server_name": "fixture.example",
                    "utls": {"enabled": True}, "reality": {"enabled": True}},
        })
    groups = dict(mod.GROUPS)
    if runtime:
        groups["openai-us-route"] = list(mod.TAGS)
        groups["openai-codex-route"] = list(mod.TAGS)
    for outbound in candidate["outbounds"]:
        if outbound["tag"] in groups:
            outbound["outbounds"] += groups[outbound["tag"]]
    if runtime:
        for index, tag in enumerate(mod.TAGS, 1):
            candidate["inbounds"].append({"type": "http", "tag": "openai-us-probe-" + str(index),
                                          "listen": "127.0.0.1", "listen_port": 19095 + index})
            candidate["route"]["rules"].append({"inbound": ["openai-us-probe-" + str(index)], "outbound": tag})
    return original, candidate


class Boundaries(unittest.TestCase):
    def test_source_additions_and_repeat_are_accepted(self):
        old, new = fixtures()
        mod.check_source(old, new)
        mod.check_source(new, new)

    def test_old_credentials_cannot_change(self):
        old, new = fixtures()
        next(x for x in new["outbounds"] if x["tag"] == "de-old")["uuid"] = "changed"
        with self.assertRaises(mod.Refused):
            mod.check_source(old, new)

    def test_existing_reserve_cannot_disappear(self):
        old, new = fixtures()
        next(x for x in new["outbounds"] if x["tag"] == "de-regional")["outbounds"] = ["de-panel-auto"]
        with self.assertRaises(mod.Refused):
            mod.check_source(old, new)

    def test_auto_destination_cannot_loop_into_edge(self):
        old, new = fixtures()
        next(x for x in new["outbounds"] if x["tag"] == "de-panel-auto")["server_port"] = 3128
        with self.assertRaises(mod.Refused):
            mod.check_source(old, new)

    def test_runtime_preserves_existing_ports_and_accepts_allocator_gap(self):
        old, new = fixtures(runtime=True)
        self.assertEqual(sorted(mod.check_runtime(old, new, 19095)), [19096, 19097, 19098])

    def test_controller_collision_is_rejected_before_reload(self):
        old, new = fixtures(runtime=True)
        new["inbounds"][-1]["listen_port"] = 19095
        with self.assertRaisesRegex(mod.Refused, "collision"):
            mod.check_runtime(old, new, 19095)

    def test_existing_auth_and_domain_rules_are_protected(self):
        for mutation in ["auth", "domain"]:
            with self.subTest(mutation=mutation):
                old, new = fixtures(runtime=True)
                if mutation == "auth":
                    new["inbounds"][0]["users"][0]["password"] = "changed"
                else:
                    new["route"]["rules"][0]["domain_suffix"] = ["different.example"]
                with self.assertRaises(mod.Refused):
                    mod.check_runtime(old, new, 19095)

    def test_recovery_archive_never_changes_parent_directory_modes(self):
        raw = mod.pack({"data/singbox.json": {"data": b"{}", "uid": 1000, "gid": 1000, "mode": 0o664}},
                       parents=False)
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            members = archive.getmembers()
            self.assertEqual([x.name for x in members], ["data/singbox.json"])
            self.assertTrue(members[0].isfile())
            self.assertEqual((members[0].uid, members[0].gid, members[0].mode), (1000, 1000, 0o664))

    def test_snapshot_refuses_symlinks(self):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as archive:
            info = tarfile.TarInfo("data/singbox.json")
            info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
            archive.addfile(info)
        with self.assertRaises(mod.Refused):
            mod.unpack(raw.getvalue(), ["data/singbox.json"])

    def test_gcompat_exact_pid_match_and_ambiguity_refusal(self):
        with tempfile.TemporaryDirectory() as temporary:
            proc = Path(temporary) / "proc"
            proc.mkdir()
            def add(pid, args):
                directory = proc / str(pid)
                directory.mkdir()
                (directory / "cmdline").write_bytes(b"\0".join(x.encode() for x in args) + b"\0")
            add(147, ["ld-linux-x86-64.so.2", "--argv0", "/usr/bin/sing-box", "--",
                      "/usr/bin/sing-box", "run", "-c", mod.RUNTIME])
            add(148, ["/usr/bin/smart-edge"])
            class Local:
                def shell(self, script, **_):
                    script = script.replace("/proc/", str(proc) + "/")
                    script = script.replace('kill -HUP "$matched_pid"', ":")
                    result = subprocess.run(["bash", "-ceu", script], capture_output=True)
                    mod.require(result.returncode == 0, "ambiguous PID")
                    return result.stdout
            self.assertEqual(mod.Remote.hup(Local()), 147)
            add(219, ["/usr/bin/sing-box", "run", "-c", mod.RUNTIME])
            with self.assertRaises(mod.Refused):
                mod.Remote.hup(Local())

    def test_rollback_cas_conflict_never_stops_or_signals_service(self):
        backup = "/data/deploy-backups/router-autoheal-20261112T000000Z-abcdef123456"
        manifest = {"schema": 1, "target": "server44", "container_id": "f" * 64,
                    "backup": backup, "protected": {}, "before_api": {}, "files": {}}
        data = {}
        for index, path in enumerate([mod.SOURCE, mod.RUNTIME]):
            manifest["files"][path] = {"before_sha": mod.sha(b"old"), "after_sha": mod.sha(b"new"),
                                      "backup_file": "before-" + str(index),
                                      "metadata": {"uid": 0, "gid": 0, "mode": 0o600}}
            data[backup + "/before-" + str(index)] = b"old"
            data[path] = b"new"
        class Fake:
            target, cid = "server44", "f" * 64
            def __init__(self, race):
                self.race, self.actions = race, []
            def copy_out(self, path):
                return {"data": data[path]}
            def shell(self, *_args, **_kwargs):
                self.actions.append("atomic-attempt")
                data[mod.SOURCE] = b"foreign writer"
                raise mod.Refused("CAS lost")
            def host(self, *_args, **_kwargs):
                self.actions.append("stop")
                raise AssertionError("must not stop")
        data[mod.SOURCE] = b"foreign writer"
        first = Fake(False)
        with self.assertRaisesRegex(mod.Refused, "CAS conflict"):
            mod.rollback(first, backup, manifest)
        self.assertEqual(first.actions, [])
        data[mod.SOURCE] = b"new"
        second = Fake(True)
        with self.assertRaisesRegex(mod.Refused, "CAS conflict"):
            mod.rollback(second, backup, manifest)
        self.assertEqual(second.actions, ["atomic-attempt"])


if __name__ == "__main__":
    unittest.main()
