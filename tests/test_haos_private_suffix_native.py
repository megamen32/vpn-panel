import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT = (Path(__file__).resolve().parents[1]
    / "deploy/haos/transparent-smart-edge-addon/rootfs/usr/bin/project-smartdns-config.py")


def invoke(folder, engine=None, infrastructure=None, initial=None):
    folder.mkdir()
    original = {
        "privateDnsSuffixes": [".Base.INTERNAL.", "second.test", "base.internal"],
        "loopbackDnsListen": {"host": "127.0.0.1"},
        "publicDohListen": {"host": "127.0.0.1"},
        "opaqueSettings": {"marker": "fixture-local-only"},
    } if initial is None else initial
    config, options, runtime = [folder / name for name in ("config.json", "options.json", "runtime.json")]
    config.write_text(json.dumps(original))
    options.write_text("{}")
    argv = [sys.executable, str(SCRIPT), str(config), str(options), str(runtime)]
    if infrastructure is not None:
        infra = folder / "infra.json"
        infra.write_text(json.dumps(infrastructure))
        argv.extend(("--infrastructure", str(infra)))
    env = {**os.environ}
    env.pop("VPN_PANEL_INFRA_CONFIG", None)
    env.pop("BEZ_HAOS_SUFFIX_ENGINE", None)
    if engine is not None:
        env["BEZ_HAOS_SUFFIX_ENGINE"] = str(engine)
    return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=10)


def packaged_startup(folder, planner=None, override=None):
    """Run the actual startup prefix, before any daemon starts, in a fixture."""
    folder.mkdir()
    data = folder / "data"
    data.mkdir()
    (data / "config.json").write_text(json.dumps({"privateDnsSuffixes": [".Base.INTERNAL.", "base.internal"]}))
    (data / "options.json").write_text("{}")
    options = folder / "options.sh"
    options.write_text('option() { case "$1" in lan_*_proxy_enabled) echo false;; *) printf "%s\n" "$2";; esac; }\n')
    singbox = folder / "sing-box"
    singbox.write_text("#!/bin/sh\necho 'sing-box version 1.13.14'\n")
    singbox.chmod(0o700)
    bundled = folder / "bez-plan"
    if planner is not None:
        bundled.symlink_to(planner)
    launcher, sentinel, _ = SCRIPT.with_name("run.sh").read_text().partition('export SMART_DNS_CONFIG=')
    if not sentinel:
        raise AssertionError("startup boundary changed; verify no daemons can start")
    launcher = (launcher.replace("/data/", f"{data}/")
        .replace("/usr/lib/transparent-smart-edge-options.sh", str(options))
        .replace("/usr/bin/sing-box", str(singbox))
        .replace("/usr/bin/project-smartdns-config.py", str(SCRIPT))
        .replace("/usr/bin/bez-plan", str(bundled)))
    env = {"PATH": os.environ["PATH"]}
    if override is not None:
        env["BEZ_HAOS_SUFFIX_ENGINE"] = str(override)
    return subprocess.run(["bash"], input=launcher, env=env, capture_output=True, text=True, timeout=10)


class PrivateSuffixNativeTest(unittest.TestCase):
    def test_packaged_startup_cannot_skip_a_missing_bundled_planner(self):
        for override in (None, ""):
            with self.subTest(override=override), tempfile.TemporaryDirectory() as directory:
                folder = Path(directory) / "packaged"
                result = packaged_startup(folder, override=override)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("HAOS Rust suffix engine", result.stderr)
                self.assertFalse((folder / "data/runtime-config.json").exists())
                self.assertEqual(json.loads((folder / "data/config.json").read_text())["privateDnsSuffixes"][0],
                                 ".Base.INTERNAL.")

    @unittest.skipUnless(os.environ.get("BEZ_HAOS_SUFFIX_TEST_PLANNER_BIN"), "fixture requires the candidate Rust planner")
    def test_packaged_startup_bundled_default_and_explicit_override(self):
        engine = os.environ["BEZ_HAOS_SUFFIX_TEST_PLANNER_BIN"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            default = packaged_startup(root / "default", planner=engine)
            override = packaged_startup(root / "override", override=engine)
            self.assertEqual(default.returncode, 0, default.stderr)
            self.assertEqual(override.returncode, 0, override.stderr)
            for name in ("config.json", "runtime-config.json"):
                first = (root / "default/data" / name).read_bytes()
                self.assertEqual(first, (root / "override/data" / name).read_bytes())
                self.assertEqual(json.loads(first)["privateDnsSuffixes"], ["base.internal"])

    def test_selected_missing_native_engine_fails_without_installing_runtime(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "bad"
            result = invoke(path, engine=root / "no-fixture-engine")
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn("HAOS Rust suffix engine", result.stderr)
            self.assertFalse((path / "runtime.json").exists())
            self.assertEqual(json.loads((path / "config.json").read_text())["privateDnsSuffixes"][0], ".Base.INTERNAL.")


    @unittest.skipUnless(os.environ.get("BEZ_HAOS_SUFFIX_TEST_PLANNER_BIN"), "fixture requires the candidate Rust planner")
    def test_native_entrypoint_publishes_identical_base_and_runtime(self):
        engine = os.environ["BEZ_HAOS_SUFFIX_TEST_PLANNER_BIN"]
        variants = [
            (None, ["base.internal", "second.test"]),
            ({"version": 1, "routing": {"privateDnsSuffixes": [" .K.test. ", "ZONE.test", "k.TEST"]}},
             ["k.test", "zone.test"]),
            ({"version": 1, "routing": {"privateDnsSuffixes": []}}, []),
            ({"version": 1, "routing": {}}, ["base.internal", "second.test"]),
        ]
        for infra, expected in variants:
            with self.subTest(infrastructure=infra), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                legacy, native = root / "legacy", root / "native"
                for folder, executable in ((legacy, None), (native, engine)):
                    result = invoke(folder, executable, infra)
                    self.assertEqual(result.returncode, 0, result.stderr)
                for name in ("config.json", "runtime.json"):
                    self.assertEqual((native / name).read_bytes(), (legacy / name).read_bytes())
                    self.assertEqual(json.loads((native / name).read_bytes())["privateDnsSuffixes"], expected)

    @unittest.skipUnless(os.environ.get("BEZ_HAOS_SUFFIX_TEST_PLANNER_BIN"), "fixture requires the candidate Rust planner")
    def test_invalid_facts_keep_the_same_diagnostic_and_do_not_publish(self):
        engine = os.environ["BEZ_HAOS_SUFFIX_TEST_PLANNER_BIN"]
        variants = [
            {"version": True}, {"version": 1, "routing": []},
            {"version": 1, "routing": {"privateDnsSuffixes": "not-an-array"}},
            {"version": 1, "routing": {"privateDnsSuffixes": ["192.0.2.1"]}},
            {"version": 1, "routing": {"privateDnsSuffixes": ["..double.test"]}},
            {"version": 1, "routing": {"privateDnsSuffixes": [False]}},
        ]
        for infra in variants:
            with self.subTest(infrastructure=infra), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                legacy, native = root / "legacy", root / "native"
                old = invoke(legacy, infrastructure=infra)
                result = invoke(native, engine, infra)
                self.assertEqual(result.returncode, old.returncode)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stderr, old.stderr)
                for folder in (legacy, native):
                    self.assertFalse((folder / "runtime.json").exists())
                    self.assertFalse(list(folder.glob("*.before-upstream-*")))

    def test_native_input_contains_only_suffix_facts(self):
        spec = importlib.util.spec_from_file_location("haos_private_suffix_fixture", SCRIPT)
        adapter = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(adapter)
        with mock.patch.object(adapter.subprocess, "run", return_value=subprocess.CompletedProcess(
            [], 0, stdout=b'{"suffixes":["override.test"]}'
        )) as runner:
            self.assertEqual(adapter.native_private_dns_suffixes(
                {"privateDnsSuffixes": ["base.test"], "opaque": {"marker": "fixture-local-only"}},
                {"version": 1, "opaque": ["fixture-only"], "routing": {
                    "privateDnsSuffixes": ["override.test"], "other": "skip-me"}},
                "/fixture/bez-plan",
            ), ["override.test"])
        payload = json.loads(runner.call_args.kwargs["input"])
        self.assertEqual(payload, {"base": ["base.test"], "infrastructure": {
            "version": 1, "routing": {"privateDnsSuffixes": ["override.test"]}}})


if __name__ == "__main__":
    unittest.main()
