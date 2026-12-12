"""Small tests of canary safety boundaries, without pretending to execute macOS."""
import importlib.util
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("bez_intel_canary", Path(__file__).resolve().parents[1] / "scripts/macos-intel-canary.py")
CANARY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CANARY)


class SafetyTests(unittest.TestCase):
    def test_native_disabled_output_tolerates_unrelated_undecodable_and_empty_labels(self):
        captured = (Path(__file__).parent / "fixtures/macos-print-disabled-26-invalid-foreign.bin").read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            agents = Path(directory)
            for label in CANARY.LABELS[:3]:
                (agents / (label + ".plist")).write_text("owned fixture")
            worker = CANARY.Run.__new__(CANARY.Run)
            worker.check_preserved = lambda: None
            worker.verify_proxy_restored = lambda: None
            result = CANARY.subprocess.CompletedProcess(["launchctl"], 0, captured, b"")
            with patch.object(CANARY, "AGENTS", agents), \
                 patch.object(CANARY, "launch_state", return_value={"loaded": False}), \
                 patch.object(CANARY, "verify_proxy_listeners"), \
                 patch.object(CANARY, "listener_pids", return_value=[]), \
                 patch.object(CANARY.subprocess, "run", return_value=result):
                worker.verify_safe_off()

    def test_foreign_decoding_collisions_do_not_change_owned_label_state(self):
        output = ('disabled services = {\n"foreign.\ufffd" => disabled\n"foreign.\ufffd" => enabled\n'
                  '"" => disabled\n"com.bezrabotnyi.bez" => disabled\n}\n')
        self.assertIs(CANARY.parse_launchd_disabled(output)[CANARY.LABELS[0]], True)
        for bad in (output.replace('"" => disabled', '"" => unknown'),
                    output.replace('"" => disabled', 'broken row'),
                    output.replace('"" => disabled', '"com.bezrabotnyi.bez" => enabled')):
            with self.assertRaisesRegex(CANARY.CanaryError, "disabled_agent_inventory_invalid"):
                CANARY.parse_launchd_disabled(bad)

    def test_macos26_disabled_rows_allow_verified_safe_off(self):
        output = (Path(__file__).parent / "fixtures/macos-print-disabled-26.txt").read_text()
        with tempfile.TemporaryDirectory() as directory:
            agents = Path(directory)
            for label in CANARY.LABELS[:3]:
                (agents / (label + ".plist")).write_text("owned fixture")
            worker = CANARY.Run.__new__(CANARY.Run)
            worker.check_preserved = lambda: None
            worker.verify_proxy_restored = lambda: None
            with patch.object(CANARY, "AGENTS", agents), \
                 patch.object(CANARY, "launch_state", return_value={"loaded": False}), \
                 patch.object(CANARY, "verify_proxy_listeners"), \
                 patch.object(CANARY, "listener_pids", return_value=[]), \
                 patch.object(CANARY, "command", return_value=(0, output, "")):
                worker.verify_safe_off()

    def test_launchd_disabled_values_and_absent_override_have_exact_semantics(self):
        label = CANARY.LABELS[0]
        for value, expected in (("true", True), ("disabled", True), ("false", False), ("enabled", False)):
            with self.subTest(value=value):
                output = '\n\tdisabled services = {\n\t\t"' + label + '" => ' + value + '\n\t}\n'
                self.assertIs(CANARY.parse_launchd_disabled(output)[label], expected)
        self.assertEqual(CANARY.parse_launchd_disabled("disabled services = {\n}\n"),
                         dict.fromkeys(CANARY.LABELS, False))

    def test_safe_off_rejects_enabled_colliding_unknown_or_incomplete_inventory(self):
        fixture = (Path(__file__).parent / "fixtures/macos-print-disabled-26.txt").read_text()
        label = CANARY.LABELS[0]
        variants = {
            "enabled": (fixture.replace('"' + label + '" => disabled', '"' + label + '" => enabled'), "owned_autostart_remains"),
            "false": (fixture.replace('"' + label + '" => disabled', '"' + label + '" => false'), "owned_autostart_remains"),
            "prefix": (fixture.replace('"' + label + '"', '"' + label + '.extra"'), "owned_autostart_remains"),
            "unknown": (fixture.replace("=> disabled", "=> unknown", 1), "disabled_agent_inventory_invalid"),
            "duplicate": (fixture.replace("\t}", '\t"' + label + '" => disabled\n\t}'), "disabled_agent_inventory_invalid"),
            "truncated": (fixture.rsplit("}", 1)[0], "disabled_agent_inventory_invalid"),
            "unwrapped": ('"' + label + '" => disabled\n', "disabled_agent_inventory_invalid"),
            "trailing": (fixture + "unexpected", "disabled_agent_inventory_invalid"),
        }
        with tempfile.TemporaryDirectory() as directory:
            agents = Path(directory)
            for owned in CANARY.LABELS[:3]:
                (agents / (owned + ".plist")).write_text("owned fixture")
            worker = CANARY.Run.__new__(CANARY.Run)
            worker.check_preserved = lambda: None
            worker.verify_proxy_restored = lambda: None
            with patch.object(CANARY, "AGENTS", agents), \
                 patch.object(CANARY, "launch_state", return_value={"loaded": False}), \
                 patch.object(CANARY, "verify_proxy_listeners"), \
                 patch.object(CANARY, "listener_pids", return_value=[]):
                for name, (output, error) in variants.items():
                    with self.subTest(name=name), patch.object(CANARY, "command", return_value=(0, output, "")):
                        with self.assertRaisesRegex(CANARY.CanaryError, error):
                            worker.verify_safe_off()
                with patch.object(CANARY, "command", return_value=(1, fixture, "")):
                    with self.assertRaisesRegex(CANARY.CanaryError, "disabled_agent_inventory_failed"):
                        worker.verify_safe_off()

    def test_prepare_rejects_unknown_launchd_inventory_before_creating_a_run(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            app = root / "app"
            app.mkdir()
            (app / "config.json").write_text("{}")
            cli, candidate, watchdog = (root / name for name in ("bez", "candidate", "watchdog"))
            metadata = "BASE_URL=https://example.invalid\nCONFIG_TOKEN=fixture-token\nsetup_bez() { :; }\n"
            cli.write_text("CLI_VERSION=1.1.18\n" + metadata)
            candidate.write_text("CLI_VERSION=1.3.0\n" + metadata)
            watchdog.write_text("fixture")
            cli.chmod(0o700)
            candidate.chmod(0o600)
            watchdog.chmod(0o700)
            args = SimpleNamespace(expected_host="omnipotent.local", expected_user="fixture",
                                   candidate_sha256=CANARY.digest(candidate), source_commit="a" * 40,
                                   candidate=str(candidate), watchdog=str(watchdog),
                                   expected_version="1.3.0", expected_installed_version="1.1.18",
                                   run_dir=str(root / "run"), watchdog_dir=str(root / "lease"))
            def invoke(argv, timeout=8):
                if argv[:2] == ["/bin/bash", "-n"]:
                    return 0, "", ""
                if argv == [str(cli), "version"]:
                    return 0, "1.1.18\n", ""
                if argv[:2] == ["/bin/launchctl", "print-disabled"]:
                    return 0, 'disabled services = {\n"com.bezrabotnyi.bez" => unknown\n}\n', ""
                self.fail("unexpected native call: " + repr(argv))
            with patch.object(CANARY, "APP", app), patch.object(CANARY, "CLI", cli), \
                 patch.object(CANARY, "native_guard", return_value={}), \
                 patch.object(CANARY, "current_state", return_value={"profile": "smart", "connection": "local", "running": True}), \
                 patch.object(CANARY, "owned_plists"), patch.object(CANARY, "command", side_effect=invoke), \
                 patch.object(CANARY, "private_dir") as create_run:
                with self.assertRaisesRegex(CANARY.CanaryError, "disabled_agent_inventory_invalid"):
                    CANARY.prepare(args)
                create_run.assert_not_called()

    def test_launchd_stdout_cap_cannot_hide_a_truncated_inventory(self):
        fixture = (Path(__file__).parent / "fixtures/macos-print-disabled-26.txt").read_bytes()
        captured = CANARY.subprocess.CompletedProcess(["launchctl"], 0, fixture + b" " * 262144, b"")
        with patch.object(CANARY.subprocess, "run", return_value=captured):
            with self.assertRaisesRegex(CANARY.CanaryError, "disabled_agent_inventory_invalid"):
                CANARY.launchd_disabled_state()

    def test_finish_uses_same_disabled_parser_before_and_after_restoration(self):
        fixture = (Path(__file__).parent / "fixtures/macos-print-disabled-26.txt").read_text()
        for output in (fixture, fixture.replace("=> disabled", "=> true").replace("=> enabled", "=> false")):
            with self.subTest(output=output), tempfile.TemporaryDirectory() as directory:
                app, agents = Path(directory) / "app", Path(directory) / "agents"
                app.mkdir()
                agents.mkdir()
                for label in CANARY.LABELS[:3]:
                    (agents / (label + ".plist")).write_text("owned fixture")
                with patch.object(CANARY, "APP", app), patch.object(CANARY, "AGENTS", agents), \
                     patch.object(CANARY, "launch_state", return_value={"loaded": False}), \
                     patch.object(CANARY, "verify_proxy_listeners"), \
                     patch.object(CANARY, "listener_pids", return_value=[]), \
                     patch.object(CANARY, "command", return_value=(0, output, "")) as inventory:
                    worker = self.finishing_worker(directory)
                    del worker.verify_safe_off
                    worker.check_preserved = lambda: None
                    worker.verify_proxy_restored = lambda: None
                    self.assertEqual(worker.finish()["autostart"], "disabled")
                    self.assertEqual(inventory.call_count, 2)

    def test_lease_guard_rejects_expiry_replacement_low_ttl_and_manual_stop_without_heartbeat(self):
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / "candidate"
            candidate.write_text("fixed candidate")
            worker = CANARY.Run.__new__(CANARY.Run)
            worker.meta = {"leaseId": "original", "candidate": str(candidate), "candidateSha256": CANARY.digest(candidate)}
            worker.phase = "profile-smart"
            worker.report = {"completed": []}
            healthy = {"phase": "armed", "watchdogAlive": True, "manualStop": False,
                       "remainingSeconds": 80, "leaseId": "original"}
            calls = []
            def status(value):
                def invoke(operation="status"):
                    calls.append(operation)
                    return value
                return invoke
            worker.watchdog = status(healthy)
            self.assertEqual(worker.guard(), healthy)
            for change in ({"phase": "expired"}, {"manualStop": True}, {"watchdogAlive": False},
                           {"remainingSeconds": 14}, {"leaseId": "replacement"}):
                worker.watchdog = status({**healthy, **change})
                with self.assertRaises(CANARY.CanaryError):
                    worker.guard()
            self.assertEqual(set(calls), {"status"})
            worker.watchdog = status(healthy)
            candidate.write_text("changed candidate")
            with self.assertRaisesRegex(CANARY.CanaryError, "candidate_changed"):
                worker.guard()

    def test_private_run_directory_rejects_escape_and_symlink_without_following_it(self):
        with tempfile.TemporaryDirectory() as directory:
            old_base = CANARY.BASE
            try:
                CANARY.BASE = Path(directory) / "private"
                CANARY.BASE.mkdir(mode=0o700)
                outside = Path(directory) / "outside"
                outside.mkdir()
                (CANARY.BASE / "link").symlink_to(outside, target_is_directory=True)
                with self.assertRaises(CANARY.CanaryError):
                    CANARY.private_dir(outside, create=True)
                with self.assertRaises(CANARY.CanaryError):
                    CANARY.private_dir(CANARY.BASE / "link" / "new", create=True)
                self.assertFalse((outside / "new").exists())
                actual = CANARY.private_dir(CANARY.BASE / "run", create=True)
                self.assertEqual(actual.stat().st_mode & 0o777, 0o700)
            finally:
                CANARY.BASE = old_base

    def test_proxy_expectation_restores_owned_groups_and_preserves_pac_url_and_outside_change(self):
        current = {"wifi": {"HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 28109,
                            "ProxyAutoConfigEnable": 0, "ProxyAutoConfigURLString": "https://user:secret@example.invalid/pac",
                            "ExceptionsList": ["*.internal"]}}
        saved = {"wifi": {"original": {"HTTPEnable": 0, "ProxyAutoConfigEnable": 1},
                          "applied": {"HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 28109,
                                      "ProxyAutoConfigEnable": 0}}}
        expected = CANARY.expected_off_proxies(current, saved)
        self.assertEqual(expected["wifi"], {"HTTPEnable": 0, "ProxyAutoConfigEnable": 1,
                                          "ProxyAutoConfigURLString": current["wifi"]["ProxyAutoConfigURLString"],
                                          "ExceptionsList": ["*.internal"]})
        outside = {"wifi": {**current["wifi"], "HTTPProxy": "changed-elsewhere", "HTTPPort": 8080}}
        self.assertEqual(CANARY.expected_off_proxies(outside, saved)["wifi"]["HTTPProxy"], "changed-elsewhere")
        changed_pac = {"wifi": {**expected["wifi"], "ProxyAutoConfigURLString": "https://different.invalid/pac"}}
        self.assertNotEqual(CANARY.proxy_hash(expected["wifi"]), CANARY.proxy_hash(changed_pac["wifi"]))

    def test_worker_kills_its_actual_child_process_group_when_lease_is_lost(self):
        with tempfile.TemporaryDirectory() as directory:
            worker = CANARY.Run.__new__(CANARY.Run)
            worker.directory = Path(directory)
            worker.phase = "test"
            worker.logs, worker.secrets = [], []
            pid_file = Path(directory) / "pid"
            count = 0
            def guard():
                nonlocal count
                count += 1
                if count > 1:
                    import time
                    deadline = time.monotonic() + 2
                    while time.monotonic() < deadline:
                        if pid_file.exists() and pid_file.read_text().strip().isdigit():
                            break
                        time.sleep(0.01)
                    raise CANARY.CanaryError("watchdog_lease_unavailable")
            worker.guard = guard
            # Expose the publication window deterministically: an existing PID
            # file is not proof that the child has finished writing its PID.
            source = ("import os,time,pathlib;pid=pathlib.Path({!r});"
                      "pid.touch();time.sleep(0.1);"
                      "pid.write_text(str(os.getpid()));time.sleep(30)").format(str(pid_file))
            with self.assertRaisesRegex(CANARY.CanaryError, "watchdog_lease_unavailable"):
                worker.execute([sys.executable, "-c", source])
            self.assertTrue(pid_file.exists())
            pid = int(pid_file.read_text())
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

    def test_redaction_removes_known_credentials_bearer_and_uuid(self):
        value = CANARY.redact("token secret-value Authorization: Bearer another-token 12345678-1234-1234-1234-1234567890ab", ["secret-value"])
        for secret in ("secret-value", "another-token", "12345678-1234-1234-1234-1234567890ab"):
            self.assertNotIn(secret, value)

    def test_out_of_order_phase_cannot_execute_or_expire_an_unrelated_lease(self):
        worker = CANARY.Run.__new__(CANARY.Run)
        worker.report = {"completed": [], "status": "prepared_read_only"}
        worker.phase_work = lambda *_: self.fail("phase executed")
        worker.watchdog = lambda *_: self.fail("watchdog touched")
        with self.assertRaisesRegex(CANARY.CanaryError, "phase_order_violation"):
            worker.step("profile-full")


    def test_public_probe_classifies_unauthenticated_models_401_as_expected(self):
        seen = []
        def runner(argv, timeout):
            seen.append(argv)
            url = argv[-1]
            status = "401" if "api.openai.com" in url else "204" if "gstatic.com" in url else "200"
            return 0, status, ""
        result = CANARY.public_https_probes(28109, "https://vpn.example.test", runner)
        self.assertTrue(result["requiredPassed"])
        models = next(row for row in result["results"] if row["target"] == "openai-models-unauthenticated")
        self.assertEqual(models["classification"], "expected-unauthenticated")
        self.assertTrue(models["transportPassed"])
        for argv in seen:
            self.assertEqual(argv[1], "-q")
            self.assertNotIn("-H", argv)
            self.assertNotIn("--config", argv)
            self.assertIn("http://127.0.0.1:28109", argv)

    def test_functional_continuity_fails_transport_or_required_status_regression(self):
        def runner(argv, timeout):
            return 0, "401" if "api.openai.com" in argv[-1] else "204" if "gstatic.com" in argv[-1] else "200", ""
        before = CANARY.public_https_probes(28109, "https://vpn.example.test", runner)
        self.assertEqual(CANARY.functional_continuity(before, before)["state"], "passed")
        for change, kind in (({"curlExit": 7, "httpCode": 0, "transportPassed": False, "expectedStatusPassed": False}, "transport"),
                             ({"httpCode": 403, "expectedStatusPassed": False}, "required-http-status")):
            after = json.loads(json.dumps(before))
            models = next(row for row in after["results"] if row["target"] == "openai-models-unauthenticated")
            models.update(change)
            gate = CANARY.functional_continuity(before, after)
            self.assertEqual(gate["state"], "failed")
            self.assertEqual(gate["regressions"], [{"target": "openai-models-unauthenticated", "kind": kind}])
        self.assertEqual(CANARY.functional_continuity(None, before)["state"], "incomplete")

    def test_expiry_observer_accepts_an_already_expired_lease_without_renew_or_cancel(self):
        worker = CANARY.Run.__new__(CANARY.Run)
        worker.meta = {"leaseId": "same"}
        operations = []
        def status(operation="status"):
            operations.append(operation)
            self.assertEqual(operation, "status")
            return {"phase": "expired", "leaseId": "same", "safeOff": True,
                    "receipt": {"safeOff": True, "forced": False, "errors": [],
                                "remainingOwnedProcesses": [], "remainingOwnedListeners": []}}
        worker.watchdog = status
        worker.verify_safe_off = lambda: None
        observed = worker.observe_expiry(wait=0)
        self.assertTrue(observed["safeOff"])
        self.assertEqual(operations, ["status"])
        worker.report = {"gates": {}, "completed": ["loss-ready"]}
        worker.meta["lossReady"] = {"connection": "global", "proxyOwned": True}
        worker.observe_expiry = lambda: observed
        worker.phase_work("expiry")
        self.assertTrue(worker.report["gates"]["safety"]["naturalHeartbeatExpiry"])
        observed["receipt"]["forced"] = True
        with self.assertRaisesRegex(CANARY.CanaryError, "forced_expiry_is_not_loss_of_contact_proof"):
            worker.phase_work("expiry")
        self.assertEqual(worker.report["gates"]["safety"]["state"], "failed")

    def test_failed_expiry_phase_does_not_call_expire_from_its_error_handler(self):
        worker = CANARY.Run.__new__(CANARY.Run)
        worker.report = {"completed": [], "status": "running", "steps": [],
                         "gates": {"safety": {"state": "not-run", "safeOff": False}}}
        worker.meta, worker.logs = {"leaseId": "same"}, []
        def failed(_):
            raise CANARY.CanaryError("watchdog_expiry_timeout")
        worker.phase_work = failed
        worker.watchdog = lambda *_: self.fail("error handler must not renew or cancel")
        worker.save = lambda: None
        with self.assertRaisesRegex(CANARY.CanaryError, "watchdog_expiry_timeout"):
            worker.step("expiry")
        self.assertTrue(worker.report["safetyPending"])
        self.assertEqual(worker.report["status"], "failed")


    def finishing_worker(self, directory):
        worker = CANARY.Run.__new__(CANARY.Run)
        worker.directory = Path(directory)
        worker.logs = []
        worker.meta = {"lastFiles": CANARY.files_state(), "backup": CANARY.files_state()}
        worker.report = {
            "completed": list(CANARY.PHASES[:-1]), "status": "running",
            "steps": [{"phase": phase, "status": "passed"} for phase in CANARY.PHASES[:-1]],
            "gates": {"safety": {"state": "passed", "safeOff": True},
                      "functionalContinuity": {"state": "passed"}},
        }
        worker.watchdog = lambda: {"phase": "expired", "safeOff": True}
        worker.verify_safe_off = lambda: None
        return worker

    def test_candidate_passed_requires_complete_successful_phase_history(self):
        with tempfile.TemporaryDirectory() as directory:
            app = Path(directory) / "app"
            app.mkdir()
            with patch.object(CANARY, "APP", app):
                worker = self.finishing_worker(directory)
                worker.save()
                report_path = Path(directory) / "report.json"
                self.assertFalse(json.loads(report_path.read_text())["candidatePassed"])
                worker.step("finish")
                complete = json.loads(report_path.read_text())
                self.assertEqual(complete["status"], "complete_safe_off")
                self.assertTrue(complete["candidatePassed"])
                variants = {
                    "failed status": {"status": "failed"},
                    "incomplete completion": {"completed": list(CANARY.PHASES[:-1])},
                    "missing phase receipt": {"steps": complete["steps"][:-1]},
                    "failed phase receipt": {"steps": [
                        {**row, "status": "failed"} if row["phase"] == "rollback" else row
                        for row in complete["steps"]]},
                    "repeated phase receipt": {"steps": complete["steps"] + [complete["steps"][-1]]},
                }
                for reason, change in variants.items():
                    with self.subTest(reason=reason):
                        worker.report = {**complete, **change}
                        worker.save()
                        self.assertFalse(json.loads(report_path.read_text())["candidatePassed"])

    def test_finish_failure_keeps_external_bytes_and_rejects_candidate(self):
        for failure in ("external-edit", "backup-bytes-mismatch"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                app = Path(directory) / "app"
                app.mkdir()
                config = app / "config.json"
                config.write_text('{"routing":"candidate"}\n')
                backup_dir = Path(directory) / "backup"
                backup_dir.mkdir(mode=0o700)
                backup = backup_dir / "config.json"
                backup.write_text('{"routing":"baseline"}\n')
                backup.chmod(0o600)
                with patch.object(CANARY, "APP", app):
                    worker = self.finishing_worker(directory)
                    worker.meta["backup"] = {"config.json": CANARY.digest(backup)}
                    worker.report["candidatePassed"] = True  # Previously persisted by expiry.
                    if failure == "external-edit":
                        config.write_text('{"routing":"changed-elsewhere"}\n')
                        expected_error = "files_changed_after_last_verified_phase"
                    else:
                        backup.write_text('{"routing":"changed-backup"}\n')
                        expected_error = "baseline_backup_changed"
                    preserved = config.read_bytes()
                    with self.assertRaisesRegex(CANARY.CanaryError, expected_error):
                        worker.step("finish")
                    report = json.loads((Path(directory) / "report.json").read_text())
                    self.assertFalse(report["candidatePassed"])
                    self.assertEqual(report["status"], "failed")
                    self.assertEqual(report["completed"], list(CANARY.PHASES[:-1]))
                    self.assertEqual(report["steps"][-1]["status"], "failed")
                    self.assertEqual(config.read_bytes(), preserved)




class DurableProxyCanaryTests(unittest.TestCase):
    @staticmethod
    def capability(active=False):
        # Captured from the installed Intel component after pkg installation.
        # Active fields are synthetic changes to this real reply envelope.
        value = json.loads((Path(__file__).parent / "fixtures/macos-proxy-capabilities-clean-off.json").read_text())
        value["uid"] = os.getuid()
        if active:
            value.update(generation=1, state="active", remainingOwnedGroups=5, mode="http", port=28109)
        return value

    def test_root_global_and_loss_ready_accept_native_ownership_without_legacy_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            app = Path(directory)
            for name, contents in (("proxy-state", "# bez-proxy-managed-v3\n"), ("proxy-backend", "root\n")):
                path = app / name
                path.write_text(contents)
                path.chmod(0o600)
            value = self.capability(active=True)
            state = {"version": "1.3.0", "profile": "smart", "connection": "global",
                     "running": True, "transport": "http"}
            jobs = {label: {"running": True, "loaded": True, "pid": index + 100}
                    for index, label in enumerate(CANARY.LABELS)}
            worker = CANARY.Run.__new__(CANARY.Run)
            worker.meta, worker.report = {"version": "1.3.0"}, {}
            worker.guard = lambda minimum=15: None
            preserved = []
            worker.check_preserved = lambda: preserved.append(True)
            with patch.object(CANARY, "APP", app), \
                 patch.object(CANARY, "current_state", return_value=state.copy()), \
                 patch.object(CANARY, "owned_plists", return_value=jobs), \
                 patch.object(CANARY, "verify_proxy_listeners", return_value={"http": [100], "socks": [100]}), \
                 patch.object(CANARY, "listener_pids", return_value=[101]), \
                 patch.object(CANARY, "ports", return_value={"http": 28109, "socks": 28108}), \
                 patch.object(CANARY, "selected_proxy_mode", return_value="http"), \
                 patch.object(CANARY, "require_root_proxy_trust", create=True), \
                 patch.object(CANARY, "command", return_value=(0, json.dumps(value), "")) as invoke:
                observed = worker.assert_state(state)
                self.assertEqual(observed["proxyControl"]["state"], "active")
                self.assertFalse((app / "service-proxies.plist").exists())
                worker.action = lambda payload, expected: worker.assert_state(expected)
                result = worker.phase_work("loss-ready")
                ready = result["lossReady"]
                self.assertEqual(ready["proxyBackend"], "root")
                self.assertEqual(ready["proxyControl"]["port"], 28109)
                self.assertEqual(ready["proxyProofSha256"], CANARY.public_proof_hash(ready["proxyControl"]))
                self.assertNotIn("proxySnapshotSha256", ready)
                self.assertEqual(len(preserved), 2)
                self.assertEqual(invoke.call_count, 2)
                for call in invoke.call_args_list:
                    self.assertEqual(call.args[0], ["/usr/bin/sudo", "-k", "-n",
                        "/Library/PrivilegedHelperTools/com.bezrabotnyi.bez", "proxy-capabilities"])
                    self.assertEqual(call.kwargs["timeout"], 12)

    def test_root_capability_rejects_wrong_binding_state_and_unsettled_writers(self):
        good = self.capability(active=True)
        changes = (
            {"uid": os.getuid() + 1}, {"uid": True}, {"writerStopped": False},
            {"writerStopped": 1}, {"verified": False}, {"durableRestore": False},
            {"remainingOwnedGroups": 0}, {"remainingOwnedGroups": True},
            {"generation": -1}, {"uncertainGenerations": 1}, {"port": 28108},
            {"port": "28109"}, {"mode": "socks"}, {"state": "off"}, {"state": "pending"},
            {"action": "proxy-on"}, {"requestId": "not-a-uuid"}, {"ok": False},
            {"workerTimeoutSeconds": 9}, {"workerTimeoutSeconds": True},
            {"blocker": "unmanaged_loopback_proxy"}, {"journalSchema": "unknown"},
        )
        with patch.object(CANARY, "require_root_proxy_trust"):
            for change in changes:
                with self.subTest(change=change), \
                     patch.object(CANARY, "command", return_value=(0, json.dumps({**good, **change}), "")):
                    with self.assertRaises(CANARY.CanaryError):
                        CANARY.root_proxy_state("active", "http", 28109)
            with patch.object(CANARY, "command", return_value=(0, json.dumps(good), "")):
                self.assertEqual(CANARY.root_proxy_state("active", "http", 28109)["remainingOwnedGroups"], 5)

    def test_real_clean_off_reply_and_public_projection(self):
        value = self.capability()
        value["extraPrivateField"] = "must-not-leave-private-context"
        with patch.object(CANARY, "require_root_proxy_trust"), \
             patch.object(CANARY, "command", return_value=(0, json.dumps(value), "")):
            proof = CANARY.root_proxy_state("off")
        self.assertEqual(proof["state"], "off")
        self.assertEqual(proof["remainingOwnedGroups"], 0)
        self.assertEqual(proof["source"], "fixed-root-helper")
        self.assertNotIn("extraPrivateField", proof)
        self.assertNotIn("mode", proof)
        self.assertNotIn("port", proof)

    def test_bounded_helper_timeout_and_invalid_replies_fail_acceptance(self):
        with patch.object(CANARY, "require_root_proxy_trust"):
            error = CANARY.subprocess.TimeoutExpired(["sudo"], 12)
            with patch.object(CANARY.subprocess, "run", side_effect=error) as invoke:
                with self.assertRaisesRegex(CANARY.CanaryError, "root_proxy_capabilities_failed"):
                    CANARY.root_proxy_state("off")
                self.assertEqual(invoke.call_args.kwargs["timeout"], 12)
            for response in ((1, json.dumps(self.capability()), ""), (0, "{}", ""),
                             (0, "[]", ""), (0, "{", ""), (0, " " * 16384, "")):
                with self.subTest(response=response[:1]), patch.object(CANARY, "command", return_value=response):
                    with self.assertRaises(CANARY.CanaryError):
                        CANARY.root_proxy_state("off")

    def test_global_requires_root_marker_even_with_verified_capability(self):
        with tempfile.TemporaryDirectory() as directory:
            app = Path(directory)
            marker = app / "proxy-state"
            marker.write_text("# bez-proxy-managed-v3\n")
            marker.chmod(0o600)
            worker = CANARY.Run.__new__(CANARY.Run)
            worker.meta, worker.report = {"version": "1.3.0"}, {}
            worker.guard = lambda minimum=15: None
            state = {"version": "1.3.0", "connection": "global", "running": True, "transport": "http"}
            jobs = {label: {"running": True, "loaded": True, "pid": 101} for label in CANARY.LABELS}
            with patch.object(CANARY, "APP", app), patch.object(CANARY, "current_state", return_value=state), \
                 patch.object(CANARY, "owned_plists", return_value=jobs), \
                 patch.object(CANARY, "verify_proxy_listeners", return_value={}), \
                 patch.object(CANARY, "listener_pids", return_value=[101]), \
                 patch.object(CANARY, "ports", return_value={"http": 28109, "socks": 28108}), \
                 patch.object(CANARY, "root_proxy_state", return_value=self.capability(active=True)):
                with self.assertRaisesRegex(CANARY.CanaryError, "global_proxy_not_owned"):
                    worker.assert_state()

    def test_prearmed_candidate_staging_preserves_identical_inode_and_refuses_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, staged = root / "source", root / "candidate-bez"
            source.write_text("fixed candidate")
            source.chmod(0o700)
            expected = CANARY.digest(source)
            CANARY.stage_candidate(source, staged, expected)
            before = staged.stat()
            self.assertEqual(before.st_mode & 0o777, 0o700)
            CANARY.stage_candidate(source, staged, expected)
            CANARY.stage_candidate(staged, staged, expected)
            after = staged.stat()
            self.assertEqual((before.st_ino, before.st_mtime_ns, before.st_ctime_ns),
                             (after.st_ino, after.st_mtime_ns, after.st_ctime_ns))
            staged.write_text("outside edit")
            with self.assertRaisesRegex(CANARY.CanaryError, "candidate_copy_mismatch"):
                CANARY.stage_candidate(source, staged, expected)
            self.assertEqual(staged.read_text(), "outside edit")
            staged.unlink()
            staged.symlink_to(source)
            with self.assertRaisesRegex(CANARY.CanaryError, "unsafe_file_type"):
                CANARY.stage_candidate(source, staged, expected)
            self.assertEqual(source.read_text(), "fixed candidate")

    def test_prepare_reuses_prearmed_run_candidate_without_touching_enrollment(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            app, run, lease = (base / name for name in ("app", "run", "lease"))
            for folder in (app, run, lease):
                folder.mkdir(mode=0o700)
            (lease / "enrollment.json").write_bytes(b"immutable enrollment fixture")
            (app / "config.json").write_text("{}")
            cli, source, watchdog = (base / name for name in ("bez", "source", "watchdog"))
            metadata = "CLI_VERSION=1.3.0\nBASE_URL=https://example.invalid\nCONFIG_TOKEN=fixture-token\nsetup_bez() { :; }\n"
            for path, contents in ((cli, metadata), (source, metadata), (watchdog, "fixture")):
                path.write_text(contents)
                path.chmod(0o700)
            staged = run / "candidate-bez"
            staged.write_text(metadata)
            staged.chmod(0o700)
            identity = staged.stat()
            expected_enrollment = CANARY.digest(lease / "enrollment.json")
            args = SimpleNamespace(expected_host="omnipotent.local", expected_user="fixture",
                                   candidate_sha256=CANARY.digest(source), source_commit="a" * 40,
                                   candidate=str(source), watchdog=str(watchdog),
                                   expected_version="1.3.0", expected_installed_version="1.3.0",
                                   run_dir=str(run), watchdog_dir=str(lease))
            def invoke(argv, timeout=8):
                if argv[:2] == ["/bin/bash", "-n"]:
                    return 0, "", ""
                if argv == [str(cli), "version"]:
                    return 0, "1.3.0\n", ""
                self.fail("unexpected native call: " + repr(argv))
            with patch.object(CANARY, "BASE", base), patch.object(CANARY, "APP", app), patch.object(CANARY, "CLI", cli), \
                 patch.object(CANARY, "native_guard", return_value={"host": args.expected_host, "user": args.expected_user, "uid": os.getuid()}), \
                 patch.object(CANARY, "current_state", return_value={"profile": "smart", "connection": "local", "running": True}), \
                 patch.object(CANARY, "owned_plists"), patch.object(CANARY, "command", side_effect=invoke), \
                 patch.object(CANARY, "launchd_disabled_state", return_value=dict.fromkeys(CANARY.LABELS, False)), \
                 patch.object(CANARY, "verify_proxy_listeners"), patch.object(CANARY, "launch_state", return_value={"loaded": False}), \
                 patch.object(CANARY, "network_state", return_value={"wifi": {"dns": [], "vpn": False}}), \
                 patch.object(CANARY, "proxy_preferences", return_value={"wifi": {}}), \
                 patch.object(CANARY, "standalone_probe", return_value={"schema": CANARY.PUBLIC_PROBE_SCHEMA}), \
                 patch.object(CANARY, "foreign_services", return_value={}):
                result = CANARY.prepare(args)
            after = staged.stat()
            self.assertEqual((identity.st_ino, identity.st_mtime_ns, identity.st_ctime_ns),
                             (after.st_ino, after.st_mtime_ns, after.st_ctime_ns))
            self.assertEqual(CANARY.digest(lease / "enrollment.json"), expected_enrollment)
            self.assertEqual(result["armArguments"][-1], str(staged))
            meta = json.loads((run / "run.json").read_text())
            self.assertEqual(meta["watchdogDir"], str(lease))
            self.assertEqual(meta["candidate"], str(staged))


if __name__ == "__main__":
    unittest.main()
