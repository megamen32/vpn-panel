"""Bounded Global control fixtures. Native network writes are replaced at the process boundary."""
import fcntl
import json
import os
from pathlib import Path
import plistlib
import signal
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest

SOURCE = json.load(sys.stdin)
CONTROL = types.ModuleType("bez_connection_fixture")
exec(SOURCE["common"] + "\n" + SOURCE["cli"], CONTROL.__dict__)

NATIVE = r'''#!/usr/bin/env python3
import json, os, pathlib, plistlib, signal, sys, time
app = pathlib.Path(__file__).parent
args = sys.argv[1:]
action = args[0]
with (app / "calls").open("a") as stream: stream.write(action + "\n")
(app / ("pid-" + action)).write_text(str(os.getpid()))
scenario = (app / "scenario").read_text()
def option(name):
    return args[args.index(name) + 1]
def reply(ok=True, code="ok", verified=True, **values):
    result = {"schema": "bez.proxy-transaction.v1", "requestId": option("--request-id"),
              "ok": ok, "code": code, "verified": verified, "stage": action, **values}
    print(json.dumps(result), flush=True)
    sys.exit(0 if ok else 69)
def hang():
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    while True: time.sleep(0.05)
if action == "restore-proxies":
    if scenario == "restore-hang": hang()
    (app / "service-proxies.plist").unlink(missing_ok=True)
    sys.exit(0)
journal = pathlib.Path(option("--journal"))
if action == "proxy-global":
    if scenario == "permission":
        reply(False, "permission_denied", False, nativeCode=31337)
    if scenario == "hang-before": hang()
    before = (app / "state").read_text()
    journal.write_bytes(plistlib.dumps({"schema": "bez.proxy-transaction.v1", "requestId": option("--request-id"),
                                        "before": before, "applied": args[1]}))
    journal.chmod(0o600)
    (app / "state").write_text(args[1])
    if scenario == "foreign":
        (app / "state").write_text("outside-change")
        hang()
    if scenario in ("hang-after", "rollback-denied"): hang()
    reply(verified=False, state="pending_verification")
if action == "proxy-global-rollback":
    if scenario == "rollback-denied":
        reply(False, "permission_denied", False, nativeCode=31337)
    if scenario == "foreign":
        reply(False, "external_change", False, skippedForeignGroups=1)
    saved = plistlib.loads(journal.read_bytes())
    (app / "state").write_text(saved["before"])
    reply(verified=False, state="pending_verification")
if action == "proxy-global-verify":
    saved = plistlib.loads(journal.read_bytes())
    expected = saved["applied"] if option("--expect") == "applied" else saved["before"]
    verified = (app / "state").read_text() == expected
    reply(verified, "ok" if verified else "external_change", verified)
raise AssertionError(action)
'''

class DeadlineTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.app = Path(self.directory.name)
        (self.app / "network-services").write_text(NATIVE)
        (self.app / "network-services").chmod(0o700)
        (self.app / "state").write_text("http")
        self.journal = self.app / "proxy-global-transition.plist"
        # Synthetic deadlines remain far below the 60-second hangs.
        # Allow interpreter startup on a shared runner, preserving the
        # relative write/rollback/verification budget and all state checks.
        CONTROL.BEZ_CONNECTION_SECONDS = 15.0
        CONTROL.BEZ_CONNECTION_NATIVE_SECONDS = 1.5
        CONTROL.BEZ_CONNECTION_ROLLBACK_SECONDS = 2.25
        CONTROL.BEZ_CONNECTION_VERIFY_SECONDS = 1.5
        CONTROL.BEZ_CONNECTION_RESTORE_RESERVE = 5.25
        CONTROL.BEZ_CONNECTION_ROOT_ON_RESERVE = 3.0
        CONTROL.BEZ_CONNECTION_ROOT_OFF_RESERVE = 2.25
        CONTROL.BEZ_CONNECTION_KILL_GRACE = 0.3
        CONTROL.BEZ_CONNECTION_LOCK_SECONDS = 0.9
        CONTROL.BEZ_CONNECTION_LOCAL = threading.local()
        CONTROL.COMMAND_LOCK = threading.Lock()
        self.original_root_call = CONTROL.bez_connection_root_call
        self.original_capability = CONTROL.bez_connection_root_capability
        self.original_process = CONTROL.bez_connection_process
        CONTROL.bez_connection_root_capability = lambda deadline: None
        self.addCleanup(setattr, CONTROL, "bez_connection_root_call", self.original_root_call)
        self.addCleanup(setattr, CONTROL, "bez_connection_root_capability", self.original_capability)
        self.addCleanup(setattr, CONTROL, "bez_connection_process", self.original_process)

    def apply(self, scenario):
        (self.app / "scenario").write_text(scenario)
        CONTROL.bez_connection_apply(self.app, "socks", 28108, time.monotonic() + CONTROL.BEZ_CONNECTION_SECONDS)

    def calls(self):
        path = self.app / "calls"
        return path.read_text().splitlines() if path.exists() else []

    def stopped(self, action):
        pid = int((self.app / ("pid-" + action)).read_text())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_hang_before_snapshot_reports_timeout_without_guessing_denied_rights(self):
        with self.assertRaises(CONTROL.BezConnectionFailure) as caught:
            self.apply("hang-before")
        self.assertEqual(caught.exception.code, "system_settings_timeout")
        self.assertEqual(caught.exception.rollback, "not_started")
        self.assertIsNone(caught.exception.native_code)
        self.assertFalse(self.journal.exists())
        self.assertEqual(self.calls(), ["proxy-global"])
        self.stopped("proxy-global")

    def test_timeout_after_write_restores_previous_global_and_verifies_before_discarding_journal(self):
        with self.assertRaises(CONTROL.BezConnectionFailure) as caught:
            self.apply("hang-after")
        self.assertEqual(caught.exception.code, "system_settings_timeout")
        self.assertEqual(caught.exception.rollback, "restored")
        self.assertEqual((self.app / "state").read_text(), "http")
        self.assertEqual(self.calls(), ["proxy-global", "proxy-global-rollback", "proxy-global-verify"])
        self.assertFalse(self.journal.exists())
        self.stopped("proxy-global")

    def test_real_native_denial_is_distinct_from_timeout(self):
        with self.assertRaises(CONTROL.BezConnectionFailure) as caught:
            self.apply("permission")
        self.assertEqual(caught.exception.code, "permission_denied")
        self.assertEqual(caught.exception.native_code, 31337)
        self.assertEqual(caught.exception.rollback, "not_started")
        self.assertEqual((self.app / "state").read_text(), "http")
        self.assertEqual(self.calls(), ["proxy-global"])

    def test_failed_rollback_keeps_journal_and_original_and_recovery_error_codes(self):
        with self.assertRaises(CONTROL.BezConnectionFailure) as caught:
            self.apply("rollback-denied")
        error = caught.exception
        self.assertEqual(error.code, "system_settings_timeout")
        self.assertEqual(error.rollback, "pending")
        self.assertEqual(error.payload()["rollbackError"]["code"], "permission_denied")
        self.assertEqual(error.payload()["rollbackError"]["nativeCode"], 31337)
        self.assertTrue(self.journal.exists())
        before = self.calls()
        with self.assertRaises(CONTROL.BezConnectionFailure):
            self.apply("success")
        self.assertEqual(self.calls(), before)

    def test_foreign_edit_is_preserved_and_never_reported_as_a_completed_rollback(self):
        with self.assertRaises(CONTROL.BezConnectionFailure) as caught:
            self.apply("foreign")
        self.assertEqual(caught.exception.rollback, "pending")
        self.assertEqual(caught.exception.payload()["rollbackError"]["code"], "external_change")
        self.assertEqual((self.app / "state").read_text(), "outside-change")
        self.assertTrue(self.journal.exists())

    def test_success_requires_independent_readback(self):
        self.apply("success")
        self.assertEqual((self.app / "state").read_text(), "socks")
        self.assertEqual(self.calls(), ["proxy-global", "proxy-global-verify"])
        self.assertFalse(self.journal.exists())

    def test_legacy_off_hang_is_bounded_and_preserves_ownership_snapshot(self):
        (self.app / "scenario").write_text("restore-hang")
        saved = self.app / "service-proxies.plist"
        saved.write_bytes(b"ownership fixture")
        with self.assertRaises(CONTROL.BezConnectionFailure) as caught:
            CONTROL.bez_connection_restore(self.app, time.monotonic() + CONTROL.BEZ_CONNECTION_SECONDS)
        self.assertEqual(caught.exception.code, "system_settings_timeout")
        self.assertEqual(saved.read_bytes(), b"ownership fixture")
        self.stopped("restore-proxies")

    def test_command_lock_has_an_admission_deadline_without_starting_a_client(self):
        CONTROL.COMMAND_LOCK.acquire()
        started = time.monotonic()
        try:
            with self.assertRaises(CONTROL.BezConnectionFailure) as caught:
                with CONTROL.bez_connection_guard("global"):
                    self.fail("admitted while another command owned the lock")
        finally:
            CONTROL.COMMAND_LOCK.release()
        self.assertEqual(caught.exception.code, "connection_busy")
        self.assertEqual(caught.exception.stage, "command-lock")
        self.assertLess(time.monotonic() - started, 3.0)

    def test_runtime_lock_deadline_never_executes_over_the_current_owner(self):
        lock = self.app / "runtime.lock"
        candidate = self.app / "candidate"
        marker = self.app / "executed"
        candidate.write_text("#!/bin/bash\ntouch " + str(marker) + "\n")
        descriptor = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        child = SOURCE["common"] + "\n" + SOURCE["cli"] + """
BEZ_CONNECTION_LOCK_SECONDS=0.75
try:
    bez_connection_lock(sys.argv[1], [sys.argv[2]], time.monotonic()+3.75)
except BezConnectionFailure as error:
    print(json.dumps(error.payload()))
"""
        try:
            result = subprocess.run([sys.executable, "-c", child, str(lock), str(candidate)],
                                    text=True, capture_output=True, timeout=12)
        finally:
            os.close(descriptor)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["code"], "connection_busy")
        self.assertFalse(marker.exists())

    def test_direct_cli_runtime_owner_enforces_budget_after_lock_acquisition(self):
        lock = self.app / "runtime.lock"
        candidate, marker = self.app / "candidate", self.app / "direct-pid"
        candidate.write_text("#!/bin/bash\nexec " + sys.executable + " -c " +
                             __import__("shlex").quote("import os,time,pathlib;pathlib.Path(" + repr(str(marker)) + ").write_text(str(os.getpid()));time.sleep(60)") + "\n")
        child = SOURCE["common"] + "\n" + SOURCE["cli"] + """
BEZ_CONNECTION_KILL_GRACE=0.3
try:
    bez_connection_lock(sys.argv[1], [sys.argv[2]], time.monotonic()+1.5)
except BezConnectionFailure as error:
    print(json.dumps(error.payload()))
"""
        result = subprocess.run([sys.executable, "-c", child, str(lock), str(candidate)],
                                text=True, capture_output=True, timeout=12)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["code"], "connection_timeout")
        self.assertTrue(marker.exists())
        with self.assertRaises(ProcessLookupError):
            os.kill(int(marker.read_text()), 0)
        descriptor = os.open(lock, os.O_RDWR)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(descriptor)

    def test_verified_root_backend_is_preferred_and_never_falls_back_after_a_failure(self):
        calls = []
        CONTROL.bez_connection_root_capability = lambda deadline: {"verified": True, "durableRestore": True, "remainingOwnedGroups": 0}
        def root_call(action, deadline, request=None):
            calls.append((action, request))
            raise CONTROL.BezConnectionFailure("permission_denied", "root-write", native_code=31337)
        CONTROL.bez_connection_root_call = root_call
        with self.assertRaises(CONTROL.BezConnectionFailure) as caught:
            self.apply("success")
        self.assertEqual(caught.exception.code, "permission_denied")
        self.assertEqual(self.calls(), [])
        self.assertEqual(calls[0][0], "proxy-on")
        self.assertEqual(set(calls[0][1]), {"schema", "mode", "port", "requestId"})
        self.assertNotIn("journal", json.dumps(calls))
        self.assertEqual((self.app / "state").read_text(), "http")

    def test_root_owned_marker_never_falls_back_to_unprivileged_legacy_restore(self):
        (self.app / "proxy-backend").write_text("root\n")
        with self.assertRaises(CONTROL.BezConnectionFailure) as caught:
            self.apply("success")
        self.assertEqual(caught.exception.code, "durable_restore_unavailable")
        with self.assertRaises(CONTROL.BezConnectionFailure):
            CONTROL.bez_connection_restore(self.app, time.monotonic() + 1)
        self.assertEqual(self.calls(), [])

    def test_root_on_readback_must_match_active_owned_mode_and_port_without_legacy_fallback(self):
        CONTROL.bez_connection_root_capability = lambda deadline: {"verified": True, "durableRestore": True, "state": "off", "remainingOwnedGroups": 0}
        value = {"verified": True, "state": "active", "remainingOwnedGroups": 2,
                 "mode": "socks", "port": 28108, "writerStopped": True}
        valid = dict(value)
        CONTROL.bez_connection_root_call = lambda *args: value
        for mismatch in ({"state": "drift"}, {"state": "pending"}, {"remainingOwnedGroups": 0},
                         {"mode": "http"}, {"port": 28109}):
            value.clear();value.update(valid);value.update(mismatch)
            with self.subTest(mismatch=mismatch):
                with self.assertRaises(CONTROL.BezConnectionFailure) as caught:
                    self.apply("success")
                self.assertEqual(caught.exception.code, "system_settings_unverified")
                self.assertEqual(caught.exception.rollback, "pending")
                self.assertEqual(self.calls(), [])
                self.assertEqual((self.app / "state").read_text(), "http")
        value.clear();value.update(valid)
        self.apply("success")
        self.assertEqual(self.calls(), [])

    def test_root_write_is_not_started_when_capability_consumes_its_recovery_reserve(self):
        calls = []
        CONTROL.bez_connection_root_capability = lambda deadline: {"verified": True, "durableRestore": True, "remainingOwnedGroups": 0}
        CONTROL.bez_connection_root_call = lambda *args: calls.append(args) or {"verified": True}
        with self.assertRaises(CONTROL.BezConnectionFailure) as caught:
            CONTROL.bez_connection_apply(self.app, "socks", 28108, time.monotonic() + 0.1)
        self.assertEqual(caught.exception.code, "connection_timeout")
        self.assertEqual(caught.exception.rollback, "not_started")
        self.assertEqual(calls, [])
        self.assertFalse((self.app / "proxy-backend").exists())
        self.assertEqual((self.app / "state").read_text(), "http")

    def test_root_timeout_does_not_claim_privileged_descendants_stopped_with_sudo(self):
        request = {"schema": "bez.proxy-control.v1", "requestId": "fixture"}
        def timed_out(*args, **kwargs):
            raise CONTROL.BezConnectionFailure("system_settings_timeout", "proxy-on", writer_stopped=True)
        CONTROL.bez_connection_process = timed_out
        with self.assertRaises(CONTROL.BezConnectionFailure) as caught:
            self.original_root_call("proxy-on", time.monotonic() + CONTROL.BEZ_CONNECTION_SECONDS, request)
        self.assertFalse(caught.exception.writer_stopped)
        self.assertEqual(caught.exception.rollback, "pending")

    def test_outer_timeout_cancels_and_reaps_a_nested_native_process_group(self):
        marker = self.app / "nested-native-pid"
        native = "import os,pathlib,signal,time;pathlib.Path(" + repr(str(marker)) + ").write_text(str(os.getpid()));signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(60)"
        inner = SOURCE["common"] + "\nBEZ_CONNECTION_KILL_GRACE=0.1\n" + \
                "bez_connection_process([sys.executable, '-c', " + repr(native) + "], time.monotonic()+10)\n"
        try:
            with self.assertRaises(CONTROL.BezConnectionFailure) as caught:
                CONTROL.bez_connection_process([sys.executable, "-c", inner], time.monotonic() + 2.0)
            self.assertTrue(marker.exists())
            self.assertTrue(caught.exception.writer_stopped)
            with self.assertRaises(ProcessLookupError):
                os.kill(int(marker.read_text()), 0)
        finally:
            if marker.exists():
                try:
                    os.kill(int(marker.read_text()), signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_existing_legacy_global_is_preserved_before_root_migration(self):
        (self.app / "service-proxies.plist").write_bytes(plistlib.dumps({}))
        CONTROL.bez_connection_root_capability = lambda deadline: {"verified": True, "durableRestore": True, "remainingOwnedGroups": 0}
        CONTROL.bez_connection_root_call = lambda *args: self.fail("must not adopt a user ownership journal")
        with self.assertRaises(CONTROL.BezConnectionFailure) as caught:
            self.apply("success")
        self.assertEqual(caught.exception.code, "legacy_proxy_owned")
        self.assertEqual((self.app / "state").read_text(), "http")
        self.assertEqual(self.calls(), [])

    def test_root_response_uid_and_request_are_checked(self):
        request = {"schema": "bez.proxy-control.v1", "requestId": "fixture"}
        value = {"schema": "bez.proxy-control.v1", "requestId": "fixture", "ok": True,
                 "uid": os.getuid() + 1, "action": "proxy-on", "verified": True}
        CONTROL.bez_connection_process = lambda *args, **kwargs: subprocess.CompletedProcess([], 0, json.dumps(value))
        with self.assertRaises(CONTROL.BezConnectionFailure) as caught:
            self.original_root_call("proxy-on", time.monotonic() + CONTROL.BEZ_CONNECTION_SECONDS, request)
        self.assertEqual(caught.exception.stage, "root-binding")
        self.assertFalse(caught.exception.writer_stopped)
        value.update(uid=os.getuid(), ok=False, code="system_settings_timeout", stage="root-worker", writerStopped=False)
        with self.assertRaises(CONTROL.BezConnectionFailure) as caught:
            self.original_root_call("proxy-on", time.monotonic() + CONTROL.BEZ_CONNECTION_SECONDS, request)
        self.assertEqual(caught.exception.code, "system_settings_timeout")
        self.assertFalse(caught.exception.writer_stopped)

        del value["writerStopped"]
        with self.assertRaises(CONTROL.BezConnectionFailure) as caught:
            self.original_root_call("proxy-on", time.monotonic() + CONTROL.BEZ_CONNECTION_SECONDS, request)
        self.assertFalse(caught.exception.writer_stopped)

    def test_verified_capability_read_does_not_report_drift_or_pending_as_active(self):
        value = {"verified": True, "durableRestore": True, "remainingOwnedGroups": 2,
                 "mode": "http", "port": 28109}
        CONTROL.bez_connection_root_capability = lambda deadline: value
        for state in ("drift", "pending", "active"):
            value["state"] = state
            with self.subTest(state=state):
                self.assertEqual(CONTROL.bez_connection_status(self.app, "http", 28109, time.monotonic() + 1), state == "active")
        value["remainingOwnedGroups"] = 0
        self.assertFalse(CONTROL.bez_connection_status(self.app, "http", 28109, time.monotonic() + 1))
        self.assertEqual(self.calls(), [])

    def test_noisy_nonterminating_worker_is_killed_without_returning_a_success_payload(self):
        source = "import os,signal;signal.signal(signal.SIGTERM,signal.SIG_IGN)\nwhile True: os.write(1,b'x'*8192)"
        with self.assertRaises(CONTROL.BezConnectionFailure) as caught:
            CONTROL.bez_connection_process([sys.executable, "-c", source], time.monotonic() + 1.0)
        self.assertEqual(caught.exception.code, "connection_timeout")
        self.assertTrue(caught.exception.writer_stopped)

if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]])
