#!/usr/bin/env python3
"""Fault injection for the supported standby runtime gate; no Docker or network."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import socket
import struct
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "deploy/server-44/smart-edge-standby/check-runtime.py"
IMAGE = "sha256:" + "a" * 64
REVISION = "b" * 64


class StandbyRuntimeGate(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("standby_runtime_gate", HELPER)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)

    def fixture(self, directory, failure="", transient=False, live=False):
        base = Path(directory)
        data = base / "data"
        data.mkdir()
        options = {"dns_listen_host": "10.77.0.40", "dns_port": 2053,
                   "edge_listen_host": "10.77.0.40", "edge_port": 2443,
                   "direct_dns_host": "8.8.8.8", "direct_dns_port": 53, "direct_dns_timeout_ms": 2000,
                   "fallback_dns_host": "9.9.9.9", "fallback_dns_port": 853,
                   "fallback_dns_timeout_ms": 3000, "fallback_dns_enabled": True}
        for name in ("config.json", "singbox.json", "proxy-users.json"):
            (data / name).write_text("{}\n")
        (data / "options.json").write_text(json.dumps(options))
        original = (data / "options.json").read_bytes()
        status = {"ok": True, "appliedPolicyRevision": REVISION, "rulesCount": 191,
                  "capabilities": ["policy-revision", "direct-fallback-dot", "dnssec-edns-cache"],
                  "directDns": {"host": "8.8.8.8", "port": 53, "timeoutMs": 2000},
                  "fallbackDns": {"host": "9.9.9.9", "port": 853, "timeoutMs": 3000}, "fallbackEnabled": True}
        if failure == "revision":
            status["appliedPolicyRevision"] = "c" * 64
        if failure == "upstream":
            status["directDns"]["host"] = "10.77.0.10"
        calls = []
        attempts = {}

        def fake_command(argv, timeout=15, stdin=None):
            calls.append(argv)
            output, rc, label = "", 0, ""
            if argv[1] == "inspect":
                output = json.dumps([{"Image": IMAGE, "RestartCount": 0,
                                      "State": {"Status": "running", "Health": {"Status": "healthy"}}}])
            elif argv[1] == "logs":
                output = "PRIVATE-LOG-SENTINEL\n"
            elif "cat" in argv:
                output = json.dumps(options)
            elif "--status" in argv:
                output = json.dumps(status)
            elif "-i" in argv:
                label = "dns-" + argv[-1] + "-" + argv[-2]
                output = '{"rcode":0}'
            elif "curl" in argv:
                label = "minimax" if "minimax" in argv[-1] else "gstatic"
                output = "200" if label == "minimax" else "204"
            elif argv[1] == "rm" and failure == "cleanup":
                rc = 1
            if label:
                attempts[label] = attempts.get(label, 0) + 1
                if label == failure and (not transient or attempts[label] == 1):
                    rc, output = 7, "000"
            return subprocess.CompletedProcess(argv, rc, output, "injected failure" if rc else "")

        args = ["--image", IMAGE, "--expected-revision", REVISION, "--diagnostics", str(base / "diagnostics")]
        args += ["--container", "existing-standby"] if live else ["--isolated", "--data", str(data)]
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(self.module, "command", side_effect=fake_command), patch.object(self.module.time, "sleep"), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = self.module.main(args)
        self.assertEqual((data / "options.json").read_bytes(), original)
        self.assertNotIn("PRIVATE-LOG-SENTINEL", stdout.getvalue() + stderr.getvalue())
        evidence = json.loads((base / "diagnostics/runtime-result.json").read_text())
        self.assertEqual((base / "diagnostics/container.log").stat().st_mode & 0o777, 0o600)
        return rc, calls, attempts, stdout.getvalue(), stderr.getvalue(), evidence

    def test_isolated_success_has_exact_receipt_and_no_host_exposure(self):
        with tempfile.TemporaryDirectory() as td:
            rc, calls, attempts, stdout, stderr, evidence = self.fixture(td)
        self.assertEqual(rc, 0, stderr)
        self.assertIn('"appliedPolicyRevision": "' + REVISION, stdout)
        launch = next(c for c in calls if c[1] == "run")
        self.assertEqual(launch[launch.index("--network") + 1], "bridge")
        self.assertNotIn("--publish", launch)
        self.assertNotIn("-p", launch)
        self.assertEqual(len(attempts), 8)
        self.assertTrue(evidence["ok"])

    def test_each_persistent_required_probe_failure_is_named_and_cleans_up(self):
        for failure in ["dns-udp-1", "dns-udp-28", "dns-udp-65", "dns-tcp-1", "dns-tcp-28", "dns-tcp-65", "minimax", "gstatic"]:
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as td:
                rc, calls, attempts, stdout, stderr, evidence = self.fixture(td, failure)
                self.assertNotEqual(rc, 0)
                self.assertNotIn("STANDBY_RUNTIME_RECEIPT", stdout)
                self.assertIn("STANDBY_FAILURE phase=runtime:" + evidence["phase"], stderr)
                self.assertFalse(evidence["ok"])
                self.assertEqual(attempts[failure], 3)
                logs = next(i for i, call in enumerate(calls) if call[1] == "logs")
                removal = next(i for i, call in enumerate(calls) if call[1] == "rm")
                self.assertLess(logs, removal)

    def test_transient_warmup_failure_retries_without_skipping_later_canaries(self):
        with tempfile.TemporaryDirectory() as td:
            rc, calls, attempts, stdout, stderr, evidence = self.fixture(td, "minimax", transient=True)
        self.assertEqual(rc, 0, stderr)
        self.assertEqual(attempts["minimax"], 2)
        self.assertEqual(attempts["gstatic"], 1)

    def test_wrong_revision_or_upstream_cannot_produce_a_receipt(self):
        for failure in ("revision", "upstream"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as td:
                rc, calls, attempts, stdout, stderr, evidence = self.fixture(td, failure)
                self.assertNotEqual(rc, 0)
                self.assertEqual(evidence["phase"], "policy-status")
                self.assertNotIn("STANDBY_RUNTIME_RECEIPT", stdout)

    def test_live_gate_never_removes_caller_owned_container_on_failure(self):
        with tempfile.TemporaryDirectory() as td:
            rc, calls, attempts, stdout, stderr, evidence = self.fixture(td, "minimax", live=True)
        self.assertNotEqual(rc, 0)
        self.assertFalse(any(c[1] in ("run", "rm", "stop", "rename") for c in calls))

    def test_cleanup_failure_cannot_turn_into_success(self):
        with tempfile.TemporaryDirectory() as td:
            rc, calls, attempts, stdout, stderr, evidence = self.fixture(td, "cleanup")
        self.assertNotEqual(rc, 0)
        self.assertIn("phase=runtime:cleanup", stderr)
        self.assertNotIn("STANDBY_RUNTIME_RECEIPT", stdout)

    def test_real_udp_direct_control_rejects_empty_synthetic_and_wrong_question(self):
        # Execute the actual wire probe against a UDP fixture, rather than
        # mocking the command exit code or relying on public DNS connectivity.
        for case, qtype, succeeds in (("empty", 1, False), ("synthetic", 1, False), ("cname-only", 1, False),
                                      ("wrong-question", 1, False), ("valid", 1, True),
                                      ("empty-AAAA", 28, True), ("empty-HTTPS", 65, True)):
            with self.subTest(case=case), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
                server.bind(("127.0.0.1", 0))
                server.settimeout(3)
                errors = []

                def answer():
                    try:
                        query, peer = server.recvfrom(4096)
                        question = query[12:]
                        if case == "wrong-question":
                            question = question.replace(b"example", b"invalid", 1)
                        answer_rr = b""
                        if case == "cname-only":
                            target = b"\x05alias\x07example\x03com\x00"
                            answer_rr = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 30, len(target)) + target
                        elif not case.startswith("empty"):
                            address = "203.0.113.1" if case == "synthetic" else "93.184.216.34"
                            answer_rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(address)
                        response = query[:2] + struct.pack("!HHHHH", 0x8180, 1, int(bool(answer_rr)), 0, 0) + question + answer_rr
                        server.sendto(response, peer)
                    except Exception as error:
                        errors.append(error)

                thread = threading.Thread(target=answer, daemon=True)
                thread.start()
                result = subprocess.run([sys.executable, "-", "127.0.0.1", str(server.getsockname()[1]), str(qtype), "udp"],
                                        input=self.module.DNS_PROBE, capture_output=True, text=True, timeout=5)
                thread.join(timeout=3)
                self.assertFalse(errors, errors)
                self.assertFalse(thread.is_alive())
                self.assertEqual(result.returncode == 0, succeeds, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
