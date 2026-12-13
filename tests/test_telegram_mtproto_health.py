import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "scripts/telegram-mtproto-probe.py"
spec = importlib.util.spec_from_file_location("telegram_mtproto_probe", HELPER)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


def read_exact(sock, size):
    result = b""
    while len(result) < size:
        block = sock.recv(size - len(result))
        if not block:
            raise EOFError()
        result += block
    return result


class Fixture:
    """An actual TCP server: no internet, credentials, Telegram accounts or messages."""
    def __init__(self, mode):
        self.mode = mode
        self.requests = []
        fixture = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(1)
                try:
                    request = read_exact(self.request, 42)
                    fixture.requests.append(request)
                    if mode == "tcp-only":
                        time.sleep(0.5)
                        return
                    if mode == "oversized":
                        self.request.sendall(b"\x7f\xff\xff\x7f")
                        return
                    nonce = request[26:42]
                    if mode == "wrong-nonce":
                        nonce = b"x" * 16
                    body = struct.pack("<I", probe.RES_PQ) + nonce + b"s" * 16
                    body += b"\x08" + b"\x17\xed\x48\x94\x1a\x08\xf9\x81" + b"\0" * 3
                    body += struct.pack("<IIQ", probe.VECTOR, 1, 1234567)
                    payload = struct.pack("<QQI", 0, (int(time.time()) << 32) | 1, len(body)) + body
                    frame = bytes([len(payload) // 4]) + payload
                    if mode == "truncated":
                        self.request.sendall(frame[:12])
                        time.sleep(0.5)
                    elif mode == "eof":
                        return
                    else:
                        self.request.sendall(frame)
                except (OSError, EOFError):
                    pass

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": 0.02}, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=1)

    def connector(self, target, timeout):
        return socket.create_connection(("127.0.0.1", self.port), timeout=timeout)


class WireTests(unittest.TestCase):
    def result(self, mode, targets=None):
        with Fixture(mode) as fixture, patch.object(probe, "connect_literal", fixture.connector):
            result = probe.run(targets or probe.ALLOWED_TARGETS, 0.2)
            return result, fixture.requests

    def test_valid_nonce_matched_res_pq_and_request_wire(self):
        result, requests = self.result("valid")
        self.assertTrue(result["protocolOk"])
        self.assertTrue(result["tcpReachable"])
        self.assertEqual(len(requests), 2)
        for request in requests:
            self.assertEqual(request[:2], b"\xef\x0a")
            self.assertEqual(struct.unpack_from("<Q", request, 2)[0], 0)
            self.assertEqual(struct.unpack_from("<Q", request, 10)[0] % 4, 0)
            self.assertEqual(struct.unpack_from("<II", request, 18), (20, probe.REQ_PQ_MULTI))
        self.assertNotEqual(requests[0][26:42], requests[1][26:42])

    def test_tcp_acceptance_without_response_is_not_protocol_health(self):
        result, _ = self.result("tcp-only")
        self.assertTrue(result["tcpReachable"])
        self.assertFalse(result["protocolOk"])
        self.assertEqual(result["state"], "protocol-degraded")
        self.assertTrue(all(x["stage"] == "frame" and x["error"] == "timeout" for x in result["results"]))

    def test_wrong_nonce_fails(self):
        result, _ = self.result("wrong-nonce")
        self.assertTrue(result["tcpReachable"])
        self.assertTrue(all(x["error"] == "nonce_mismatch" for x in result["results"]))

    def test_partial_payload_is_bounded_by_one_global_deadline(self):
        started = time.monotonic()
        result, _ = self.result("truncated")
        self.assertLess(time.monotonic() - started, 0.8)
        self.assertLess(result["elapsedMs"], 650)
        self.assertTrue(all(x["stage"] == "payload" and x["error"] == "timeout" for x in result["results"]))

    def test_oversized_frame_rejected_before_allocation(self):
        result, _ = self.result("oversized")
        self.assertTrue(all(x["error"] == "invalid_frame_length" for x in result["results"]))
        self.assertLess(result["elapsedMs"], 200)

    def test_eof_has_own_error(self):
        result, _ = self.result("eof")
        self.assertTrue(all(x["error"] == "unexpected_eof" for x in result["results"]))

    def test_only_two_reviewed_literal_targets_and_bounded_deadline(self):
        for targets in [[], ["telegram.org"], ["127.0.0.1"], ["149.154.167.51"] * 2,
                        list(probe.ALLOWED_TARGETS) + ["149.154.167.51"]]:
            with self.assertRaises(ValueError):
                probe.run(targets, 0.2)
        for limit in [0, -1, 11, float("nan"), float("inf")]:
            with self.assertRaises(ValueError):
                probe.run(probe.ALLOWED_TARGETS, limit)

    def test_cli_receipt_is_private_and_replaces_last_success(self):
        with tempfile.TemporaryDirectory() as td:
            receipt = Path(td) / "status.json"
            for mode, expected in [("valid", 0), ("wrong-nonce", 1)]:
                with Fixture(mode) as fixture, patch.object(probe, "connect_literal", fixture.connector):
                    stdout = io.StringIO()
                    with contextlib.redirect_stdout(stdout):
                        code = probe.main(["--deadline", "0.2", "--output", str(receipt)])
                    self.assertEqual(code, expected)
                    self.assertEqual(json.loads(stdout.getvalue()), json.loads(receipt.read_text()))
                    self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
            self.assertFalse(json.loads(receipt.read_text())["protocolOk"])


class OwnerDecisionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        mocks = {
            "timeout": '#!/bin/bash\nshift\nif [[ "$1" == bash ]]; then exit 0; fi\nexec "$@"\n',
            "ssh": '#!/bin/bash\nif [[ "$*" == *"ha apps restart"* ]]; then echo restart >>"$TEST_ROOT/actions"; fi\nexit 0\n',
            "dig": '#!/bin/bash\necho HEADER\n',
            "notify": '#!/bin/bash\necho notification >>"$TEST_ROOT/notices"\n',
        }
        for name, text in mocks.items():
            path = self.bin / name
            path.write_text(text)
            path.chmod(0o755)
        self.env = dict(os.environ, PATH=f"{self.bin}:/usr/bin:/bin", TEST_ROOT=str(self.root),
                        TELEGRAM_LANE_STATE_DIR=str(self.root / "heal-state"),
                        TELEGRAM_LANE_MAX_DYNAMIC_DCS="0",
                        TELEGRAM_MTPROTO_DEADLINE_SECONDS="0.2",
                        LANE_STATE_FILE=str(self.root / "lane.state"),
                        LANE_NOTIFY=str(self.bin / "notify"))

    def run_owner(self, filename, mode):
        with Fixture(mode) as fixture:
            wrapper = self.root / "fixture-probe.py"
            wrapper.write_text(
                "import importlib.util,socket\n"
                f"spec=importlib.util.spec_from_file_location('real_probe',{str(HELPER)!r})\n"
                "module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)\n"
                f"module.connect_literal=lambda target,timeout:socket.create_connection(('127.0.0.1',{fixture.port}),timeout=timeout)\n"
                "raise SystemExit(module.main())\n"
            )
            result = subprocess.run(["bash", str(ROOT / "scripts" / filename)],
                                    env=dict(self.env, TELEGRAM_MTPROTO_HELPER=str(wrapper)),
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(len(fixture.requests), 2)
            return result

    def test_protocol_degraded_never_restarts_healthy_dns_or_lan(self):
        for _ in range(3):
            result = self.run_owner("telegram-lane-self-heal.sh", "tcp-only")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("protocol-degraded", result.stdout)
            self.assertIn("shared engine: hold", result.stdout)
        self.assertFalse((self.root / "actions").exists())
        state = json.loads((self.root / "heal-state/planner.json").read_text())
        self.assertEqual(state["local_failures"], 0)
        self.assertIsNone(state["last_attempt_ms"])
        status = json.loads((self.root / "heal-state/protocol-status.json").read_text())
        self.assertTrue(status["tcpReachable"])
        self.assertFalse(status["protocolOk"])

    def test_alert_owner_distinguishes_protocol_from_tcp_and_recovers(self):
        result = self.run_owner("telegram-lane-check.sh", "wrong-nonce")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual((self.root / "lane.state").read_text().strip(), "protocol-degraded")
        status = json.loads((self.root / "lane.state.protocol.json").read_text())
        self.assertTrue(status["tcpReachable"])
        self.assertEqual(status["results"][0]["error"], "nonce_mismatch")
        result = self.run_owner("telegram-lane-check.sh", "valid")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "lane.state").read_text().strip(), "ok")
        self.assertFalse((self.root / "actions").exists())

    def test_lock_open_failure_cannot_report_healthy(self):
        env = dict(self.env, LANE_STATE_FILE=str(self.root / "missing-dir/state"))
        result = subprocess.run(["bash", str(ROOT / "scripts/telegram-lane-check.sh")],
                                env=env, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertIn("probe-error opening state lock", result.stderr)
        self.assertFalse((self.root / "actions").exists())

    def test_probe_configuration_error_cannot_be_healthy(self):
        result = self.run_owner("telegram-lane-check.sh", "valid")
        self.assertEqual(result.returncode, 0, result.stderr)
        missing = dict(self.env, TELEGRAM_MTPROTO_HELPER=str(self.root / "missing.py"))
        result = subprocess.run(["bash", str(ROOT / "scripts/telegram-lane-check.sh")],
                                env=missing, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertEqual((self.root / "lane.state").read_text().strip(), "probe-error")
        self.assertFalse((self.root / "actions").exists())


if __name__ == "__main__":
    unittest.main()
