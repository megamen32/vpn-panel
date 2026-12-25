#!/usr/bin/env python3
"""Local acceptance of the real Rust engine through the Python TCP gateway.

Run with --engine /absolute/path/to/bez or BEZ_ENGINE. The standalone command
exits 77, with an explicit SKIP, if no engine is supplied. It never substitutes
a policy/probe stub and never contacts the public Telegram or HTTPS endpoints.

The only catalog seam admits an owned loopback HTTP proxy fixture: the real
production catalog correctly rejects private proxy addresses. HTTPS probes,
the existing refresh owner, Rust MTProto/plan commands, and TCP relay are real.
Recovery from total protocol outage requires two spaced successful rounds.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import proxy5_auto_gateway as gateway
import telegram_gateway_adapter as adapter_module
from telegram_gateway_adapter import TelegramGatewayAdapter

ENGINE_OVERRIDE = None
LAST_EVIDENCE = None
PROBE_BUDGET_MS = 1000
GEO_HOST = "geo.fixture.invalid"
ORDINARY_HOST = "ordinary.fixture.invalid"
DC_TARGETS = ("149.154.167.51", "91.108.56.130")


def read_exact(sock, size):
    result = bytearray()
    while len(result) < size:
        part = sock.recv(size - len(result))
        if not part:
            raise EOFError("fixture peer closed")
        result.extend(part)
    return bytes(result)


def native_engine_path(value):
    path = Path(value).expanduser().resolve(strict=True)
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError("BEZ_ENGINE must name an executable native bez binary")
    with path.open("rb") as source:
        magic = source.read(4)
    if magic not in (b"\x7fELF", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
                     b"\xca\xfe\xba\xbe") and not magic.startswith(b"MZ"):
        raise ValueError("BEZ_ENGINE is not a native binary; script probe/plan stubs are forbidden")
    return str(path)


def digest_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def protocol_helper():
    path = ROOT / "scripts/telegram-mtproto-probe.py"
    spec = importlib.util.spec_from_file_location("integration_mtproto_validator", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@contextlib.contextmanager
def serve_http(handler, tls=None):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    if tls is not None:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever,
                              kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    try:
        yield server.server_address
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=1)


def geo_handler(country):
    class Geo(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/cdn-cgi/trace":
                self.send_error(404)
                return
            body = f"ip=1.1.1.1\nloc={country}\n".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass
    return Geo


class Registry(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"last_sync_at": time.time(), "addresses": [],
                           "fixture": "owned-loopback-catalog"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class ProxyFixture:
    """An owned proxy with HTTPS, MTProto and tagged-stream fixture lanes."""
    def __init__(self, ident, protocol, geo_backend, mode="valid"):
        self.ident, self.protocol, self.geo_backend = ident, protocol, geo_backend
        self.mode = mode
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.connections = set()
        self.protocol_requests = []
        self.geo_requests = 0
        self.errors = []
        fixture = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                with fixture.lock:
                    fixture.connections.add(self.request)
                self.request.settimeout(3)
                try:
                    fixture.handle(self.request)
                except (OSError, EOFError):
                    pass
                except Exception as exc:
                    with fixture.lock:
                        fixture.errors.append(repr(exc))
                finally:
                    with fixture.lock:
                        fixture.connections.discard(self.request)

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
        self.stop.set()
        with self.lock:
            active = list(self.connections)
        for sock in active:
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=1)

    def set_mode(self, mode):
        with self.lock:
            self.mode = mode

    def handshake(self, client):
        if self.protocol == "socks5":
            version, count = read_exact(client, 2)
            assert version == 5 and 1 <= count <= 16
            assert 0 in read_exact(client, count)
            client.sendall(b"\x05\x00")
            version, command, reserved, kind = read_exact(client, 4)
            assert (version, command, reserved) == (5, 1, 0)
            if kind == 3:
                host = read_exact(client, read_exact(client, 1)[0]).decode("ascii")
            elif kind == 1:
                host = socket.inet_ntop(socket.AF_INET, read_exact(client, 4))
            elif kind == 4:
                host = socket.inet_ntop(socket.AF_INET6, read_exact(client, 16))
            else:
                raise AssertionError("unexpected SOCKS address type")
            port = int.from_bytes(read_exact(client, 2), "big")
        else:
            header = bytearray()
            while not header.endswith(b"\r\n\r\n") and len(header) < 8192:
                header.extend(read_exact(client, 1))
            fields = header.decode("ascii").split()
            assert fields[0] == "CONNECT"
            host, raw_port = fields[1].rsplit(":", 1)
            port = int(raw_port)
        # A fixture must never become an arbitrary network forwarder.
        assert port == 443 and host in (*DC_TARGETS, GEO_HOST, ORDINARY_HOST), (host, port)
        if self.protocol == "socks5":
            client.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x01")
        else:
            client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        return host

    def handle(self, client):
        host = self.handshake(client)
        if host == GEO_HOST:
            with self.lock:
                self.geo_requests += 1
            with socket.create_connection(self.geo_backend, timeout=2) as backend:
                self.forward_tls(client, backend)
            return
        if host == ORDINARY_HOST:
            self.echo(client)
            return
        # Changing a candidate's mode applies to new protocol sessions only.
        # Previously established streams remain open to test selector pinning.
        with self.lock:
            mode = self.mode
        request = read_exact(client, 42)
        assert request[:2] == b"\xef\x0a"
        assert request[2:10] == b"\x00" * 8
        assert request[18:26] == struct.pack("<II", 20, 0xBE7E8EF1)
        nonce = request[26:42]
        with self.lock:
            self.protocol_requests.append((host, nonce, mode))
        if mode == "tcp-only":
            self.stop.wait(PROBE_BUDGET_MS / 1000 + 0.5)
            return
        assert mode == "valid"
        body = struct.pack("<I", 0x05162463) + nonce + b"s" * 16
        body += b"\x08\x17\xed\x48\x94\x1a\x08\xf9\x81\0\0\0"
        body += struct.pack("<IIQ", 0x1CB5C415, 1, 1234567)
        payload = struct.pack("<QQI", 0, (int(time.time()) << 32) | 1, len(body)) + body
        client.sendall(bytes([len(payload) // 4]) + payload)
        self.echo(client)

    def echo(self, client):
        client.settimeout(15)
        prefix = ("via:" + self.ident + ":").encode()
        pending = bytearray()
        while not self.stop.is_set():
            data = client.recv(4096 - len(pending))
            if not data:
                return
            pending.extend(data)
            while b"\n" in pending:
                boundary = pending.index(b"\n") + 1
                message = bytes(pending[:boundary])
                del pending[:boundary]
                client.sendall(prefix + message)
            assert len(pending) < 4096, "unbounded fixture echo message"

    def forward_tls(self, client, backend):
        backend.settimeout(2)
        deadline = time.monotonic() + 5
        while not self.stop.is_set() and time.monotonic() < deadline:
            readers, _, _ = select.select([client, backend], [], [], 0.1)
            for source in readers:
                data = source.recv(65536)
                if not data:
                    return
                (backend if source is client else client).sendall(data)


@contextlib.contextmanager
def gateway_listener(state):
    server = gateway.Gateway(("127.0.0.1", 0), state, "US")
    thread = threading.Thread(target=server.serve_forever,
                              kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    try:
        yield server, thread
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=1)


def connect_gateway(address, destination, *, expected_code=0):
    client = socket.create_connection(address, timeout=3)
    try:
        client.sendall(b"\x05\x01\x00")
        assert read_exact(client, 2) == b"\x05\x00"
        raw = destination.encode("ascii")
        client.sendall(b"\x05\x01\x00\x03" + bytes([len(raw)]) + raw + (443).to_bytes(2, "big"))
        reply = read_exact(client, 10)
        assert reply[0] == 5 and reply[1] == expected_code, reply
        return client
    except BaseException:
        client.close()
        raise


def verify_mtproto(client, helper):
    nonce = secrets.token_bytes(16)
    body = struct.pack("<I", 0xBE7E8EF1) + nonce
    message_id = (time.time_ns() * (1 << 32) // 1_000_000_000) & ~3
    payload = struct.pack("<QQI", 0, message_id, len(body)) + body
    client.sendall(b"\xef" + bytes([len(payload) // 4]) + payload)
    first = read_exact(client, 1)[0]
    assert 0 < first <= 127
    words = int.from_bytes(read_exact(client, 3), "little") if first == 127 else first
    assert 20 <= words * 4 <= helper.MAX_FRAME
    helper.validate_response(read_exact(client, words * 4), nonce)


def verify_echo(client, ident):
    payload = ("echo-" + secrets.token_hex(16) + "\n").encode()
    expected = ("via:" + ident + ":").encode() + payload
    client.sendall(payload)
    assert read_exact(client, len(expected)) == expected


class TelegramGatewayIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        value = ENGINE_OVERRIDE or os.environ.get("BEZ_ENGINE")
        if not value:
            raise unittest.SkipTest("BEZ_ENGINE is absent; real gateway acceptance was not run")
        cls.engine = native_engine_path(value)
        for program in ("curl", "openssl"):
            if not shutil.which(program):
                raise unittest.SkipTest(f"{program} is absent; real gateway acceptance was not run")

    def test_real_engine_failover_preserves_streams_and_geo_readiness(self):
        global LAST_EVIDENCE
        helper = protocol_helper()
        started = time.monotonic()
        real_run = subprocess.run
        calls, calls_lock = [], threading.Lock()

        def audited_run(argv, **kwargs):
            # Service restarts and other unrequested commands cannot hide in
            # this acceptance run. The runner always invokes the real command.
            executable = str(argv[0])
            self.assertIn(executable, (self.engine, "curl"))
            if executable == self.engine:
                self.assertIn(argv[1], ("gateway-probe", "gateway-plan", "telegram-probe-schedule"))
                self.assertEqual(argv[2:], ["--json"])
            with calls_lock:
                calls.append(tuple(argv))
            return real_run(argv, **kwargs)

        def engine_calls():
            with calls_lock:
                return sum(argv[0] == self.engine for argv in calls)

        with tempfile.TemporaryDirectory(prefix="telegram-gateway-integration-") as temporary:
            directory = Path(temporary)
            certificate, key = directory / "fixture.crt", directory / "fixture.key"
            generated = real_run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", f"/CN={GEO_HOST}", "-addext", f"subjectAltName=DNS:{GEO_HOST}",
                "-keyout", str(key), "-out", str(certificate),
            ], capture_output=True, text=True, timeout=10)
            self.assertEqual(generated.returncode, 0, generated.stderr[-1000:])
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(certificate, key)
            with contextlib.ExitStack() as stack:
                us_geo = stack.enter_context(serve_http(geo_handler("US"), tls))
                fi_geo = stack.enter_context(serve_http(geo_handler("FI"), tls))
                de_geo = stack.enter_context(serve_http(geo_handler("DE"), tls))
                registry = stack.enter_context(serve_http(Registry))
                us = stack.enter_context(ProxyFixture("http-us", "http_connect", us_geo, "tcp-only"))
                fi = stack.enter_context(ProxyFixture("socks-fi", "socks5", fi_geo))
                de = stack.enter_context(ProxyFixture("socks-de", "socks5", de_geo))
                proxy5 = {"id": "fixture-http-us", "type": "proxy5", "country": "US",
                          "host": "127.0.0.1", "port": us.port, "failoverTier": 0}
                vps_config = directory / "vps.json"
                vps_config.write_text(json.dumps({"candidates": [
                    {"id": "fixture-socks-fi", "country": "FI", "socksHost": "127.0.0.1",
                     "socksPort": fi.port, "failoverTier": 1},
                    {"id": "fixture-socks-de", "country": "DE", "socksHost": "127.0.0.1",
                     "socksPort": de.port, "failoverTier": 2},
                ]}))

                def local_fixture_catalog(snapshot):
                    self.assertEqual(snapshot.get("fixture"), "owned-loopback-catalog")
                    return [dict(proxy5)]

                stack.enter_context(mock.patch.dict(os.environ, {
                    "CURL_CA_BUNDLE": str(certificate),
                    "NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost",
                }))
                stack.enter_context(mock.patch.object(gateway, "PROBE", f"https://{GEO_HOST}/cdn-cgi/trace"))
                stack.enter_context(mock.patch.object(gateway, "REGISTRY", f"http://{registry[0]}:{registry[1]}/pool.json"))
                stack.enter_context(mock.patch.object(gateway, "non_ru_candidates", local_fixture_catalog))
                stack.enter_context(mock.patch.object(adapter_module, "PROBE_TIMEOUT_MS", PROBE_BUDGET_MS))
                stack.enter_context(mock.patch.object(subprocess, "run", audited_run))
                adapter = TelegramGatewayAdapter(
                    self.engine, ROOT / "deploy/server-88/telegram-transparent-lane.json",
                    runner=audited_run)
                state = gateway.GeoState(telegram=adapter, state_file=str(directory / "state.json"), engine=self.engine)

                # This is the existing full geo refresh owner. It runs actual
                # HTTPS checks and two spaced real protocol rounds at bootstrap.
                self.assertEqual(state.refresh(str(vps_config)), 4)
                initial = state.status()
                self.assertTrue(all(group["ready"] for group in initial["groups"].values()))
                self.assertEqual(initial["groups"]["US"]["selected"], proxy5["id"])
                self.assertEqual(initial["telegram"]["selected"], "fixture-socks-fi")
                self.assertTrue(initial["telegram"]["ready"])
                self.assertIsNone(initial["telegram"]["error"])
                self.assertTrue(state.scores[proxy5["id"]]["ok"])
                self.assertFalse(adapter.observations[proxy5["id"]]["ok"])
                for ident, fixture in (("fixture-socks-fi", fi), ("fixture-socks-de", de)):
                    self.assertGreaterEqual(adapter.observations[ident]["streak"], 2)
                    self.assertEqual(len(fixture.protocol_requests), 4)
                    self.assertEqual({row[0] for row in fixture.protocol_requests}, set(DC_TARGETS))
                    self.assertEqual(len({row[1] for row in fixture.protocol_requests}), 4)

                server, thread = stack.enter_context(gateway_listener(state))
                identity = (os.getpid(), server.fileno(), thread.ident)
                cached_calls = engine_calls()
                with connect_gateway(server.server_address, DC_TARGETS[0]) as pinned:
                    verify_mtproto(pinned, helper)
                    verify_echo(pinned, "socks-fi")
                    self.assertEqual(engine_calls(), cached_calls, "client path spawned an engine process")

                    # The verified reserve already has two good rounds. New FI
                    # protocol sessions fail while this accepted stream stays up.
                    fi.set_mode("tcp-only")
                    self.assertEqual(state.refresh(str(vps_config)), 4)
                    failed_over = state.status()
                    self.assertEqual(failed_over["telegram"]["selected"], "fixture-socks-de")
                    self.assertEqual(failed_over["telegram"]["reason"], "failover")
                    self.assertTrue(all(score["ok"] for score in state.scores.values()))
                    verify_echo(pinned, "socks-fi")
                    cached_calls = engine_calls()
                    with connect_gateway(server.server_address, DC_TARGETS[1]) as replacement:
                        verify_mtproto(replacement, helper)
                        verify_echo(replacement, "socks-de")
                    self.assertEqual(engine_calls(), cached_calls)

                    de.set_mode("tcp-only")
                    self.assertEqual(state.refresh(str(vps_config)), 4)
                    unavailable = state.status()
                    self.assertFalse(unavailable["telegram"]["ready"])
                    self.assertEqual(unavailable["telegram"]["verifiedCandidates"], 0)
                    self.assertEqual(unavailable["telegram"]["reason"], "unavailable")
                    self.assertTrue(unavailable["ready"])
                    self.assertTrue(all(group["ready"] for group in unavailable["groups"].values()))
                    self.assertTrue(all(score["ok"] for score in state.scores.values()))
                    self.assertEqual((os.getpid(), server.fileno(), thread.ident), identity)
                    self.assertTrue(thread.is_alive())
                    verify_echo(pinned, "socks-fi")
                    cached_calls = engine_calls()
                    with connect_gateway(server.server_address, DC_TARGETS[0], expected_code=4):
                        pass
                    with connect_gateway(server.server_address, ORDINARY_HOST) as ordinary:
                        verify_echo(ordinary, "http-us")
                    self.assertEqual(engine_calls(), cached_calls)

                    # Restore the most recently selected route after the plan
                    # became empty. One good aggregate round must not qualify
                    # it; the same refresh owner must confirm a second round.
                    recovering_id = "fixture-socks-de"
                    self.assertEqual(failed_over["telegram"]["selected"], recovering_id)
                    self.assertEqual(adapter.observations[recovering_id]["streak"], 0)
                    recovery_requests_start = len(de.protocol_requests)
                    de.set_mode("valid")
                    self.assertEqual(state.refresh(str(vps_config)), 4)
                    recovery_first = state.status()
                    first_observation = dict(adapter.observations[recovering_id])
                    self.assertTrue(first_observation["ok"])
                    self.assertEqual(first_observation["streak"], 1)
                    self.assertFalse(recovery_first["telegram"]["ready"])
                    self.assertIsNone(recovery_first["telegram"]["selected"])
                    self.assertIsNone(recovery_first["telegram"]["error"])
                    self.assertTrue(all(group["ready"] for group in recovery_first["groups"].values()))
                    self.assertEqual(len(de.protocol_requests) - recovery_requests_start, 2)
                    self.assertEqual({row[0] for row in de.protocol_requests[-2:]}, set(DC_TARGETS))
                    self.assertEqual((os.getpid(), server.fileno(), thread.ident), identity)
                    self.assertTrue(thread.is_alive())
                    cached_calls = engine_calls()
                    verify_echo(pinned, "socks-fi")
                    with connect_gateway(server.server_address, DC_TARGETS[0], expected_code=4):
                        pass
                    with connect_gateway(server.server_address, ORDINARY_HOST) as ordinary:
                        verify_echo(ordinary, "http-us")
                    self.assertEqual(engine_calls(), cached_calls)

                    time.sleep(adapter_module.MIN_SUCCESS_SPACING)
                    self.assertEqual(state.refresh(str(vps_config)), 4)
                    recovered = state.status()
                    confirmed_observation = dict(adapter.observations[recovering_id])
                    self.assertEqual(confirmed_observation["streak"], 2)
                    recovery_spacing = confirmed_observation["at"] - first_observation["at"]
                    self.assertGreaterEqual(recovery_spacing, adapter_module.MIN_SUCCESS_SPACING)
                    self.assertTrue(recovered["telegram"]["ready"])
                    self.assertEqual(recovered["telegram"]["selected"], recovering_id)
                    self.assertIsNone(recovered["telegram"]["error"])
                    self.assertTrue(all(group["ready"] for group in recovered["groups"].values()))
                    recovery_requests = de.protocol_requests[recovery_requests_start:]
                    self.assertEqual(len(recovery_requests), 4)
                    self.assertEqual(len({row[1] for row in recovery_requests}), 4)
                    self.assertTrue(all(row[2] == "valid" for row in recovery_requests))
                    self.assertEqual((os.getpid(), server.fileno(), thread.ident), identity)
                    self.assertTrue(thread.is_alive())
                    cached_calls = engine_calls()
                    with connect_gateway(server.server_address, DC_TARGETS[1]) as restored:
                        verify_mtproto(restored, helper)
                        verify_echo(restored, "socks-de")
                    verify_echo(pinned, "socks-fi")
                    with connect_gateway(server.server_address, ORDINARY_HOST) as ordinary:
                        verify_echo(ordinary, "http-us")
                    self.assertEqual(engine_calls(), cached_calls)

                for fixture in (us, fi, de):
                    self.assertGreaterEqual(fixture.geo_requests, 5)
                    self.assertFalse(fixture.errors, fixture.errors)
                LAST_EVIDENCE = {
                    "engine": self.engine, "engineSha256": digest_file(self.engine),
                    "passed": True, "fixtureOnly": True,
                    "initialTelegramSelection": initial["telegram"]["selected"],
                    "afterProtocolFailure": failed_over["telegram"]["selected"],
                    "allFailedTelegramReady": unavailable["telegram"]["ready"],
                    "allFailedGeoReady": unavailable["ready"],
                    "existingStreamStayedOn": "fixture-socks-fi",
                    "ordinaryTrafficStayedOn": proxy5["id"],
                    "gatewayListenerPreserved": True,
                    "recovery": {
                        "candidate": recovering_id,
                        "readyAfterFirstRound": recovery_first["telegram"]["ready"],
                        "successStreakAfterFirstRound": first_observation["streak"],
                        "readyAfterSecondRound": recovered["telegram"]["ready"],
                        "successStreakAfterSecondRound": confirmed_observation["streak"],
                        "roundSpacingSeconds": round(recovery_spacing, 3),
                        "selected": recovered["telegram"]["selected"],
                        "successfulDcProbeRequests": len(recovery_requests),
                        "newConnectionProtocolOk": True,
                        "existingStreamStayedOn": "fixture-socks-fi",
                        "ordinaryTrafficStayedOn": proxy5["id"],
                        "gatewayListenerPreserved": True,
                    },
                    "engineCalls": engine_calls(),
                    "probeTimeoutMs": PROBE_BUDGET_MS,
                    "elapsedSeconds": round(time.monotonic() - started, 3),
                }


def main(argv=None):
    global ENGINE_OVERRIDE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", default=os.environ.get("BEZ_ENGINE"))
    parser.add_argument("--output", type=Path, help="write acceptance evidence JSON after success")
    args = parser.parse_args(argv)
    if not args.engine:
        print("SKIP: pass --engine /path/to/bez or BEZ_ENGINE; real gateway acceptance was NOT run", file=sys.stderr)
        return 77
    for program in ("curl", "openssl"):
        if not shutil.which(program):
            print(f"SKIP: {program} is absent; real gateway acceptance was NOT run", file=sys.stderr)
            return 77
    try:
        ENGINE_OVERRIDE = native_engine_path(args.engine)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}; real gateway acceptance was NOT run", file=sys.stderr)
        return 2
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TelegramGatewayIntegration)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful() or result.skipped or LAST_EVIDENCE is None:
        return 1
    if args.output:
        args.output.write_text(json.dumps(LAST_EVIDENCE, indent=2) + "\n")
    print(json.dumps(LAST_EVIDENCE, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
