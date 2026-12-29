#!/usr/bin/env python3
"""Exercise the actual packaged Smart DNS transport with synthetic queries.

Read the CI machine's installed, compiler-generated config on stdin. Keep its
DNS listener, sniff/hijack rules and predefined probe. Strip TUN, caches,
external upstreams and unrelated outbounds. A separate unprivileged sing-box
process on an ephemeral loopback port cannot touch the running VPN or network
settings. Nothing in the fixture requires private source or real hostnames.
"""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HOST = "127.0.0.1"
PROBE = "bez-smart-dns.invalid"
ANSWER = socket.inet_aton(HOST)
RD, AD, CD, Z = 0x0100, 0x0020, 0x0010, 0x0040
QNAME = b"".join(bytes([len(part)]) + part.encode("ascii") for part in PROBE.split(".")) + b"\0"
QUESTION = QNAME + struct.pack("!HH", 1, 1)


def query(identifier, flags, edns):
    # Empty OPT pseudo-record, not a real upstream or DNSSEC dependency.
    opt = b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0) if edns else b""
    return struct.pack("!6H", identifier, flags, 1, 0, 0, int(edns)) + QUESTION + opt


def skip_name(packet, offset):
    while offset < len(packet):
        size = packet[offset]
        offset += 1
        if size == 0:
            return offset
        if size & 0xC0 == 0xC0:
            if offset >= len(packet):
                raise ValueError("truncated DNS name pointer")
            return offset + 1
        if size > 63 or offset + size > len(packet):
            raise ValueError("invalid DNS label")
        offset += size
    raise ValueError("truncated DNS name")


def verdict(packet, identifier):
    if len(packet) < 12:
        raise ValueError("short DNS reply")
    reply_id, flags, qd, an, _, _ = struct.unpack_from("!6H", packet)
    if reply_id != identifier or not flags & 0x8000:
        raise ValueError("not the response to this synthetic query")
    if flags & 0xF:
        return False
    if qd != 1 or packet[12:12 + len(QUESTION)] != QUESTION:
        raise ValueError("DNS response question changed")
    offset = 12 + len(QUESTION)
    for _ in range(an):
        end = skip_name(packet, offset)
        typ, cls, _, length = struct.unpack_from("!HHIH", packet, end)
        offset = end + 10 + length
        if offset > len(packet):
            raise ValueError("truncated DNS answer")
        if typ == 1 and cls == 1 and length == 4 and packet[end + 10:offset] == ANSWER:
            return True
    raise ValueError("successful response omitted the predefined probe answer")


def read_exact(sock, size):
    result = bytearray()
    while len(result) < size:
        data = sock.recv(size - len(result))
        if not data:
            raise EOFError("DNS TCP closed before complete response")
        result.extend(data)
    return bytes(result)


def exchange(port, protocol, request, timeout):
    if protocol == "udp":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((HOST, port))
            sock.send(request)
            return sock.recv(65535)
    with socket.create_connection((HOST, port), timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(struct.pack("!H", len(request)) + request)
        size, = struct.unpack("!H", read_exact(sock, 2))
        return read_exact(sock, size)


def free_port():
    # Check that one port is free for both protocols on the isolated CI host.
    for _ in range(8):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
            tcp.bind((HOST, 0))
            port = tcp.getsockname()[1]
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                    udp.bind((HOST, port))
                if port > 1024:
                    return port
            except OSError:
                continue
    raise RuntimeError("no isolated loopback port")


def isolated_config(source, port, fallback_port):
    # Select only the public compiler's known DNS transport, never copy a
    # credential, TUN route, remote DNS server, or an arbitrary config block.
    listeners = [row for row in source["inbounds"] if row.get("tag") == "dns"]
    if len(listeners) != 1 or listeners[0].get("type") != "direct" or listeners[0].get("listen") != HOST:
        raise ValueError("installed public DNS listener does not match the supported contract")
    rules = [
        rule for rule in source["route"]["rules"] if rule.get("inbound") == ["dns"]
    ]
    expected = [
        {"inbound": ["dns"], "network": "udp", "action": "sniff", "sniffer": ["dns"]},
        {"inbound": ["dns"], "action": "hijack-dns"},
    ]
    if rules != expected:
        raise ValueError("installed public DNS route changed; review the isolated witness")
    probes = [rule for rule in source["dns"]["rules"] if rule.get("domain") == [PROBE]]
    expected_probe = {
        "domain": [PROBE], "query_type": ["A"], "action": "predefined",
        "answer": [f"{PROBE}. 30 IN A {HOST}"],
    }
    if probes != [expected_probe]:
        raise ValueError("installed compiler's predefined probe changed")
    # An isolated, bound UDP sink is the only fallback. It cannot reach an
    # upstream, and sing-box 1.13.14 forbids fakeip as the default server.
    return {
        "log": {"level": "error"},
        "inbounds": [{"type": "direct", "tag": "dns", "listen": HOST, "listen_port": port}],
        "dns": {
            "servers": [{"type": "udp", "tag": "isolated", "server": HOST, "server_port": fallback_port}],
            "rules": probes, "final": "isolated",
        },
        "outbounds": [{"type": "direct", "tag": "unused"}],
        "route": {"rules": rules},
    }


def run(binary, source):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink, tempfile.TemporaryDirectory(prefix="bez-dns-wire-") as tmp:
        sink.bind((HOST, 0))
        port = free_port()
        config = isolated_config(source, port, sink.getsockname()[1])
        root = Path(tmp)
        path = root / "config.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        with (root / "sing-box.log").open("wb") as log:
            process = subprocess.Popen([str(binary), "run", "-c", str(path)], cwd=root,
                                       stdin=subprocess.DEVNULL, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 10
                while True:
                    if process.poll() is not None:
                        raise RuntimeError("packaged DNS transport did not start")
                    try:
                        if verdict(exchange(port, "udp", query(1, RD, True), 0.4), 1):
                            break
                    except (OSError, EOFError):
                        pass
                    if time.monotonic() >= deadline:
                        raise RuntimeError("packaged DNS transport never answered")
                identifier = 10
                for protocol in ("udp", "tcp"):
                    for edns in (True, False):
                        for flags in (RD, RD | AD, RD | CD, RD | AD | CD):
                            identifier += 1
                            if not verdict(exchange(port, protocol, query(identifier, flags, edns), 2), identifier):
                                raise AssertionError(f"{protocol} flags={flags:04x} edns={edns}: DNS error")
                            print(f"PASS {protocol} flags={flags:04x} edns={edns}", flush=True)
                    # The reserved Z flag is a distinct bit, not AD or CD.
                    # The bundled engine may accept it. Observe that behavior
                    # separately, without pretending the public transport has
                    # the same rejection policy as another DNS implementation.
                    identifier += 1
                    try:
                        accepted = verdict(exchange(port, protocol, query(identifier, RD | Z, False), 0.7), identifier)
                    except (socket.timeout, EOFError, ConnectionResetError, BrokenPipeError):
                        accepted = False
                    # Either reserved-bit behavior is outside this AD/CD contract.
                    # Always verify the transport still serves a valid request.
                    identifier += 1
                    if not verdict(exchange(port, protocol, query(identifier, RD | AD, False), 2), identifier):
                        raise AssertionError(f"{protocol}: listener stopped after malformed query")
                    result = "accepted" if accepted else "rejected"
                    print(f"PASS {protocol} liveness; reserved bit {result} (informational)", flush=True)
            except Exception:
                # Logs contain only this local synthetic configuration.
                log.flush()
                print((root / "sing-box.log").read_text(errors="replace")[-3000:], file=sys.stderr)
                raise
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=3)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: test-macos-dns-wire.py PACKAGED_SING_BOX < INSTALLED_SMART_DNS_CONFIG")
    binary = Path(sys.argv[1]).resolve(strict=True)
    if not os.access(binary, os.X_OK):
        raise SystemExit("packaged sing-box is not executable")
    run(binary, json.load(sys.stdin))
