#!/usr/bin/env python3
"""Real sing-box DNS transport -> real Go policy resolver, no privileged TUN."""
import argparse
import copy
import ipaddress
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

IP = "127.0.0.1"
DIRECT = "direct.example"
PRIVATE = "lan-only.example"
SELECTED = "selected.example"
PROBE = "bez-smart-dns.invalid"

def dns_question(name, ident, qtype=1):
    labels = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split("."))
    return struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!HH", qtype, 1)

def dns_answer(query, ip=None):
    question = query[12:]
    header = query[:2] + struct.pack("!5H", 0x8180, 1, int(ip is not None), 0, 0)
    if ip is None:
        return header + question
    return header + question + struct.pack("!HHHIH", 0xC00C, 1, 1, 25, 4) + ipaddress.IPv4Address(ip).packed

def decode_response(query, answer):
    ident, flags, questions, answers, _, _ = struct.unpack_from("!6H", answer)
    assert ident == int.from_bytes(query[:2], "big") and flags & 0x8000, answer.hex()
    assert flags & 15 == 0 and questions == 1, answer.hex()
    assert answer[12:len(query)] == query[12:], answer.hex()
    if answers == 0:
        return None
    assert answers == 1 and len(answer) >= len(query) + 16, answer.hex()
    return str(ipaddress.IPv4Address(answer[-4:]))

def receive_exact(sock, size):
    out = bytearray()
    while len(out) < size:
        chunk = sock.recv(size - len(out))
        if not chunk:
            raise ConnectionError("short DNS response")
        out.extend(chunk)
    return bytes(out)

def ask(port, query, tcp=False):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(1.0)
        sock.connect((IP, port))
        if tcp:
            sock.sendall(struct.pack("!H", len(query)) + query)
            return receive_exact(sock, int.from_bytes(receive_exact(sock, 2), "big"))
        sock.sendall(query)
        return sock.recv(4096)

def unique_loopback_port():
    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        tcp.bind((IP, 0))
        port = tcp.getsockname()[1]
        udp.bind((IP, port))
    return port

def wait_probe(port, proc, name):
    deadline = time.monotonic() + 10
    last_error = None
    query = dns_question(PROBE, 0x1001)
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"{name} exited with {proc.returncode}")
        try:
            if decode_response(query, ask(port, query)) == IP:
                return
        except (OSError, AssertionError) as err:
            last_error = err
        time.sleep(0.05)
    raise RuntimeError(f"{name} did not return standalone readiness: {last_error}")

class Upstream(socketserver.BaseRequestHandler):
    def handle(self):
        packet, listener = self.request
        self.server.requests.append(packet[12:])
        responses = {
            dns_question(DIRECT, 0)[12:]: "192.0.2.77",
            dns_question(PRIVATE, 0)[12:]: "192.0.2.88",
        }
        listener.sendto(dns_answer(packet, responses.get(packet[12:])), self.client_address)

def run(candidate, workdir, sing_box, go_smartdns, rule_scope):
    server = socketserver.UDPServer((IP, 0), Upstream)
    server.requests = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    go_port, ingress_port = unique_loopback_port(), unique_loopback_port()
    assert go_port != ingress_port
    logs, processes = [], []
    try:
        # Exact unmodified desktop configuration is parsed by the pinned binary.
        subprocess.run([sing_box, "check", "-c", candidate], check=True, timeout=8)
        exact = json.loads(candidate.read_text())
        assert exact["dns"]["final"] == "go-policy"
        assert not exact["dns"].get("rules")
        assert any(inbound["type"] == "tun" for inbound in exact["inbounds"])
        scoped = copy.deepcopy(exact)
        scoped["inbounds"] = [i for i in scoped["inbounds"] if i["type"] != "tun"]
        scoped["route"]["rules"] = [r for r in scoped["route"]["rules"] if "sites" not in r.get("inbound", [])]
        for inbound in scoped["inbounds"]:
            # This DNS-only proof binds exactly one IPv4 host-loopback endpoint.
            if inbound["listen"] == IP:
                inbound["listen_port"] = ingress_port
        scoped["inbounds"] = [i for i in scoped["inbounds"] if i["listen"] == IP]
        scoped["route"].pop("auto_detect_interface", None)
        for cfg in scoped["dns"]["servers"]:
            if cfg["tag"] == "go-policy":
                cfg["server_port"] = go_port

        # Sink any accidental origin DNS to the UDP fixture as well. A request
        # bypassing Go would be detected by the counted upstream and A answer.
        for cfg in scoped["dns"]["servers"]:
            if cfg["tag"] != "go-policy":
                tag = cfg["tag"]
                cfg.clear()
                cfg.update(type="udp", tag=tag, server=IP, server_port=server.server_address[1])
        go_config = {
            "standaloneDns":{"dnsPort":go_port,"answerMode":"local_tun"},
            "defaultClientId":"fixture",
            "clients":{"fixture":{"enabled":True}},
            "rules":[{"text":SELECTED,"match":"exact","through":["vpn2"],"conditions":["internalDns"]}],
            "directDns":{"host":IP,"port":server.server_address[1],"timeoutMs":1000},
        }
        if rule_scope == "desktop":
            go_config["standaloneDns"]["ruleScope"] = "desktop"
            go_config["localDefaultRoute"] = "proxy"
            go_config["rules"] = [
                {"id":"reviewed", "text":SELECTED, "match":"exact", "through":["vpn2"], "conditions":["externalDns"]},
                {"id":"lan-conflict", "text":SELECTED, "match":"exact", "through":["direct"], "conditions":["internalDns"]},
                {"id":"lan-only", "text":PRIVATE, "match":"exact", "through":["vpn2"], "conditions":["internalDns"]},
            ]
        go_path = workdir/"go.json"
        go_path.write_text(json.dumps(go_config))
        scoped_path = workdir/"sing.json"
        scoped_path.write_text(json.dumps(scoped))

        def start(name, argv, env):
            log = workdir/f"{name}.log"
            logs.append(log)
            with log.open("wb") as stream:
                proc = subprocess.Popen([str(arg) for arg in argv], cwd=workdir,
                                        env=env, stdout=stream, stderr=subprocess.STDOUT)
            processes.append(proc)
            return proc

        go_env = os.environ | {"SMART_DNS_CONFIG":str(go_path), "SMARTDNS_STATE_DIR":str(workdir),
                               "SMARTDNS_CACHE_FILE":str(workdir/"go-cache.json")}
        go = start("go", [go_smartdns], go_env)
        wait_probe(go_port, go, "Go")
        sing = start("sing", [sing_box, "run", "-c", scoped_path], os.environ)
        wait_probe(ingress_port, sing, "sing-box")
        cases = [
            (PROBE, 1, IP),
            (SELECTED, 1, "203.0.113.1"),
            (SELECTED, 28, None),
            (SELECTED, 64, None),
            (SELECTED, 65, None),
            (DIRECT, 1, "192.0.2.77"),
        ]
        upstream_questions = {dns_question(DIRECT, 0)[12:]}
        if rule_scope == "desktop":
            cases.append((PRIVATE, 1, "192.0.2.88"))
            upstream_questions.add(dns_question(PRIVATE, 0)[12:])
        for tcp in (False, True):
            for i, (name, qtype, want) in enumerate(cases, 10):
                query = dns_question(name, i, qtype)
                got = decode_response(query, ask(ingress_port, query, tcp=tcp))
                assert got == want, (tcp, name, qtype, got, want)
                print(f"{'TCP' if tcp else 'UDP'} {name}/{qtype}: {got or 'NODATA'}", flush=True)
        assert set(server.requests) == upstream_questions, server.requests
        upstream_count = len(server.requests)
        go.terminate()
        go.wait(3)
        query = dns_question("cold-after-go-stopped.example", 0x1002)
        try:
            answer = ask(ingress_port, query)
            assert answer[3] & 15 == 2, answer.hex()
        except TimeoutError:
            pass
        assert len(server.requests) == upstream_count, server.requests
        print("Go stopped: new query failed without origin fallback", flush=True)
    except BaseException:
        for path in logs:
            print(path.read_text(errors="replace"), file=sys.stderr)
        raise
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(3)
        server.shutdown()
        server.server_close()
        thread.join()

def main():
    if not __debug__:
        raise RuntimeError("run this test without Python -O")
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--bez", required=True, type=Path)
    args.add_argument("--smartdns", required=True, type=Path)
    args.add_argument("--sing-box", required=True, type=Path)
    args = args.parse_args()
    bez, go_smartdns, sing_box = (path.resolve(strict=True) for path in (args.bez, args.smartdns, args.sing_box))
    version = subprocess.run([sing_box, "version"], capture_output=True, text=True, check=True, timeout=5)
    assert version.stdout.splitlines()[0] == "sing-box version 1.13.14", version.stdout
    for platform in ("macos", "windows"):
        with tempfile.TemporaryDirectory(prefix="bez-go-dns-proof-") as directory:
            workdir = Path(directory)
            candidate = workdir/"exact.json"
            generated = subprocess.run(
                [bez, "smart-dns-config", "--platform", platform,
                 "--cache", str(workdir/"unused-cache"), "--socks-port", "28108",
                 "--go-resolver", IP+":21553"],
                input=b'{"rules":[]}', capture_output=True, check=True, timeout=5,
            )
            candidate.write_bytes(generated.stdout)
            for rule_scope in ("local", "desktop"):
                scoped_dir = workdir/rule_scope
                scoped_dir.mkdir()
                print(f"{platform}/{rule_scope}: exact configuration check and DNS-only loopback runtime", flush=True)
                run(candidate, scoped_dir, sing_box, go_smartdns, rule_scope)

if __name__ == "__main__":
    main()
