#!/usr/bin/env python3
"""Read-only short HTTPS/UDP canary through existing public/regional inbounds."""
import base64
import importlib.util
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("rollout", ROOT / "scripts/rollout-regional-hy2.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
r = m.relay
config = json.loads(m.CANONICAL.read_text())
tags = ["fi-helsinki-relay", "full-us-relay", "smart-us-relay"]
inbounds = {i["tag"]: i for i in config["inbounds"] if i["tag"] in tags}
ids = set.intersection(*[{c["id"] for c in i["settings"]["clients"] if c.get("email") != "pilot-s21-fi"} for i in inbounds.values()])
assert ids, "No common enabled client for canary"
identity = sorted(ids)[0]
client = {"log": {"loglevel": "warning"}, "inbounds": [], "outbounds": [], "routing": {"rules": []}}
probes = []
for label, host, tag, public in [
    ("public-fi", "192.0.2.17", tags[0], True),
    ("public-us-full", "192.0.2.17", tags[1], True),
    ("public-us-smart", "192.0.2.17", tags[2], True),
    ("reserve44-us-full", "10.77.0.40", tags[1], False),
    ("reserve44-us-smart", "10.77.0.40", tags[2], False),
]:
    inbound = inbounds[tag]
    reality = inbound["streamSettings"]["realitySettings"]
    key = X25519PrivateKey.from_private_bytes(base64.urlsafe_b64decode(reality["privateKey"] + "=" * (-len(reality["privateKey"]) % 4)))
    public_key = base64.urlsafe_b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode().rstrip("=")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    probes.append((label, port, "192.0.2.16" if tag == tags[0] else "192.0.2.10"))
    client["inbounds"].append({"tag": label, "listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}})
    client["outbounds"].append({"tag": "out-" + label, "protocol": "vless", "settings": {"vnext": [{"address": host, "port": 443 if public else inbound["port"], "users": [{"id": identity, "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
        "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": r.SNI[tag], "fingerprint": "chrome", "publicKey": public_key, "shortId": reality["shortIds"][0]}}})
    client["routing"]["rules"].append({"type": "field", "inboundTag": [label], "outboundTag": "out-" + label})

direct_vpn2 = sys.argv[1:] == ["--vpn2-via-fin"]
if sys.argv[1:] and not direct_vpn2:
    raise SystemExit("usage: verify-regional-hy2.py [--vpn2-via-fin]")
if direct_vpn2:
    raw = r.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-J", "root@192.0.2.16", "root@192.0.2.15", "cat /etc/vpn-panel/hysteria2.json"], timeout=15)
    auth = json.loads(raw)["inbounds"][0]["settings"]["users"][0]["auth"]
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
    client = {"log": {"loglevel": "warning"}, "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [{"tag": "vpn2-via-fin", "protocol": "hysteria", "settings": {"version": 2, "address": "192.0.2.16", "port": 24444},
        "streamSettings": {"network": "hysteria", "security": "tls", "tlsSettings": {"serverName": "vpn2.example.com", "alpn": ["h3"]}, "hysteriaSettings": {"version": 2, "auth": auth}}}]}
    probes = [("direct-fin-vpn2", port, "192.0.2.15")]


def counters():
    raw = json.loads(r.remote(r.NODES["server-44"], "docker exec vpn-public-regional-relays xray api statsquery --server=unix:/run/pilot-api/control.sock -pattern=outbound"))
    return {i["name"]: int(i.get("value", 0)) for i in raw.get("stat", []) if "hysteria2" in i["name"]}


def udp_dns(port, resolver="9.9.9.9"):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        tcp.settimeout(5)
        tcp.sendall(b"\x05\x01\x00")
        assert tcp.recv(2) == b"\x05\x00"
        tcp.sendall(b"\x05\x03\x00\x01" + b"\0" * 6)
        response = tcp.recv(256)
        assert response[:4] == b"\x05\x00\x00\x01", "UDP ASSOCIATE refused"
        address = socket.inet_ntoa(response[4:8])
        if address == "0.0.0.0": address = "127.0.0.1"
        relay_port = struct.unpack("!H", response[8:10])[0]
        tx = os.urandom(2)
        query = tx + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
        udp.settimeout(8)
        udp.sendto(b"\0\0\0\x01" + socket.inet_aton(resolver) + struct.pack("!H", 53) + query, (address, relay_port))
        answer, _ = udp.recvfrom(4096)
        assert answer[:4] == b"\0\0\0\x01"
        dns = answer[10:]
        assert dns[:2] == tx and dns[3] & 15 == 0 and struct.unpack("!H", dns[6:8])[0] > 0
        return {"ok": True, "response_bytes": len(dns), "resolver": resolver}


before = {} if direct_vpn2 else counters()
results = []
with tempfile.TemporaryDirectory(prefix="regional-hy2-canary-") as tmp:
    path = Path(tmp) / "client.json"
    path.write_text(json.dumps(client));path.chmod(0o600)
    with open(Path(tmp) / "client.log", "wb") as log:
        proc = subprocess.Popen(["/usr/local/bin/xray", "run", "-config", str(path)], stdout=log, stderr=log)
        try:
            time.sleep(1)
            for label, port, expected in probes:
                started = time.monotonic()
                request = subprocess.run(["curl", "--noproxy", "", "--socks5-hostname", f"127.0.0.1:{port}", "--fail", "--silent", "--show-error", "--max-time", "15", "https://www.cloudflare.com/cdn-cgi/trace"], capture_output=True, text=True, timeout=18)
                fields = dict(line.split("=", 1) for line in request.stdout.splitlines() if "=" in line)
                result = {"route": label, "curl_exit": request.returncode, "exit_ip": fields.get("ip"), "expected_exit": expected}
                result["https_ok"] = request.returncode == 0 and fields.get("ip") == expected
                if direct_vpn2:
                    sites = [{"label": "Cloudflare trace", "code": "200" if request.returncode == 0 else "000", "ms": round((time.monotonic()-started)*1000), "ok": result["https_ok"]}]
                    for url in ["https://example.com/", "https://api.ipify.org/"]:
                        started = time.monotonic()
                        check = subprocess.run(["curl", "--noproxy", "", "--socks5-hostname", f"127.0.0.1:{port}", "--fail", "--silent", "--show-error", "--max-time", "12", "-o", "/dev/null", "-w", "%{http_code}", url], capture_output=True, text=True, timeout=15)
                        sites.append({"label": url, "code": check.stdout.strip(), "ms": round((time.monotonic()-started)*1000), "ok": check.returncode == 0 and check.stdout.strip() == "200"})
                    result["sites"] = sites
                try: result["udp_dns"] = udp_dns(port)
                except Exception as exc: result["udp_dns"] = {"ok": False, "error_type": type(exc).__name__}
                results.append(result)
                print(json.dumps(result), flush=True)
        finally:
            proc.terminate()
            try: proc.wait(timeout=4)
            except subprocess.TimeoutExpired: proc.kill(); proc.wait()
after = {} if direct_vpn2 else counters()
print(json.dumps({"outbound_counter_delta": {k: after.get(k, 0) - before.get(k, 0) for k in after}}))
if not all(i["https_ok"] and i["udp_dns"]["ok"] for i in results):
    raise SystemExit(1)
