"""Run with: unshare -Urn python3 tests/relay-no-exit-lab.py BP_RELAYS
No live hosts or external network needed. Xray, iproute2, OpenSSL and curl from PATH.
"""
import contextlib
import http.server
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
import uuid


def vless_in(address, port, identity):
    return {"listen": address, "port": port, "protocol": "vless",
            "settings": {"decryption": "none", "clients": [{"id": identity}]}}


def vless_out(address, port, identity):
    return {"tag": "exit", "protocol": "vless", "settings": {"vnext": [
        {"address": address, "port": port, "users": [{"id": identity, "encryption": "none"}]}]}}


def field(tag, data):
    assert len(data) < 128
    return bytes([8 * tag + 2, len(data)]) + data


def geo_fixture():
    # Minimal Xray GeoIPList protobuf: include loopback and shared-address space.
    def cidr(octets, prefix):
        return field(2, field(1, bytes(octets)) + bytes([16, prefix]))
    return field(1, field(1, b"PRIVATE") + cidr((127, 0, 0, 0), 8) + cidr((100, 64, 0, 0), 10))


def write(path, data):
    path.write_text(json.dumps(data))
    path.chmod(0o600)
    return path


@contextlib.contextmanager
def xray(config, listen, env):
    sp.run(["xray", "run", "-test", "-c", config], env=env, check=True, stdout=sp.DEVNULL)
    proc = sp.Popen(["xray", "run", "-c", config], env=env, stdout=sp.DEVNULL)
    try:
        for _ in range(50):
            try:
                with socket.create_connection(listen, timeout=0.1):
                    break
            except OSError:
                if proc.poll() is not None:
                    raise RuntimeError("fixture Xray stopped")
                time.sleep(0.1)
        else:
            raise RuntimeError("fixture Xray did not listen")
        yield
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def main(binary):
    # Refuse to touch the host namespace if the caller forgot unshare.
    interfaces = json.loads(sp.check_output(["ip", "-json", "link", "show"]))
    assert len(interfaces) == 1 and interfaces[0]["ifname"] == "lo" and "UP" not in interfaces[0]["flags"], "use unshare -Urn"
    relay_ip = ".".join(map(str, (100, 64, 0, 12)))
    exit_ip, site_ip, stray_ip, private_ip = "192.0.2.2", "192.0.2.3", "192.0.2.4", "127.0.0.1"
    sp.run(["ip", "link", "set", "lo", "up"], check=True)
    for ip in (relay_ip, exit_ip, site_ip, stray_ip):
        sp.run(["ip", "addr", "add", ip + "/32", "dev", "lo"], check=True)

    hits = []

    class Site(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            peer = self.client_address[0]
            hits.append((self.server.server_address[0], peer))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(peer.encode())

        def log_message(self, *_):
            pass

    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        root = Path(tmp)
        for ip in (site_ip, stray_ip, private_ip):
            server = stack.enter_context(http.server.HTTPServer((ip, 18080), Site))
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            stack.callback(thread.join)
            stack.callback(server.shutdown)

        (root / "geoip.dat").write_bytes(geo_fixture())
        cert, key = root / "cert.pem", root / "key.pem"
        sp.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=exit.example.test", "-addext", "subjectAltName=DNS:exit.example.test",
                "-keyout", key, "-out", cert], check=True, capture_output=True)
        env = dict(os.environ, XRAY_LOCATION_ASSET=tmp, SSL_CERT_FILE=str(cert))
        exit_id, relay_id = str(uuid.uuid4()), str(uuid.uuid4())
        exit_in = vless_in(exit_ip, 19443, exit_id)
        exit_in["streamSettings"] = {"security": "tls", "tlsSettings": {"certificates": [
            {"certificateFile": str(cert), "keyFile": str(key)}]}}
        exit_config = write(root / "exit.json", {"inbounds": [exit_in], "outbounds": [
            {"protocol": "freedom", "sendThrough": exit_ip, "settings": {"finalRules": [
                # Modern Xray otherwise rejects TEST-NET and loopback on a VLESS exit.
                # Make all test origins reachable from this disposable exit: the
                # candidate relay must be what stops off-list/private requests.
                {"action": "allow", "ip": [site_ip, stray_ip, private_ip]}]}}]})
        exit_out = vless_out("exit.example.test", 19443, exit_id)
        # The original dial hostname is also the implicit TLS verification name.
        # Pinning must preserve it even when serverName was not supplied.
        exit_out["streamSettings"] = {"security": "tls", "tlsSettings": {}}
        bundle = write(root / "inputs.json", {"exit": exit_out, "pins": {"exit": exit_ip},
            "inbound": vless_in(relay_ip, 23449, relay_id), "targets": [site_ip, private_ip]})
        relay_config = root / "relay.json"
        sp.run([binary, "render:vps-lane", bundle, relay_config], check=True)
        client_config = write(root / "client.json", {"inbounds": [
            {"listen": private_ip, "port": 11080, "protocol": "socks"}],
            "outbounds": [vless_out(relay_ip, 23449, relay_id)]})

        def request(ip):
            return sp.run(["curl", "--max-time", "3", "--silent", "--show-error", "--fail",
                           "--noproxy", "", "--socks5-hostname", f"{private_ip}:11080",
                           f"http://{ip}:18080"], capture_output=True, text=True)

        with xray(relay_config, (relay_ip, 23449), env), xray(client_config, (private_ip, 11080), env):
            with xray(exit_config, (exit_ip, 19443), env):
                ok = request(site_ip)
                assert ok.returncode == 0 and ok.stdout == exit_ip, ok
                for ip in (stray_ip, private_ip):
                    assert request(ip).returncode != 0, "unauthorized destination was served"
            assert request(site_ip).returncode != 0, "request escaped when exit was down"
        assert hits == [(site_ip, exit_ip)], hits
        print("PASS: site saw the exit source; off-list and private origins saw no requests; exit down failed closed")


if __name__ == "__main__":
    main(sys.argv[1])
