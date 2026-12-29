"""From repo root: python3 scripts/check-restricted-probe.py /path/to/probe-restricted-services"""
import http.server
import json
import os
from pathlib import Path
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
from datetime import datetime


def run(*cmd, **kwargs):
    subprocess.run(cmd, check=True, timeout=40, **kwargs)


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        question = data[12:data.index(b"\0", 12) + 5]
        header = data[:2] + bytes.fromhex("8180 0001 0001 0000 0000")
        answer = bytes.fromhex("c00c 0001 0001 00000001 0004 7f000001")
        sock.sendto(header + question + answer, self.client_address)


class Target(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"domain:fixture.test\nfull:FIXTURE.TEST\n# skip\nregexp:no\n"
        self.send_response(200 if self.path == "/feed" else 403)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_CONNECT(self):
        self.send_error(502)

    def log_message(self, *args):
        pass


def check(tmp, dns, target, proxy):
    cert, key = tmp / "cert.pem", tmp / "key.pem"
    run("openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
        "-subj", "/CN=fixture.test", "-addext", "subjectAltName=DNS:fixture.test",
        "-keyout", key, "-out", cert, stderr=subprocess.DEVNULL)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    target.socket = context.wrap_socket(target.socket, server_side=True)
    for server in (dns, target, proxy):
        threading.Thread(target=server.serve_forever, daemon=True).start()

    catalog = json.loads(Path("vpn-testing/restricted-services.json").read_text())
    url = f"https://fixture.test:{target.server_port}"
    catalog.update(lanEdgeIp="127.0.0.1", lanDnsServer="127.0.0.1",
                   services=[dict(catalog["services"][0], domains=["fixture.test"], probeUrl=url)],
                   lanProxies=[dict(id="proxy", label="Proxy", url=f"http://127.0.0.1:{proxy.server_port}")])
    source = catalog["sources"][0]
    source["feeds"] = [dict(source["feeds"][0], url=url + "/feed")]
    infra = json.loads(Path("config/infrastructure.example.json").read_text())
    for entry in infra["vpsRegistry"]:
        entry["publicIp"] = "127.0.0.1"
    for name, obj in (("infra", infra), ("catalog", catalog)):
        (tmp / name).write_text(json.dumps(obj))
        (tmp / name).chmod(0o600)
    env = dict(os.environ, VPN_PANEL_INFRA_CONFIG=str(tmp / "infra"),
               VPN_PANEL_RESTRICTED_SERVICES_CATALOG=str(tmp / "catalog"),
               CURL_CA_BUNDLE=str(cert), NODE_EXTRA_CA_CERTS=str(cert), NO_PROXY="*")
    for flags in (["--no-probe", "--no-external"], ["--attempts=2"]):
        out = tmp / "status.json"
        out.write_text("stale")
        run(sys.argv[1], *flags, "--output", out, env=env)
        doc = json.loads(out.read_text())
        assert out.stat().st_mode & 0o777 == 0o640
        run("node_modules/.bin/tsx", "-e",
            "import {validateRestrictedServicesStatus} from './src/restricted-services.ts';"
            "validateRestrictedServicesStatus(JSON.parse(require('fs').readFileSync(process.argv[1], 'utf8')))",
            out, env=env)
    row = doc["rows"][0]
    assert row["externalFeeds"] == [source["feeds"][0]["id"]]
    assert row["lanes"]["direct_ru"]["successes"] == 2
    assert row["lanes"]["proxy"]["stability"] == "down"
    consumer = row["lanes"]["lan_consumer"]
    assert consumer["httpCode"] == 403 and consumer["stability"] == "down"
    assert consumer["evidence"][0]["dnsAnswers"] == ["127.0.0.1"]
    for lane in row["lanes"].values():
        first, second = [datetime.fromisoformat(x["startedAt"].replace("Z", "+00:00")) for x in lane["evidence"]]
        assert (second - first).total_seconds() >= .749
    print("Skipped and active evidence passed")


if __name__ == "__main__":
    # Require fresh network and mount namespaces before touching loopback or hosts.
    namespaces = [os.readlink("/proc/self/ns/" + ns) for ns in ("net", "mnt")]
    if len(sys.argv) == 2:
        os.execvp("unshare", ["unshare", "-Urnm", sys.executable, *sys.argv, *namespaces])
    if len(sys.argv) != 4 or any(old == new for old, new in zip(sys.argv[2:], namespaces)):
        raise SystemExit(__doc__)
    os.umask(0o027)
    run("ip", "link", "set", "lo", "up")
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        (tmp / "hosts").write_text("127.0.0.1 localhost fixture.test\n")
        run("mount", "--bind", tmp / "hosts", "/etc/hosts")
        with socketserver.UDPServer(("127.0.0.1", 53), DNS) as dns, \
                http.server.ThreadingHTTPServer(("127.0.0.1", 0), Target) as target, \
                http.server.ThreadingHTTPServer(("127.0.0.1", 0), Target) as proxy:
            check(tmp, dns, target, proxy)
