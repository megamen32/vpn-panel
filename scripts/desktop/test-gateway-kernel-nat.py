#!/usr/bin/env python3
"""Kernel DNAT/SNAT fixture for the shared LAN HTTPS alias (no host networking)."""
import argparse
from contextlib import ExitStack
import json
import os
import select
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time

ALIAS = "203.0.113.1"
ROUTER = "10.77.0.10"
CLIENT = "192.168.2.77"
LAN = "10.77.0.0/24"
EDGES = (("10.77.0.12", 443), ("10.77.0.40", 2443))
HOST = "selected.example"
PYTHON = sys.executable


def validate_source(source, failover):
    clauses = {
        f'public_edge_ip="${{5:-{ALIAS}}}"',
        "firewall.$public_dnat_section.family=ipv4",
        "firewall.$public_dnat_section.proto=tcp",
        "firewall.$public_dnat_section.src=lan",
        "firewall.$public_dnat_section.dest=lan",
        "firewall.$public_dnat_section.src_dip=$public_edge_ip",
        "firewall.$public_dnat_section.src_dport=443",
        "firewall.$public_dnat_section.target=DNAT",
        "firewall.$public_dnat_section.reflection=0",
        "firewall.$snat_section.src_ip=$lan_cidr",
        "firewall.$snat_section.dest_port=443",
        "firewall.$snat_section.src_dip=$router_ip",
        "firewall.$snat_section.target=SNAT",
    }
    missing = sorted(clause for clause in clauses if clause not in source)
    for ip, port in EDGES:
        if f"selected_ip={ip};" not in failover or f"edge_port={port};" not in failover:
            missing.append(f"candidate {ip}:{port}")
    if missing:
        raise ValueError(f"source NAT contract changed, audit fixture translation: {missing}")


def run(*args, **kwargs):
    return sp.run(args, check=True, timeout=8, text=True, **kwargs)


def stop(p):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(2)
        except sp.TimeoutExpired:
            p.kill()
            p.wait(2)


def namespace(cleanup, router_ns):
    process = sp.Popen(["unshare", "--net", "sleep", "55"])
    cleanup.callback(stop, process)
    ref = Path(f"/proc/{process.pid}/ns/net")
    deadline = time.monotonic() + 2
    while process.poll() is None and time.monotonic() < deadline:
        namespace_id = os.readlink(ref)
        if namespace_id != router_ns:
            return process.pid, ("nsenter", f"--net={ref}", "--")
        time.sleep(0.02)
    raise RuntimeError("child network namespace did not isolate")


ORIGIN = """
import http.server,ssl,sys
ip,port,cert,key,label=sys.argv[1:]
class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body=(label+" "+self.client_address[0]).encode()
        self.send_response(200)
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self,*_): pass
server=http.server.HTTPServer((ip,int(port)),Origin)
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert,key)
server.socket=ctx.wrap_socket(server.socket,server_side=True)
print("ready",flush=True)
server.serve_forever()
"""

CLIENT_PROBE = """
import http.client,socket,ssl,sys
ip,hostname,cert=sys.argv[1:]
with socket.create_connection((ip,443), timeout=1.5) as conn:
    with ssl.create_default_context(cafile=cert).wrap_socket(conn,server_hostname=hostname) as tls:
        tls.sendall(f"GET /fresh HTTP/1.1\\r\\nHost: {hostname}\\r\\nConnection: close\\r\\n\\r\\n".encode())
        with http.client.HTTPResponse(tls) as response:
            response.begin()
            if response.status != 200: raise SystemExit(4)
            print(response.read().decode())
"""


def isolated(outside):
    own = os.readlink("/proc/self/ns/net")
    links = json.loads(run("ip", "-j", "link", "show", capture_output=True).stdout)
    if own == outside or [link["ifname"] for link in links] != ["lo"]:
        raise RuntimeError("refusing any NAT operation outside a fresh network namespace")
    with ExitStack() as cleanup, tempfile.TemporaryDirectory(prefix="bez-kernel-nat-") as directory:
        cert, key = str(Path(directory) / "cert.pem"), str(Path(directory) / "key.pem")
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=fixture-only", "-addext", f"subjectAltName=DNS:{HOST}",
            "-out", cert, "-keyout", key, capture_output=True)
        client_pid, client = namespace(cleanup, own)
        edge_pid, edge = namespace(cleanup, own)
        run("ip", "link", "add", "br-test", "type", "bridge")
        run("ip", "addr", "add", ROUTER + "/24", "dev", "br-test")
        run("ip", "link", "set", "br-test", "up")
        for ifname, pid, ns in (("cl", client_pid, client), ("ed", edge_pid, edge)):
            run("ip", "link", "add", ifname + "-router", "type", "veth", "peer", "name", ifname)
            run("ip", "link", "set", ifname + "-router", "master", "br-test")
            run("ip", "link", "set", ifname + "-router", "up")
            run("ip", "link", "set", ifname, "netns", str(pid))
            run(*ns, "ip", "link", "set", ifname, "up")
            run(*ns, "ip", "link", "set", "lo", "up")
        run(*client, "ip", "addr", "add", CLIENT + "/24", "dev", "cl")
        run(*client, "ip", "route", "add", ALIAS + "/32", "via", ROUTER)
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
        children = []
        for label, (ip, port) in zip(("primary", "backup"), EDGES):
            run(*edge, "ip", "addr", "add", ip + "/24", "dev", "ed")
            child = sp.Popen([*edge, PYTHON, "-c", ORIGIN, ip, str(port), cert, key, label],
                             stdout=sp.PIPE, text=True)
            cleanup.callback(stop, child)
            if not select.select([child.stdout], [], [], 4)[0] or child.stdout.readline().strip() != "ready":
                raise RuntimeError(f"{label} fixture TLS origin failed to start")
            children.append(child)

        def rules(candidate=None):
            # One atomic transaction changes the modeled product redirect pair.
            initial = candidate is None
            ip, port = candidate or EDGES[0]
            setup = """add table ip bez_fixture
add chain ip bez_fixture lan_dnat { type nat hook prerouting priority dstnat; policy accept; }
add chain ip bez_fixture lan_return { type nat hook postrouting priority srcnat; policy accept; }
""" if initial else """flush chain ip bez_fixture lan_dnat
flush chain ip bez_fixture lan_return
"""
            run("nft", "-f", "-", input=setup + f"""
add rule ip bez_fixture lan_dnat iifname "br-test" ip daddr {ALIAS} tcp dport 443 dnat to {ip}:{port}
add rule ip bez_fixture lan_return oifname "br-test" ip saddr {LAN} ip daddr {ip} tcp dport {port} snat to {ROUTER}
""")

        # This memo is the current common A from the checked source contract.
        # Neither the negative nor the retry performs a DNS lookup.
        cached = ALIAS
        def probe():
            return run(*client, PYTHON, "-c", CLIENT_PROBE, cached, HOST, cert,
                       capture_output=True).stdout.strip()

        rules()
        assert probe() == f"primary {ROUTER}"
        stop(children[0])
        try:
            probe()
        except sp.CalledProcessError:
            print("RED stopped primary with old nft mapping: same cached A cannot open HTTPS")
        else:
            raise RuntimeError("stopped primary unexpectedly returned HTTPS")
        rules(EDGES[1])
        assert probe() == f"backup {ROUTER}"
        print("GREEN fresh client TLS with unchanged cached A after kernel DNAT/SNAT switched")


def main():
    if not __debug__:
        raise RuntimeError("run without Python -O")
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--check-source", action="store_true")
    args.add_argument("--isolated-from", help=argparse.SUPPRESS)
    options = args.parse_args()
    root = Path(__file__).resolve().parents[2] / "deploy/router/transparent-smart-edge"
    source, failover = (root / "apply.sh").read_text(), (root / "failover.sh").read_text()
    validate_source(source, failover)
    if options.check_source:
        try:
            validate_source(source.replace("firewall.$public_dnat_section.src_dport=443", "changed"), failover)
        except ValueError:
            print("RED drifted TCP/443 source rejected; GREEN current source matches fixture")
        else:
            raise RuntimeError("source drift was not detected")
        return
    if options.isolated_from:
        isolated(options.isolated_from)
        return
    outside = os.readlink("/proc/self/ns/net")
    flags = [] if os.geteuid() == 0 else ["--user", "--map-root-user"]
    os.execvp("unshare", ["unshare", *flags, "--net", PYTHON, __file__, "--isolated-from", outside])


if __name__ == "__main__":
    main()
