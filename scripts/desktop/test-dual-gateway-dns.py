#!/usr/bin/env python3
"""Exercise two Go gateway DNS processes through real dnsmasq, on loopback only."""

import argparse
from contextlib import ExitStack
import itertools
import json
import os
from pathlib import Path
import runpy
import socketserver
import subprocess
import tempfile
import threading
import time

DNS = runpy.run_path(str(Path(__file__).with_name("test-go-dns-transport.py")))
IP = "127.0.0.1"
SELECTED = "selected.example"
DIRECT = "direct.example"
SYNTHETIC = "203.0.113.1"
DIRECT_ANSWER = "192.0.2.77"


class FixtureUpstream(socketserver.BaseRequestHandler):
    def handle(self):
        packet, listener = self.request
        # Forwarders may add an EDNS OPT record. Echo only the complete
        # question; dns_answer() deliberately emits no additional records.
        offset = 12
        while offset < len(packet) and 0 < packet[offset] <= 63:
            offset += 1 + packet[offset]
        if offset + 5 > len(packet) or packet[offset] != 0:
            return
        question = packet[:offset + 5]
        self.server.requests.append(question[12:].lower())
        listener.sendto(DNS["dns_answer"](question, DIRECT_ANSWER), self.client_address)


def stop(process):
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(3)


def run(directory, smartdns, dnsmasq, omit_second=False, smartedge=None):
    transaction = itertools.count(1000)
    ports = set()

    def port():
        while (value := DNS["unique_loopback_port"]()) in ports:
            pass
        ports.add(value)
        return value

    def start(args, output, env=None):
        with output.open("ab") as log:
            child = subprocess.Popen(args, cwd=directory, env=env, stdout=log, stderr=subprocess.STDOUT)
        cleanup.callback(stop, child)
        return child

    def inquire(target, name, want, child, tcp=False):
        query = DNS["dns_question"](name, next(transaction))
        last = None
        until = time.monotonic() + 4
        while time.monotonic() < until and child.poll() is None:
            try:
                reply = DNS["decode_response"](query, DNS["ask"](target, query, tcp=tcp))
            except (OSError, AssertionError, ValueError) as err:
                last = err
                time.sleep(0.05)
                continue
            if reply != want:
                raise RuntimeError(f"{name}: answered {reply!r}; expected {want!r}")
            return reply
        raise RuntimeError(f"{name}: no valid response from port {target}: {last!r}")

    with ExitStack() as cleanup:
        gateways = []
        for i in range(2):
            work = directory / f"gateway{i}"
            work.mkdir()
            udp = socketserver.UDPServer((IP, 0), FixtureUpstream)
            udp.requests = []
            thread = threading.Thread(target=udp.serve_forever, daemon=True)
            thread.start()
            cleanup.callback(thread.join)
            cleanup.callback(udp.server_close)
            cleanup.callback(udp.shutdown)
            listen = port()
            cfg = work / "config.json"
            cfg.write_text(json.dumps({
                "defaultClientId": "fixture",
                "clients": {"fixture": {"enabled": True}},
                "udpListen": {"host": IP, "port": listen, "profile": "local"},
                "dohListen": {"host": IP, "port": port(), "profile": "local"},
                "edgeProfiles": {"local": {"enabled": True, "ipv4": SYNTHETIC, "ttl": 1}},
                "rules": [{"text": SELECTED, "match": "suffix", "through": ["vpn2"], "conditions": ["internalDns"]}],
                "directDns": {"host": IP, "port": udp.server_address[1], "timeoutMs": 500},
            }))
            env = os.environ | {"SMART_DNS_CONFIG": str(cfg), "SMARTDNS_STATE_DIR": str(work),
                                "SMARTDNS_CACHE_FILE": str(work / "cache.json")}
            gateways.append((listen, env, work, udp))

        def gateway(i):
            listen, env, work, _ = gateways[i]
            child = start([smartdns], work / "process.log", env)
            inquire(listen, f"startup{i}.{SELECTED}", SYNTHETIC, child)
            return child

        edges = []
        if smartedge is not None:
            tls = runpy.run_path(str(Path(__file__).with_name("gateway-tls-fixture.py")))
            origin_port, trust = tls["origin"](directory, cleanup)
            for i in range(2):
                edge_port = port()
                proxy = tls["proxy"](origin_port, cleanup)
                edges.append((edge_port, proxy))

        def edge(i):
            if not edges:
                return None
            edge_port, proxy = edges[i]
            child = start([smartedge], directory / f"edge{i}.log", os.environ | {
                "LISTEN_HOST": IP, "LISTEN_PORT": str(edge_port), "PROXY_HOST": IP,
                "PROXY_PORT": str(proxy.server_address[1]), "PROXY_UPSTREAMS": "",
                "CONNECT_PORT": "443", "UPSTREAM_LIVENESS_ENABLED": "false",
            })
            probe = f"edge-ready{i}.{SELECTED}"
            deadline = time.monotonic() + 4
            while child.poll() is None and time.monotonic() < deadline:
                try:
                    tls["assert_https"](edge_port, probe, trust)
                    return child
                except ConnectionRefusedError:
                    time.sleep(0.05)
            raise RuntimeError(f"real Smart Edge {i} did not start")

        children = [gateway(i) for i in range(2)]
        edge_children = [edge(i) for i in range(2)]
        relay_port = port()
        servers = gateways[:1] if omit_second else gateways
        relay = start([
            dnsmasq, "--keep-in-foreground", "--conf-file=/dev/null", "--no-resolv", "--no-poll",
            "--no-hosts", "--bind-interfaces", "--listen-address=" + IP, f"--port={relay_port}",
            "--cache-size=0", "--all-servers",
            *(f"--server={IP}#{listen}" for listen, *_ in servers),
        ], directory / "dnsmasq.log")

        def verify(phase, survivor=None):
            for tcp in (False, True):
                proto = "tcp" if tcp else "udp"
                direct_name = f"{phase}-{proto}.{DIRECT}"
                inquire(relay_port, f"{phase}-{proto}.{SELECTED}", SYNTHETIC, relay, tcp=tcp)
                inquire(relay_port, direct_name, DIRECT_ANSWER, relay, tcp=tcp)
                if survivor is not None:
                    _, _, _, upstream = gateways[survivor]
                    question = DNS["dns_question"](direct_name, 0)[12:]
                    if question not in upstream.requests:
                        raise RuntimeError(f"surviving gateway {survivor} did not query its own fixture upstream")
            print(f"{phase}: selected and direct DNS OK (UDP and TCP)", flush=True)

            if edges:
                # Model NAT with a loopback port map only. DNS, SNI extraction,
                # CONNECT, certificate verification and HTTPS use real processes.
                lane = 0 if survivor is None else survivor
                name = f"{phase}-https.{SELECTED}"
                result = inquire(relay_port, name, SYNTHETIC, relay)
                edge_port, fixture_proxy = edges[lane]
                mapped_port = {SYNTHETIC: edge_port}[result]
                tls["assert_https"](mapped_port, name, trust)
                if name not in fixture_proxy.requests:
                    raise RuntimeError(f"{name}: surviving edge did not forward original TLS SNI")
                print(f"{phase}: fresh certificate-verified HTTPS via Smart Edge {lane}", flush=True)

        try:
            verify("both-up")
            stop(children[0])
            if edge_children[0] is not None:
                stop(edge_children[0])
            verify("first-down", survivor=1)
            children[0], edge_children[0] = gateway(0), edge(0)
            stop(children[1])
            if edge_children[1] is not None:
                stop(edge_children[1])
            verify("second-down", survivor=0)
        except BaseException:
            for log in sorted(directory.rglob("*.log")):
                print(log.relative_to(directory), log.read_text(errors="replace")[-2000:])
            raise


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--smartdns", type=Path, required=True)
    args.add_argument("--dnsmasq", type=Path, required=True)
    args.add_argument("--smartedge", type=Path, help="optionally include a real Go Smart Edge TLS process per resolver")
    cli = args.parse_args()
    with tempfile.TemporaryDirectory(prefix="bez-gateway-dns-") as temp:
        run(Path(temp), cli.smartdns.resolve(strict=True), cli.dnsmasq.resolve(strict=True),
            smartedge=cli.smartedge.resolve(strict=True) if cli.smartedge else None)
