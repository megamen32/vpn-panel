"""Disposable fixture. Run inside a fresh network namespace, not on host networking."""
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
import json
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rrset

SYNTH = '203.0.113.1'
DIRECT = ('127.0.0.2', 15354)
TUNNEL_DNS = ('127.0.0.3', 15355)
RELAY = ('127.0.0.1', 15443)
TARGET = ('127.0.0.3', 18080)
CLIENT_DNS = 15353
IDENTITY = '12345678-1234-4234-8234-123456789abc'

def endpoint(addr):
    return {'address': addr[0], 'port': addr[1]}

def door(tag, listen, port, target, network):
    return dict(tag=tag, listen=listen, port=port, protocol='dokodemo-door',
                settings={**endpoint(target), 'network': network})

def route(field, tag, outbound):
    return {'type': 'field', field: [tag], 'outboundTag': outbound}

def rule(action, name=None, **kw):
    return {'action': action, **({'domain': ['full:' + name]} if name else {}), **kw}

def configs():
    dns_rules = [rule('return', 'blocked.test', rCode=3),
                 rule('hijack', 'selected.test', qType='1'),
                 rule('return', 'selected.test'),
                 rule('hijack', 'tunnel.test', qType='1'),
                 rule('return', 'tunnel.test', rCode=2),
                 rule('direct')]
    relay = dict(
        inbounds=[
            dict(tag='peer', listen=RELAY[0], port=RELAY[1], protocol='vless',
                 settings={'clients': [{'id': IDENTITY}], 'decryption': 'none'}),
        ],
        outbounds=[dict(protocol='freedom', tag='peer-egress', sendThrough='127.0.0.4',
                        settings={'firewall': [{'action': 'allow', 'network': 'tcp',
                                                'ip': ['127.0.0.3'],
                                                'port': '15355,18080'}]})],
    )
    client = dict(
        dns=dict(
            hosts={'full:selected.test': SYNTH},
            disableCache=True, disableFallbackIfMatch=True,
            # The direct fallback deliberately accepts all A names if reached.
            servers=[
                {'address': f'tcp://{TUNNEL_DNS[0]}:{TUNNEL_DNS[1]}',
                 'tag': 'tunnel-dns', 'domains': ['full:tunnel.test'], 'timeoutMs': 700},
                {'address': f'tcp+local://{DIRECT[0]}:{DIRECT[1]}', 'tag': 'direct-dns'},
            ],
        ),
        inbounds=[
            door('client-dns', '127.0.0.1', CLIENT_DNS, DIRECT, 'tcp,udp'),
            door('synthetic-edge', SYNTH, 18443, TARGET, 'tcp'),
        ],
        outbounds=[
            dict(protocol='freedom', tag='direct'),
            dict(protocol='vless', tag='tunnel',
                 settings={**endpoint(RELAY), 'id': IDENTITY, 'encryption': 'none'}),
            dict(protocol='dns', tag='dns', settings={'rules': dns_rules}),
        ],
        routing={'rules': [
            route('inboundTag', 'client-dns', 'dns'),
            route('inboundTag', 'tunnel-dns', 'tunnel'),
            route('inboundTag', 'synthetic-edge', 'tunnel'),
        ]},
    )
    return {'peer': relay, 'client': client}

def reply(counters, lane, transport, wire):
    query = dns.message.from_wire(wire)
    q = query.question[0]
    counters[lane, transport, q.name.to_text(), q.rdtype] += 1
    answer = dns.message.make_response(query)
    if q.rdtype == 1:
        address = '192.0.2.10' if lane == 'direct' else '198.51.100.20'
        answer.answer.append(dns.rrset.from_text(q.name, 60, 'IN', 'A', address))
    return answer.to_wire()

def start_server(stack, ctor, addr, handler):
    server = stack.enter_context(ctor(addr, handler))
    threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .05}, daemon=True).start()
    stack.callback(server.shutdown)

def start_xray(stack, temp, label, config):
    path = temp / (label + '.json')
    path.write_text(json.dumps({**config, 'log': {'loglevel': 'warning'}}))
    command = [sys.argv[1], 'run', '-config', str(path)]
    subprocess.run([*command, '-test'], check=True, stdout=subprocess.DEVNULL)
    proc = stack.enter_context(subprocess.Popen(command))
    stack.callback(lambda: stop(proc))
    port = RELAY[1] if label == 'peer' else CLIENT_DNS
    for _ in range(50):
        if proc.poll() is not None:
            raise RuntimeError(f'{label} exited: {proc.returncode}')
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=.1):
                return proc
        except ConnectionRefusedError:
            time.sleep(.02)
    raise RuntimeError(f'{label} not ready')

def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=3)

def probe(net, name, qtype):
    query = dns.message.make_query(name, qtype)
    fn = dns.query.udp if net == 'udp' else dns.query.tcp
    try:
        answer = fn(query, '127.0.0.1', port=CLIENT_DNS, timeout=1.5)
        return dns.rcode.to_text(answer.rcode()), tuple(
            r.to_text() for rr in answer.answer for r in rr)
    except (dns.exception.Timeout, EOFError, ConnectionResetError):
        return 'NO_RESPONSE', ()

def edge(address):
    try:
        with socket.create_connection((address, 18443), timeout=1) as conn:
            conn.sendall(b'selected.test')
            return conn.recv(64)
    except (TimeoutError, ConnectionResetError):
        return b''

def check(counters, target_hits, peer):
    for up in (True, False):
        if not up:
            stop(peer)
        for net in ('udp', 'tcp'):
            cases = (
                ('ordinary.test', 'A', ('NOERROR', ('192.0.2.10',)), {'direct': 1}),
                ('selected.test', 'A', ('NOERROR', (SYNTH,)), {}),
                *[('selected.test', q, ('NOERROR', ()), {}) for q in ('AAAA', 'TYPE64', 'TYPE65')],
                ('blocked.test', 'A', ('NXDOMAIN', ()), {}),
                ('blocked.test', 'TYPE65', ('NXDOMAIN', ()), {}),
                ('tunnel.test', 'A', ('NOERROR', ('198.51.100.20',)) if up else ('SERVFAIL', ()),
                 {'tunnel': 1} if up else {}),
            )
            for name, qtype, expected_response, expected_hits in cases:
                before = counters.copy()
                response = probe(net, name, qtype)
                hits = {f'{lane}/{transport}': n for (lane, transport, _, _), n in
                        (counters - before).items()}
                expected_full = {f'{lane}/{net if lane == "direct" else "tcp"}': n
                                 for lane, n in expected_hits.items()}
                print('up' if up else 'down', net, name, qtype, response, hits, flush=True)
                assert (response, hits) == (expected_response, expected_full)
                if name == 'selected.test' and qtype == 'A':
                    before_hits = target_hits['selected.test']
                    receipt = edge(response[1][0])
                    delta = target_hits['selected.test'] - before_hits
                    print('edge', receipt, 'target hit delta:', delta, flush=True)
                    assert (receipt, delta) == ((b'peer-target', 1) if up else (b'', 0))

def main():
    if {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise SystemExit('Run only in the documented loopback-only network namespace')
    counters, target_hits = Counter(), Counter()
    class UDP(socketserver.BaseRequestHandler):
        def handle(self):
            wire, sock = self.request
            sock.sendto(reply(counters, 'direct', 'udp', wire), self.client_address)
    def tcp_dns(lane):
        class TCP(socketserver.StreamRequestHandler):
            def handle(self):
                size = self.rfile.read(2)
                if not size:
                    return
                wire = reply(counters, lane, 'tcp', self.rfile.read(int.from_bytes(size, 'big')))
                self.wfile.write(len(wire).to_bytes(2, 'big') + wire)
        return TCP
    class Edge(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(1)
            token = self.request.recv(64)
            if token == b'selected.test':
                target_hits[token.decode('ascii')] += 1
                if self.client_address[0] == '127.0.0.4':
                    self.request.sendall(b'peer-target')
    with ExitStack() as stack:
        temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        start_server(stack, socketserver.UDPServer, DIRECT, UDP)
        start_server(stack, socketserver.TCPServer, DIRECT, tcp_dns('direct'))
        start_server(stack, socketserver.TCPServer, TUNNEL_DNS, tcp_dns('tunnel'))
        start_server(stack, socketserver.TCPServer, TARGET, Edge)
        cfg = configs()
        peer = start_xray(stack, temp, 'peer', cfg['peer'])
        start_xray(stack, temp, 'client', cfg['client'])
        check(counters, target_hits, peer)

if __name__ == '__main__':
    main()
