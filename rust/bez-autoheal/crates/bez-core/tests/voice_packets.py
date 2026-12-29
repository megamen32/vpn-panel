"""Both outbound tags terminate on loopback; no public packet can leave."""
import json
import socket
import struct
import os
import subprocess
import sys
import time

import socks

current, other, raw = sys.argv[1:]
config = json.loads(raw)
local = '127.0.0.1'
tcp, udp = socket.SOCK_STREAM, socket.SOCK_DGRAM
receivers = {}
config['outbounds'] = []
for tag in ('direct', 'sticky'):
    listener = socket.socket()
    listener.bind((local, 0))
    listener.listen()
    datagrams = socket.socket(type=udp)
    datagrams.bind(listener.getsockname())
    receivers[tag, tcp] = listener
    receivers[tag, udp] = datagrams
    config['outbounds'].append(dict(tag=tag, protocol='freedom', settings={
        'redirect': f'{local}:{listener.getsockname()[1]}'}))

with socket.socket() as reservation:
    reservation.bind((local, 0))
    proxy = reservation.getsockname()
config['inbounds'][0]['port'] = proxy[1]
config['log'] = {'loglevel':'warning'}
engine = subprocess.Popen(['xray', 'run', '-config', 'stdin:'], stdin=subprocess.PIPE)
try:
    engine.stdin.write(json.dumps(config).encode())
    engine.stdin.close()
    for _ in range(100):
        assert engine.poll() is None
        try:
            socket.create_connection(proxy, timeout=.1).close()
            break
        except OSError:
            time.sleep(.02)
    for kind, port in [(udp, 3478), (tcp, 443)]:
        for address, target, tag in [(current, port, 'sticky'), (other, port, 'direct'),
                                    (current, 443 if kind == udp else 3478, 'direct')]:
            sink = receivers[tag, kind]
            sink.settimeout(3)
            with socks.socksocket(type=kind) as client:
                client.set_proxy(socks.SOCKS5, *proxy, rdns=False)
                client.settimeout(3)
                # STUN Binding with a fresh transaction ID, RFC 4571 framing for ICE-TCP.
                tid = os.urandom(12)
                request = struct.pack('!HHI', 1, 0, 0x2112A442) + tid
                response = struct.pack('!HHI', 0x101, 12, 0x2112A442) + tid
                mapped = struct.pack('!HHBBHI', 0x20, 8, 0, 1, 1234 ^ 0x2112, 0x7f000001 ^ 0x2112A442)
                response += mapped
                if kind == udp:
                    client.sendto(request, (address, target))
                    packet, source = sink.recvfrom(128)
                    assert packet == request
                    sink.sendto(response, source)
                    assert client.recvfrom(128)[0] == response
                else:
                    client.connect((address, target))
                    message = struct.pack('!H', len(request)) + request
                    client.sendall(message)
                    with sink.accept()[0] as conn:
                        conn.settimeout(3)
                        assert conn.recv(len(message), socket.MSG_WAITALL) == message
                        reply = struct.pack('!H', len(response)) + response
                        conn.sendall(reply)
                        assert client.recv(len(reply), socket.MSG_WAITALL) == reply
finally:
    engine.terminate()
    engine.wait(timeout=5)
