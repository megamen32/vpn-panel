import json, socket, ssl, subprocess, tempfile, threading, time
from pathlib import Path
import dns.message, dns.query, dns.rrset
from profiles import profiles

host = '127.0.0.1'
selected = 'www.selected.test'

def resolver(sock):
    while True:
        data, peer = sock.recvfrom(4096)
        req = dns.message.from_wire(data)
        reply = dns.message.make_response(req)
        reply.answer.append(dns.rrset.from_text(req.question[0].name, 30, 'IN', 'A', '192.0.2.9'))
        sock.sendto(reply.to_wire(), peer)

def connect(port):
    return socket.create_connection((host, port), 2)

def exercise(capture):
    for _ in range(100):
        try:
            connect(11080).close()
            break
        except OSError:
            time.sleep(.02)
    for query in (dns.query.udp, dns.query.tcp):
        for name, kind, expected in [('selected.test','A',host),(selected,'A',host),
                                     ('unselected.test','A','192.0.2.9'),(selected,'AAAA',None),
                                     (selected,'HTTPS',None),(selected,'SVCB',None)]:
            r = query(dns.message.make_query(name, kind), host, port=10530, timeout=2)
            assert r.rcode() == 0 and ([a.to_text() for rr in r.answer for a in rr] == ([expected] if expected else [])), r
    with connect(11080) as client:
        client.sendall(b'\x05\x01\x00')
        assert client.recv(2) == b'\x05\x00'
        client.sendall(b'\x05\x01\x00\x01'+socket.inet_aton(host)+(19000).to_bytes(2,'big'))
        with capture.accept()[0] as peer:
            peer.sendall(b'ok')
            assert client.recv(10)[1] == 0 and client.recv(2) == b'ok'
    out = ssl.MemoryBIO()
    tls = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), out, server_hostname=selected)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    hello = out.read()
    with connect(14443) as client:
        client.sendall(hello)
        with capture.accept()[0] as peer:
            peer.settimeout(2)
            f = peer.makefile('rb')
            assert f.read(1) == b'\x05'
            f.read(f.read(1)[0])
            peer.sendall(b'\x05\x00')
            assert f.read(4) == b'\x05\x01\x00\x03'
            assert f.read(f.read(1)[0]) == selected.encode() and f.read(2) == b'\x01\xbb'
            peer.sendall(b'\x05\x00\x00\x01'+bytes(6))
            assert f.read(len(hello)) == hello

with tempfile.TemporaryDirectory() as tmp, socket.socket(type=socket.SOCK_DGRAM) as udp, socket.create_server((host,19000)) as capture:
    udp.bind((host,15353))
    threading.Thread(target=resolver,args=(udp,),daemon=True).start()
    capture.settimeout(2)
    for engine, config in profiles(json.loads(Path('example.json').read_text())).items():
        x = engine == 'xray'
        path = Path(tmp)/'config.json'
        path.write_text(json.dumps(config))
        subprocess.run([engine,'run','-test','-c',path] if x else [engine,'check','-c',path],check=True)
        config['outbounds'][0] = dict(tag='via',protocol='socks',settings=dict(address=host,port=19000)) if x else dict(tag='via',type='socks',server=host,server_port=19000)
        path.write_text(json.dumps(config))
        p = subprocess.Popen([engine,'run','-c',path])
        try:
            exercise(capture)
            assert p.poll() is None
            print(engine,'DNS UDP/TCP, direct SOCKS, selected TLS SNI OK',flush=True)
        finally:
            p.terminate()
            p.wait(3)
