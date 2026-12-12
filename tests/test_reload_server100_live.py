"""Live loopback HAProxy master-worker reload; no production sockets touched."""
import importlib.util
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest

spec = importlib.util.spec_from_file_location("reload_ingress", Path(__file__).resolve().parents[1] / "scripts/reload-server100-public-ingress.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

STREAM = rb"""map $ssl_preread_server_name $s100_direct443_upstream {
    default 127.0.0.1:8444;
    search.example.com 10.77.0.11:14445;
    dns.example.com 10.77.0.11:14445;
    ~*^[a-z0-9-]+\.dns\.example\.com$ 10.77.0.11:14445;
    dmo.example.com 127.0.0.1:18449;
}
server {
    listen 10.77.0.11:443;
    ssl_preread on;
    proxy_protocol on;
    proxy_pass $s100_direct443_upstream;
    proxy_connect_timeout 5s;
    proxy_timeout 720s;
}
"""

def exact(sock, length):
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise EOFError()
        data += chunk
    return data


def listen():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    return sock


def free_port():
    with listen() as sock:
        return sock.getsockname()[1]


def children(pid):
    return set(Path(f"/proc/{pid}/task/{pid}/children").read_text().split())


@unittest.skipUnless(shutil.which("haproxy") and shutil.which("openssl"), "requires HAProxy and OpenSSL")
class RealReload(unittest.TestCase):
    def test_reload_preserves_live_stream_and_exact_routes(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            names = ["ordinary.example.com", "search.example.com", "dmo.example.com",
                     "a.dns.example.com", "a.b.dns.example.com"]
            cert, key = root / "cert.pem", root / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=ordinary.example.com", "-addext",
                            "subjectAltName=" + ",".join("DNS:" + n for n in names),
                            "-keyout", str(key), "-out", str(cert)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            serverctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            serverctx.load_cert_chain(cert, key)
            clientctx = ssl.create_default_context(cafile=str(cert))

            def connection(sock, label):
                try:
                    sock.settimeout(4)
                    head = exact(sock, 16)
                    assert head[:12] == b"\r\n\r\n\0\r\nQUIT\n"
                    assert head[12:14] == b"\x21\x11"
                    data = exact(sock, int.from_bytes(head[14:16], "big"))
                    source = socket.inet_ntoa(data[:4])
                    with serverctx.wrap_socket(sock, server_side=True) as tls:
                        while True:
                            chunk = tls.recv(4)
                            if not chunk:
                                break
                            assert chunk == b"PING"
                            tls.sendall((label + " " + source + "\n").encode())
                except (OSError, EOFError):
                    pass
                finally:
                    sock.close()

            def serve(sock, label):
                while True:
                    try:
                        child, _ = sock.accept()
                    except OSError:
                        return
                    threading.Thread(target=connection, args=(child, label), daemon=True).start()

            origins = [listen() for _ in range(3)]
            self.addCleanup(lambda: [s.close() for s in origins])
            for sock, label in zip(origins, ["default", "special", "dmo"]):
                threading.Thread(target=serve, args=(sock, label), daemon=True).start()
            raw, lane = free_port(), free_port()
            cfg = root / "haproxy.cfg"
            base = f"""global
    maxconn 64
    nbthread 1
defaults
    mode tcp
    timeout connect 3s
    timeout client 5s
    timeout server 5s
frontend existing
    bind 127.0.0.1:{raw}
    default_backend existing_default
backend existing_default
    server origin 127.0.0.1:{origins[0].getsockname()[1]} send-proxy-v2
""".encode()
            addition = m.render_lane(STREAM).decode()
            for before, after in [(m.LANE, f"127.0.0.1:{lane}"), ("10.77.0.10 }", "127.0.0.2 }"),
                                  (m.DEFAULT, f"127.0.0.1:{origins[0].getsockname()[1]}"),
                                  (m.SPECIAL, f"127.0.0.1:{origins[1].getsockname()[1]}"),
                                  (m.DMO, f"127.0.0.1:{origins[2].getsockname()[1]}")]:
                addition = addition.replace(before, after)
            cfg.write_bytes(base)
            log = open(root / "proxy.log", "wb")
            master = subprocess.Popen(["haproxy", "-W", "-db", "-f", str(cfg)], stdout=log, stderr=log)
            self.addCleanup(log.close)

            def connect(port, name, source, proxy=b""):
                sock = socket.create_connection(("127.0.0.1", port), timeout=3, source_address=(source, 0))
                try:
                    if proxy:
                        sock.sendall(proxy)
                    tls = clientctx.wrap_socket(sock, server_hostname=name, do_handshake_on_connect=False)
                    try:
                        tls.do_handshake()
                        return tls
                    except Exception:
                        tls.close()
                        raise
                except Exception:
                    sock.close()
                    raise

            def ping(tls):
                tls.sendall(b"PING")
                out = b""
                while not out.endswith(b"\n"):
                    out += exact(tls, 1)
                return out.decode().strip()

            old_tls = None
            try:
                for _ in range(30):
                    try:
                        old_tls = connect(raw, names[0], "127.0.0.3")
                        break
                    except OSError:
                        time.sleep(.1)
                self.assertIsNotNone(old_tls)
                self.assertEqual(ping(old_tls), "default 127.0.0.3")
                old_workers = children(master.pid)
                ident = m.proc_identity(master.pid)
                self.assertTrue(old_workers)
                m.atomic_write(cfg, base + addition.encode(), cfg.stat())
                subprocess.run(["haproxy", "-c", "-q", "-f", str(cfg)], check=True)
                os.kill(master.pid, signal.SIGUSR2)
                for _ in range(50):
                    if children(master.pid) - old_workers:
                        try:
                            with connect(lane, names[0], "127.0.0.2",
                                         b"PROXY TCP4 203.0.113.8 127.0.0.1 12345 443\r\n") as tls:
                                self.assertEqual(ping(tls), "default 203.0.113.8")
                            break
                        except OSError:
                            pass
                    time.sleep(.1)
                else:
                    self.fail("new worker never served the private lane")
                self.assertEqual(m.proc_identity(master.pid), ident)
                self.assertEqual(ping(old_tls), "default 127.0.0.3")
                with connect(raw, names[0], "127.0.0.3") as tls:
                    self.assertEqual(ping(tls), "default 127.0.0.3")
                proxy = b"PROXY TCP4 203.0.113.8 127.0.0.1 12345 443\r\n"
                for name, label in zip(names, ["default", "special", "dmo", "special", "default"]):
                    with connect(lane, name, "127.0.0.2", proxy) as tls:
                        self.assertEqual(ping(tls), label + " 203.0.113.8")
                with self.assertRaises((OSError, EOFError)):
                    with connect(lane, names[0], "127.0.0.3", proxy) as tls:
                        ping(tls)
            finally:
                if old_tls:
                    old_tls.close()
                master.terminate()
                try:
                    master.wait(5)
                except subprocess.TimeoutExpired:
                    master.kill()
                    master.wait()
