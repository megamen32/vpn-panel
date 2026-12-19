"""Loopback HTTPS origin and constrained CONNECT proxies for the gateway fixture."""
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import select
import socket
import socketserver
import ssl
import subprocess
import threading
import time

IP = "127.0.0.1"
SELECTED = "selected.example"
BODY = b"fresh gateway HTTPS fixture"


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, *_):
        pass


class Proxy(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(4)
        request = self.rfile.readline(512).decode("ascii").split()
        if len(request) != 3 or request[0] != "CONNECT":
            return
        name, sep, port = request[1].rpartition(":")
        if not sep or port != "443" or not name.endswith("." + SELECTED):
            return
        for _ in range(16):
            line = self.rfile.readline(512)
            if line == b"\r\n":
                break
            if not line:
                return
        else:
            return

        # No client-supplied address is dialled, and no DNS lookup is performed.
        with socket.create_connection((IP, self.server.origin_port), timeout=4) as origin:
            self.server.requests.append(name)
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.wfile.flush()
            peers = {self.connection: origin, origin: self.connection}
            end = time.monotonic() + 5
            while (remaining := end - time.monotonic()) > 0:
                for reader in select.select(list(peers), [], [], remaining)[0]:
                    data = reader.recv(32768)
                    if not data:
                        return
                    peers[reader].sendall(data)


def serve(server, cleanup):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    cleanup.callback(thread.join)
    cleanup.callback(server.server_close)
    cleanup.callback(server.shutdown)
    thread.start()
    return server


def origin(directory, cleanup):
    cert, key = directory / "tls.crt", directory / "tls.key"
    subprocess.run([
        "openssl", "req", "-quiet", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=fixture-only", "-addext", "subjectAltName=DNS:*." + SELECTED,
        "-out", cert, "-keyout", key,
    ], check=True, capture_output=True, timeout=15)
    listener = ThreadingHTTPServer((IP, 0), Origin)
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.load_cert_chain(cert, key)
    listener.socket = server_tls.wrap_socket(listener.socket, server_side=True)
    serve(listener, cleanup)
    return listener.server_port, ssl.create_default_context(cafile=str(cert))


def proxy(origin_port, cleanup):
    forwarder = socketserver.ThreadingTCPServer((IP, 0), Proxy)
    forwarder.daemon_threads = True
    forwarder.origin_port = origin_port
    forwarder.requests = []
    return serve(forwarder, cleanup)


def assert_https(port, name, trust):
    with socket.create_connection((IP, port), timeout=4) as tcp:
        with trust.wrap_socket(tcp, server_hostname=name) as tls:
            tls.sendall(f"GET /fresh HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode("ascii"))
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                if response.status != 200 or response.read() != BODY:
                    raise RuntimeError(f"{name}: TLS completed but fresh HTTPS payload differed")
