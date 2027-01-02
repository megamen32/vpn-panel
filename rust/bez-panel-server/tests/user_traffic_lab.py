"""Isolated loopback fixture. Run via the Rust user_traffic_lab test."""
import contextlib
import copy
import json
import os
import pathlib
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

UPLOAD = 2 * 1024 * 1024
DOWNLOAD = 4 * 1024 * 1024
CHUNK = bytes(64 * 1024)
XRAY = sys.argv[1]
CONFIG = json.load(sys.stdin)


def exact(sock, size):
    out = bytearray()
    while len(out) < size:
        data = sock.recv(size - len(out))
        if not data:
            raise EOFError("unexpected end of stream")
        out.extend(data)
    return bytes(out)


def send(sock, size):
    while size:
        n = min(size, len(CHUNK))
        sock.sendall(CHUNK[:n])
        size -= n


def receive(sock, size):
    while size:
        size -= len(exact(sock, min(size, len(CHUNK))))


class Payload(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        up, down = struct.unpack("!II", exact(self.request, 8))
        receive(self.request, up)
        send(self.request, down)


def transfer(socks, origin, repeat=1):
    for _ in range(repeat):
        with socket.create_connection(("127.0.0.1", socks), timeout=10) as conn:
            conn.sendall(b"\x05\x01\x00")
            assert exact(conn, 2) == b"\x05\x00"
            conn.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", origin))
            assert exact(conn, 10)[:2] == b"\x05\x00"
            conn.sendall(struct.pack("!II", UPLOAD, DOWNLOAD))
            send(conn, UPLOAD)
            receive(conn, DOWNLOAD)


def ports(n):
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(n)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]


def cli(*args):
    result = subprocess.run([XRAY, *args], text=True, capture_output=True, timeout=10)
    if result.returncode:
        raise RuntimeError(f"Xray fixture command {args[0]}: {result.stdout} {result.stderr}")
    return result.stdout


@contextlib.contextmanager
def process(root, label, config):
    path = root / f"{label}.json"
    if os.getenv("XRAY_FIXTURE_VERBOSE"):
        config["log"] = {"loglevel":"debug"}
    path.write_text(json.dumps(config))
    cli("run", "-test", "-config", str(path))
    with subprocess.Popen([XRAY, "run", "-config", str(path)], stdout=subprocess.DEVNULL if not os.getenv("XRAY_FIXTURE_VERBOSE") else sys.stderr,
                          stderr=subprocess.DEVNULL if not os.getenv("XRAY_FIXTURE_VERBOSE") else sys.stderr) as child:
        try:
            port = config["inbounds"][0]["port"]
            for _ in range(100):
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.1):
                        break
                except OSError:
                    if child.poll() is not None:
                        raise RuntimeError(f"Xray fixture {label} exited")
                    time.sleep(.025)
            else:
                raise RuntimeError(f"Xray fixture {label} did not start")
            yield child
        finally:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def server(role, port, api=None, upstream=None):
    doc = copy.deepcopy(CONFIG[role])
    doc["inbounds"][0]["port"] = port
    if api is not None:
        doc["inbounds"][1]["port"] = api
    if role in ("exit", "withoutExit"):
        # The origin is a fixture bound to loopback; 26.12 blocks it by default.
        doc["outbounds"][0]["settings"] = {"firewall": [
            {"action": "allow", "ip": ["127.0.0.1/32"]}]}
    if upstream is not None:
        doc["outbounds"][0]["settings"]["port"] = upstream
    return doc


def client(routes):
    return {
        "log": {"loglevel": "none"},
        "inbounds": [
            {"tag": f"client-{i}", "listen": "127.0.0.1", "port": listener, "protocol": "socks"}
            for i, (listener, _, _) in enumerate(routes)],
        "outbounds": [
            {"tag": f"route-{i}", "protocol": "vless", "settings": {
                "address": "127.0.0.1", "port": server_port, "id": user, "encryption": "none"}}
            for i, (_, server_port, user) in enumerate(routes)],
        "routing": {"rules": [
            {"type": "field", "inboundTag": [f"client-{i}"], "outboundTag": f"route-{i}"}
            for i in range(len(routes))]},
    }


def counters(api, pattern="user>>>"):
    return json.loads(cli("api", "statsquery", f"--server=127.0.0.1:{api}", "-pattern", pattern))


def identities(api):
    info = json.loads(cli("api", "inbounduser", f"--server=127.0.0.1:{api}", "-tag", "entry"))
    return {user["email"]: int(user.get("level", 0)) for user in info["users"]}


def measure(pid):
    fields = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    memory = dict(line.split(":", 1) for line in pathlib.Path(f"/proc/{pid}/status").read_text().splitlines())
    return ((int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK"),
            int(memory["VmRSS"].split()[0]), int(memory["VmHWM"].split()[0]))


def benchmark(root, origin):
    data = {}
    for enabled in (False, True, True, False, False, True):
        entry, api, first, second = ports(4)
        mode = "with" if enabled else "without"
        doc = server("exit" if enabled else "withoutExit", entry, api if enabled else None)
        if not enabled:
            doc.pop("policy", None)
        with process(root, "bench-exit", doc) as xray, process(
                root, "bench-client", client([(first, entry, CONFIG["ids"][0]), (second, entry, CONFIG["ids"][1])])):
            before, _, _ = measure(xray.pid)
            start = time.monotonic()
            for user in (first, second):
                transfer(user, origin, repeat=24)
            if enabled:
                counters(api)
            elapsed = time.monotonic() - start
            after, rss, peak = measure(xray.pid)
            data.setdefault(mode, []).append({"wall_s": round(elapsed, 3), "cpu_s": round(after-before, 3),
                                              "rss_KiB": rss, "peak_KiB": peak})
    return data


def scenario(root, origin):
    first, first_api, second, second_api, relay, relay_api, a, b, ar, br, b2 = ports(11)
    first_cfg = server("exit", first, first_api)
    second_cfg = server("exit", second, second_api)
    relay_cfg = server("relay", relay, relay_api, first)
    id_a, id_b = CONFIG["ids"]
    routes = [(a, first, id_a), (b, first, id_b), (ar, relay, id_a), (br, relay, id_b), (b2, second, id_b)]
    first_samples = []
    with process(root, "client", client(routes)), process(root, "second", second_cfg), process(root, "relay", relay_cfg):
        with process(root, "first", first_cfg):
            assert identities(first_api) == {"alice-legacy": 0, "bob#12": 0, "relay-transport": 0}
            assert identities(second_api) == identities(first_api)
            assert identities(relay_api) == {"alice#11": 0, "bob#12": 0}
            first_samples.append({"stats": counters(first_api), "same": False})
            second_seed = {"stats": counters(second_api), "same": False}
            relay_seed = {"stats": counters(relay_api), "same": False}
            for listener in (a, b, ar, br, b2):
                transfer(listener, origin)
            first_samples.append({"stats": counters(first_api), "same": True})
            transfer(a, origin)
            discarded = counters(first_api)
            assert discarded != first_samples[-1]["stats"]
            transfer(a, origin)
            final = counters(first_api)
            # All test connections closed: this is the pre-restart drained sample.
            first_samples.extend([{"stats": final, "same": True}, {"stats": final, "same": True}])
            service = counters(first_api, "user>>>relay-transport>>>")
            assert all(int(item["value"]) > 0 for item in service["stat"]) and len(service["stat"]) == 2
        with process(root, "first-restarted", first_cfg):
            assert counters(first_api) in ({}, {"stat": []})
            for listener in (a, a, a, a, b, ar):
                transfer(listener, origin)
            first_samples.append({"stats": counters(first_api), "same": False})
            return {
                "sources": {"first": first_samples, "second": [second_seed, {"stats": counters(second_api), "same": True}],
                            "relay": [relay_seed, {"stats": counters(relay_api), "same": True}]},
                "expected": {"first": {"1": 7, "2": 2}, "second": {"2": 1}, "relay": {"1": 2, "2": 1}},
            }


def main():
    ver = cli("version").splitlines()[0]
    assert ver.startswith("Xray 26.12.22 "), ver
    with tempfile.TemporaryDirectory() as temp, socketserver.ThreadingTCPServer(("127.0.0.1", 0), Payload) as origin:
        thread = threading.Thread(target=origin.serve_forever, daemon=True)
        thread.start()
        try:
            port = origin.server_address[1]
            root = pathlib.Path(temp)
            out = scenario(root, port)
            out.update({"build": ver, "upload": UPLOAD, "download": DOWNLOAD, "perf": benchmark(root, port)})
            print(json.dumps(out))
        finally:
            origin.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
