"""Disposable PostgreSQL plus real Xray. See docs/xray-client-sync.md."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import socketserver
import subprocess
import sys
import threading
import time
from urllib.parse import quote

from http_fixture import setup_panel

HOST = "127.0.0.1"
SERVICE = "00000000-0000-4000-8000-000000000022"
LEGACY = "00000000-0000-4000-8000-000000000023"
XRAY = shutil.which("xray")
PANEL, SYNC = (str(Path(arg).resolve(strict=True)) for arg in sys.argv[1:])
assert XRAY, "Xray must be available on PATH"


def reserve():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def sql(statement):
    return subprocess.check_output(
        ["psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-c", statement], text=True
    ).strip()


def request(address, method, path, body=None, expected=200):
    connection = http.client.HTTPConnection(address, timeout=10)
    try:
        connection.request(method, "/api/admin/users" + path, json.dumps(body),
                           {"Cookie": "vpn_panel_sid=admin",
                            "Content-Type": "application/json"})
        response = connection.getresponse()
        data = response.read()
        assert response.status == expected, (method, path, response.status, data)
        return json.loads(data) if data else None
    finally:
        connection.close()


@contextmanager
def process(args, **kwargs):
    child = subprocess.Popen(args, **kwargs)
    try:
        yield child
    finally:
        child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def until(check):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.1)
    raise AssertionError("timed out waiting for fixture state")


def ready(port):
    try:
        with socket.create_connection((HOST, port), timeout=0.25):
            return True
    except OSError:
        return False


def write(path, data):
    path.write_text(json.dumps(data))
    path.chmod(0o600)
    return path


def recv_exact(sock, count):
    data = b""
    while len(data) < count:
        part = sock.recv(count - len(data))
        if not part:
            raise ConnectionError("closed stream")
        data += part
    return data


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)


def echo_round_trip(sock, message):
    sock.sendall(message)
    assert recv_exact(sock, len(message)) == message


@contextmanager
def client(root, route, uuid, echo_port):
    tag, port, stream, flow = route
    local = reserve()
    cfg = dict(log=dict(loglevel="info"),
               inbounds=[dict(listen=HOST, port=local, protocol="socks")],
               outbounds=[dict(protocol="vless", streamSettings=stream, settings=dict(
                   vnext=[dict(address=HOST, port=port, users=[dict(id=uuid, encryption="none", flow=flow)])]))])
    path = write(root / f"client-{tag}.json", cfg)
    with path.with_suffix(".log").open("w+") as log, process(
        [XRAY, "run", "-config", str(path)], stdout=log, stderr=log
    ) as xray:
        until(lambda: xray.poll() is not None or ready(local))
        log.seek(0)
        assert xray.poll() is None, log.read()
        with socket.create_connection((HOST, local), timeout=3) as sock:
            sock.sendall(b"\x05\x01\x00")
            assert recv_exact(sock, 2) == b"\x05\x00"
            sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(HOST) + echo_port.to_bytes(2, "big"))
            assert recv_exact(sock, 10)[:2] == b"\x05\x00"
            sock.settimeout(12 if flow else 3)
            yield sock


def check_routes(root, routes, echo_port, uuid, allowed):
    def check(route):
        with client(root, route, uuid, echo_port) as sock:
            try:
                echo_round_trip(sock, b"real Xray transport")
                passed = True
            except OSError:
                passed = False
        assert passed == allowed, (route[0], "unexpected VLESS authentication result",
                                   (root / f"client-{route[0]}.log").read_text(),
                                   (root / "exit-a.log").read_text()[-1800:])
    # Keep one transport per fixture file per phase.
    with ThreadPoolExecutor(max_workers=4) as threads:
        list(threads.map(check, routes))


def inbounds(root, cert, key, reality_port, echo_port):
    pair = subprocess.check_output([XRAY, "x25519"], text=True).splitlines()
    private, public = (line.split(": ", 1)[1] for line in pair[:2])
    sni = "fixture.example.org"
    reality = dict(security="reality", network="tcp")
    server = dict(reality, realitySettings=dict(
        dest=f"{HOST}:{reality_port}", serverNames=[sni], privateKey=private, shortIds=["0123456789abcdef"]))
    user = dict(reality, realitySettings=dict(
        serverName=sni, publicKey=public, fingerprint="chrome", shortId="0123456789abcdef"))
    tls = dict(security="tls", network="xhttp", xhttpSettings=dict(path="/h2", mode="stream-up"))
    tls_server = dict(tls, tlsSettings=dict(alpn=["h2"], certificates=[
        dict(certificateFile=str(cert), keyFile=str(key))]))
    tls_user = dict(tls, tlsSettings=dict(alpn=["h2"], serverName=sni))
    plain = [
        dict(network="xhttp", xhttpSettings=dict(path="/split")),
        dict(network="ws", wsSettings=dict(path="/socket")),
        dict(network="grpc", grpcSettings=dict(serviceName="fixture")),
        dict(network="httpupgrade", httpupgradeSettings=dict(path="/upgrade")),
    ]
    fleets = {
        "exit-a": [("edge-reality", server, user)] + [(s["network"], s, s) for s in plain],
        "exit-b": [("direct-h2", tls_server, tls_user), ("other-ws", plain[1], plain[1])],
        "relay": [("entry-reality", server, user)],
    }
    routes, configs, targets, children = [], {}, {}, []
    for node, specs in fleets.items():
        ib, mapping = [], {}
        for tag, listener, outbound in specs:
            endpoint = "profile-" + tag  # Catalog IDs need not match inbound tags.
            flow = "xtls-rprx-vision" if listener.get("security") == "reality" else ""
            port = reserve()
            ib.append(dict(tag=tag, protocol="vless", listen=HOST, port=port,
                           settings=dict(decryption="none", clients=[
                               dict(id=SERVICE, email="service", flow=flow),
                               dict(id=LEGACY, email="legacy", flow=flow),
                           ]), streamSettings=listener))
            mapping[tag] = dict(endpoints=[endpoint], flow=flow)
            routes.append((tag, port, outbound, flow))
        api = f"{HOST}:{reserve()}"
        cfg = write(root / f"{node}.json", dict(log=dict(loglevel="info"),
            api=dict(tag="api", listen=api, services=["HandlerService"]), inbounds=ib,
            outbounds=[dict(protocol="freedom", settings=dict(finalRules=[
                dict(action="allow", network="tcp", ip=[f"{HOST}/32"], port=str(echo_port))
            ]))]))
        targets[node] = dict(config=dict(path=str(cfg), xray=XRAY, api=api), inbounds=mapping)
        configs[node] = cfg
        children.append((cfg, int(api.split(":")[1])))
    return routes, configs, targets, children


def run():
    setup_panel()
    env = os.environ.copy()
    root = Path(env["PGSYSCONFDIR"])
    secure = write(root / "secure.json", dict(nodes=[], happ=dict(provider_code="fixture")))
    policy = write(root / "policy.json", dict(rules=[]))
    db = f"postgres://{env['PGUSER']}:{quote(env['PGPASSWORD'], safe='')}@{HOST}:{env['PGPORT']}/postgres"
    cert, key = root / "fixture.crt", root / "fixture.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=fixture.example.org", "-addext", "subjectAltName=DNS:fixture.example.org",
                    "-keyout", key, "-out", cert], check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)
    os.environ["SSL_CERT_FILE"] = str(cert)
    reality_port = reserve()
    echo_port = reserve()
    routes, configs, targets, engine_configs = inbounds(root, cert, key, reality_port, echo_port)
    # Exercise the SSH worker boundary without routing off the staging host.
    fakebin = root / "bin"
    fakebin.mkdir()
    ssh = fakebin / "ssh"
    ssh.write_text("#!/usr/bin/env python3\nimport os,shlex,sys\n"
                   "assert sys.argv[-2] == 'fixture.invalid'\n"
                   "argv = shlex.split(sys.argv[-1])\nos.execv(argv[0], argv)\n")
    ssh.chmod(0o700)
    targets["exit-b"]["remote"] = dict(host="fixture.invalid", worker=SYNC)
    sync_env = dict(env, BEZ_PANEL_DATABASE_URL=db,
                    VPN_PANEL_XRAY_SYNC_CONFIG=str(write(root / "inventory.json", dict(targets=targets))),
                    PATH=str(fakebin) + os.pathsep + env["PATH"])

    sql(f"""INSERT INTO accounts(login,display_name,password_hash,role)
              VALUES ('admin','Admin','none','admin'), ('legacy','Legacy','none','user');
            INSERT INTO sessions(id,account_id,expires_at) VALUES ('admin',1,now()+interval '1 hour');
            INSERT INTO vpn_clients(account_id,xray_uuid) VALUES (2,'{LEGACY}');""")
    endpoints = ["profile-" + route[0] for route in routes]
    for endpoint in endpoints:
        sql(f"""INSERT INTO endpoints(id,label,kind,address,port,profile_id)
                VALUES ('{endpoint}','Fixture','vless','fixture.invalid',443,'{endpoint}');
                INSERT INTO client_profiles SELECT id,'{endpoint}' FROM vpn_clients;""")

    with ExitStack() as stack:
        echo = stack.enter_context(socketserver.ThreadingTCPServer((HOST, echo_port), Echo))
        echo.daemon_threads = True
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        stack.callback(echo.shutdown)
        decoy = write(root / "tls.json", dict(log=dict(loglevel="warning"),
            inbounds=[dict(listen=HOST, port=reality_port, protocol="dokodemo-door",
                           settings=dict(address=HOST, port=echo_port, network="tcp"),
                           streamSettings=dict(security="tls", tlsSettings=dict(
                               minVersion="1.3", alpn=["h2", "http/1.1"],
                               certificates=[dict(certificateFile=str(cert), keyFile=str(key))])))],
            outbounds=[dict(protocol="freedom")]))
        tls = stack.enter_context(process([XRAY, "run", "-config", decoy],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        until(lambda: ready(reality_port) or tls.poll() is not None)
        assert tls.poll() is None
        engines = []
        for config, api_port in engine_configs:
            log = stack.enter_context(config.with_suffix(".log").open("w+"))
            engine = stack.enter_context(process([XRAY, "run", "-config", config], stdout=log, stderr=log))
            engines.append(engine)
            until(lambda: ready(api_port) or engine.poll() is not None)
            log.seek(0)
            assert engine.poll() is None, log.read()

        panel = stack.enter_context(process([PANEL, ".", "0", "https://example.org"],
            stdout=subprocess.PIPE, text=True, env=dict(sync_env,
                VPN_PANEL_SECURE_CONFIG=str(secure), VPN_PANEL_SMART_DNS_POLICY=str(policy))))
        address = panel.stdout.readline().strip()
        assert address

        # The same scheduled command as the unit, with a shorter staging interval.
        stop = threading.Event()
        errors = []
        def timer():
            while not stop.is_set():
                result = subprocess.run([SYNC, "--apply"], env=sync_env, text=True,
                                        capture_output=True, timeout=20)
                if result.returncode:
                    errors.append(result.stderr)
                    return
                stop.wait(0.25)
        thread = threading.Thread(target=timer, daemon=True)
        thread.start()
        stack.callback(thread.join, 25)
        stack.callback(stop.set)

        def membership(want, absent=()):
            assert not errors, errors
            for node, cfg in configs.items():
                inbounds = json.loads(cfg.read_text())["inbounds"]
                api = targets[node]["config"]["api"]
                for inbound in inbounds:
                    ids = {c["id"] for c in inbound["settings"]["clients"]}
                    if not set(want) <= ids or set(absent) & ids:
                        return False
                    view = json.loads(subprocess.check_output([XRAY, "api", "inbounduser",
                        f"--server={api}", f"-tag={inbound['tag']}"], text=True))
                    live = {u["account"]["id"] for u in view.get("users", [])}
                    if live != ids:
                        return False
            return True

        until(lambda: membership((SERVICE, LEGACY)))
        with client(root, next(route for route in routes if route[0] == "ws"), SERVICE, echo_port) as held:
            try:
                echo_round_trip(held, b"before provisioning")
            except OSError:
                for name in ("client-ws.log", "exit-a.log"):
                    print((root / name).read_text(), file=sys.stderr)
                raise
            request(address, "POST", "", dict(login="created", displayName="Created",
                password="fixture password", endpointIds=endpoints), expected=302)
            users = request(address, "GET", "")["users"]
            new = next(user for user in users if user["login"] == "created")
            legacy = next(user for user in users if user["login"] == "legacy")
            uuid = new["xray_uuid"]
            until(lambda: membership((SERVICE, LEGACY, uuid)))
            check_routes(root, routes, echo_port, uuid, True)
            echo_round_trip(held, b"same connection after provisioning")
            for cfg in configs.values():
                backup = cfg.with_name(cfg.name + ".clients.bak")
                assert backup.stat().st_mode & 0o777 == 0o600
                assert uuid not in backup.read_text()
            request(address, "PATCH", f"/{new['account_id']}", dict(enabled=False))
            request(address, "DELETE", f"/{legacy['account_id']}")
            until(lambda: membership((SERVICE,), (uuid, LEGACY)))
            check_routes(root, routes, echo_port, uuid, False)
            check_routes(root, routes, echo_port, LEGACY, False)
            check_routes(root, routes, echo_port, SERVICE, True)
            echo_round_trip(held, b"same connection after revocation")

            # Case-distinct panel logins must both reach every real inbound.
            pair = ("00000000-0000-4000-8000-000000000031",
                    "00000000-0000-4000-8000-000000000032")
            sql(f"""INSERT INTO accounts(login,display_name,password_hash,role)
                      VALUES ('Alice','Alice','none','user'), ('alice','alice','none','user');
                    INSERT INTO vpn_clients(account_id,xray_uuid)
                      SELECT id, CASE login WHEN 'Alice' THEN '{pair[0]}'::uuid ELSE '{pair[1]}'::uuid END
                      FROM accounts WHERE login IN ('Alice','alice');
                    INSERT INTO client_profiles(client_id,endpoint_id)
                      SELECT vc.id,e.id FROM vpn_clients vc
                      JOIN accounts a ON a.id=vc.account_id CROSS JOIN endpoints e
                      WHERE a.login IN ('Alice','alice');""")
            until(lambda: membership((SERVICE, *pair)))
            for cfg in configs.values():
                for inbound in json.loads(cfg.read_text())["inbounds"]:
                    labels = {u["email"] for u in inbound["settings"]["clients"] if u["id"] in pair}
                    assert len({label.lower() for label in labels}) == 2, labels
                    assert all(uuid not in label for uuid in pair for label in labels)
            check_routes(root, routes, echo_port, pair[0], True)
            check_routes(root, routes, echo_port, pair[1], True)
            sql("DELETE FROM accounts WHERE login IN ('Alice','alice')")
            until(lambda: membership((SERVICE,), pair))
            assert all(child.poll() is None for child in engines)
    print(f"PASS: {len(routes)} real Xray inbounds; automatic create/disable/delete, "
          "established connection uninterrupted, service users and private backups preserved")


if __name__ == "__main__":
    run()
