"""pg_virtualenv python3 tests/engine_control_http.py target/debug/bez-panel-server"""
from concurrent.futures import ThreadPoolExecutor
import fcntl
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from urllib.parse import quote


def sql(statement):
    return subprocess.check_output(
        ["psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-c", statement], text=True
    ).strip()


def post(action, body=None, status=200, sid="admin"):
    client = http.client.HTTPConnection(address, timeout=10)
    client.request("POST", "/api/admin/vps/xray/" + action, json.dumps(body or {}),
                   {"Cookie": "vpn_panel_sid=" + sid, "Content-Type": "application/json"})
    response = client.getresponse()
    data = response.read()
    client.close()
    assert response.status == status, (action, response.status, data)
    assert response.getheader("Content-Type").startswith("application/json")
    return json.loads(data)


assert "pg_virtualenv." in os.environ["PGSYSCONFDIR"] and "regress" in sql("show cluster_name")
from http_fixture import setup_engine
setup_engine(sql)
env = os.environ.copy()
env.pop("VPN_PANEL_XRAY_SYNC_CONFIG", None)
db = f"postgres://{env['PGUSER']}:{quote(env['PGPASSWORD'], safe='')}@127.0.0.1:{env['PGPORT']}/postgres"
root = Path(env["PGSYSCONFDIR"])
secure = root / "secure.json"
secure.write_text(json.dumps(dict(nodes=[], vps_list=[dict(id="qa", host="fixture.invalid")],
                                  happ=dict(provider_code="fixture"),
                                  defaults=dict(flow="vision", sni="example.org", fingerprint="chrome"))))
secure.chmod(0o600)
policy = root / "policy.json"
policy.write_text('{"rules":[]}')
ssh = root / "ssh"
ssh.write_text("""#!/usr/bin/python3
import fcntl
import shlex
import sys
from pathlib import Path
import time
root = Path(__file__).parent
command = sys.argv[-1]
assert sys.argv[-2] == "fixture.invalid"
with (root / "trace").open("a") as log:
    print(command, file=log)
if (root / "fail").exists():
    sys.exit(1)
paths = [root / Path(arg).name for arg in command.split() if arg.startswith("/usr/local/etc/xray/")]
def pause(point):
    (root / point).touch()
    for _ in range(600):
        if (root / ("release-" + point)).exists():
            return
        time.sleep(0.01)
    sys.exit(2)

if (root / ("fail-" + command.split()[0].split("/")[-1])).exists() and not command.startswith("cat >"):
    sys.exit(1)
if command.startswith("cat >"):
    data = sys.stdin.buffer.read()
    assert paths[0] == paths[1]
    paths[0].write_bytes(data)
    if (root / "fail-upload").exists():
        sys.exit(1)
    if (root / "validated").exists() and not (root / "uploaded").exists():
        pause("uploaded")
    print(len(data))
elif command.startswith("cat "):
    print((root / "current").read_text())
elif "run -test" in command:
    assert paths[0].is_file()
    if (root / "overlap").exists() and not (root / "validated").exists():
        (root / "checked").write_bytes(paths[0].read_bytes())
        pause("validated")
    print("invalid" if (root / "invalid").exists() else "Configuration OK")
elif command.startswith("rm "):
    paths[0].unlink(missing_ok=True)
elif command.startswith("cp "):
    (root / "backup").write_bytes((root / "current").read_bytes())
elif command.startswith("mv "):
    paths[0].rename(root / "current")
elif command.startswith("umask "):
    words = shlex.split(command)
    assert len(words) == 10 and words[:9] == [
        "umask", "077;", "flock", "-x", "-w", "10",
        "/usr/local/etc/xray/config.json.clients.lock", "sh", "-c"]
    copy, move = words[-1].split(" && ")
    assert copy == "cp /usr/local/etc/xray/config.json /usr/local/etc/xray/config.json.bak"
    op, pending, dest = shlex.split(move)
    assert op == "mv" and dest == "/usr/local/etc/xray/config.json"
    with (root / Path(words[6]).name).open("a") as lock:
        # Simulate the flock timeout without a ten-second wait.
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            sys.exit(1)
        if (root / "fail-cp").exists():
            sys.exit(1)
        (root / "backup").write_bytes((root / "current").read_bytes())
        if (root / "fail-mv").exists():
            sys.exit(1)
        (root / Path(pending).name).rename(root / "current")
elif command.startswith("systemctl "):
    print("inactive" if "stop" in command else "active")
elif "--reset" not in command:
    sys.exit(2)
""")
ssh.chmod(0o700)
current = root / "current"
current.write_text("{}")
trace = root / "trace"
with subprocess.Popen([sys.argv[1], ".", "0", "https://example.org"], stdout=subprocess.PIPE,
                      env={**env, "PATH": str(root), "BEZ_PANEL_DATABASE_URL": db,
                           "VPN_PANEL_SMART_DNS_POLICY": str(policy),
                           "VPN_PANEL_SECURE_CONFIG": str(secure)}, text=True) as process:
    try:
        address = process.stdout.readline().strip()
        assert address
        for sid in ("user", "missing"):
            assert post("stop", sid=sid, status=401) == {"error": "unauthorized"}
        assert post("start?vps=missing", status=400) == {"error": "VPS not configured"}
        assert post("config", status=400) == {"error": "config field required"}
        assert not trace.exists()
        assert post("start?vps=qa") == {"ok": True, "status": "active"}
        assert post("stop") == {"ok": True, "status": "inactive"}
        assert post("restart") == post("reset-stats") == {"ok": True}
        (root / "fail").touch()
        assert post("reset-stats") == {"ok": False}
        assert post("start") == post("stop") == post("restart", status=500) == {
            "ok": False, "error": "Error: SSH command failed: exit code 1"}
        (root / "fail").unlink()
        assert post("config", {"config": "{}"}, 500) == {
            "ok": False, "error": "Config file too small (2 bytes)"}
        payload = json.dumps({"inbounds": [{"tag": tag, "settings": {"clients": ["old"]}}
                                          for tag in ("de-reality", "de-grpc", "custom")]})
        (root / "invalid").touch()
        assert post("config", {"config": payload}, 500) == {"ok": False, "error": "invalid"}
        assert not list(root.glob("config.pending*.json")) and current.read_text() == "{}"
        (root / "invalid").unlink()
        trace.write_text("")
        assert post("config", {"config": payload}) == {"ok": True}
        assert current.read_text() == payload and "restart" not in trace.read_text()
        assert post("sync-clients", status=503) == {"error": "Xray sync inventory not configured"}
        # The membership worker owns this sidecar until it finishes promotion.
        # A concurrent admin save may stage and validate, but cannot commit.
        with (root / "config.json.clients.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            changed = {"config": payload.replace("custom", "while-syncing")}
            assert post("config", changed, status=500)["ok"] is False
            assert current.read_text() == payload
            assert not list(root.glob("config.pending*.json"))
        assert post("config", changed) == {"ok": True}
        assert current.read_text() == changed["config"]
        # Pause A after checking its bytes, then B after writing but before validation.
        def wait_for(point):
            for _ in range(400):
                if (root / point).exists():
                    return
                time.sleep(0.01)
            raise AssertionError(point)

        (root / "overlap").touch()
        second = payload.replace("custom", "second")
        with ThreadPoolExecutor(max_workers=2) as pool:
            try:
                a = pool.submit(post, "config", {"config": payload})
                wait_for("validated")
                b = pool.submit(post, "config", {"config": second})
                wait_for("uploaded")
                (root / "release-validated").touch()
                assert a.result() == {"ok": True}
                assert current.read_text() == (root / "checked").read_text() == payload
            finally:
                (root / "release-validated").touch()
                (root / "release-uploaded").touch()
            assert b.result() == {"ok": True}
        assert current.read_text() == second
        assert (root / "backup").read_text() == payload
        for stage in ("upload", "xray", "cp", "mv"):
            fault = root / ("fail-" + stage)
            fault.touch()
            assert post("config", {"config": payload}, 500)["ok"] is False
            fault.unlink()
            assert current.read_text() == second
            assert not list(root.glob("config.pending*.json")), stage
        print("All six Xray controls passed with disposable PostgreSQL and fake SSH")
    finally:
        process.terminate()
