"""pg_virtualenv python3 tests/xray_generate_http.py target/debug/bez-panel-server"""
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
from urllib.parse import quote


def sql(statement):
    return subprocess.check_output(
        ["psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-c", statement], text=True
    ).strip()


def request(action, status=200, sid="admin"):
    client = http.client.HTTPConnection(address, timeout=10)
    client.request("POST" if "deploy-server" in action else "GET", "/api/admin/" + action, None,
                   {"Cookie": "vpn_panel_sid=" + sid, "Content-Type": "application/json"})
    response = client.getresponse()
    data = response.read()
    client.close()
    assert response.status == status, (action, response.status, data)
    assert response.getheader("Content-Type").startswith("application/json")
    return json.loads(data)


env = os.environ
assert "pg_virtualenv." in env["PGSYSCONFDIR"] and "regress" in sql("show cluster_name")
from http_fixture import CLIENT_ID, setup_engine
setup_engine(sql)
db = f"postgres://{env['PGUSER']}:{quote(env['PGPASSWORD'], safe='')}@127.0.0.1:{env['PGPORT']}/postgres"
root = Path(env["PGSYSCONFDIR"])
secure = root / "secure.json"
secure.write_text(json.dumps(dict(vps_list=[dict(id="qa", host="fixture.invalid")],
                                  nodes=[dict(id="us-reality", address="us.example",port=443)],
                                  happ=dict(provider_code="fixture"),
                                  defaults=dict(flow="vision", sni="example.org", fingerprint="chrome"))))
secure.chmod(0o600)
policy = root / "policy.json"
policy.write_text('{"rules":[]}')
ssh = root / "ssh"
ssh.write_text("""#!/usr/bin/python3
import sys
from pathlib import Path
root = Path(__file__).parent
command = sys.argv[-1]
assert sys.argv[-2] == "fixture.invalid"
with (root / "trace").open("a") as log:
    print(command, file=log)
if (root / "fail").exists():
    sys.exit(1)
if command.startswith("cat >"):
    data = sys.stdin.buffer.read()
    (root / "pending").write_bytes(data)
    print(len(data))
elif command.startswith("cat "):
    print((root / "current").read_text())
elif "run -test" in command:
    print("invalid" if (root / "invalid").exists() else "Configuration OK")
elif command.startswith("rm "):
    (root / "pending").unlink()
elif command.startswith("cp "):
    (root / "backup").write_bytes((root / "current").read_bytes())
elif command.startswith("mv "):
    (root / "pending").rename(root / "current")
elif command.startswith("systemctl "):
    print("inactive" if (root / "inactive").exists() else "active")
elif "--reset" not in command:
    sys.exit(2)
""")
ssh.chmod(0o700)
current = root / "current"
current.write_text("{}")
trace = root / "trace"
infra = root / "infra.json"
infra.write_bytes(Path('../../config/infrastructure.example.json').read_bytes())
with subprocess.Popen([sys.argv[1], ".", "0", "https://example.org"], stdout=subprocess.PIPE,
                      env={**env, "VPN_PANEL_INFRA_CONFIG": str(infra), "PATH": str(root), "BEZ_PANEL_DATABASE_URL": db,
                           "VPN_PANEL_SMART_DNS_POLICY": str(policy),
                           "VPN_PANEL_SECURE_CONFIG": str(secure)}, text=True) as process:
    try:
        address = process.stdout.readline().strip()
        assert address
        deploy = "vps/deploy-server"
        preview = "vps/xray/preview-config"
        for path in (deploy, preview, "xray-config/de"):
            for sid in ("user", "missing"):
                assert request(path, 401, sid) == {"error": "unauthorized"}
        assert request(deploy + "?vps=missing", 400) == {"error": "VPS not configured"}
        assert request("xray-config/bad", 500) == {"error": "unknown server config: bad"}
        assert request(deploy + "?server=bad", 500) == {
            "ok": False, "error": "Error: unknown server config: bad"}
        de = request("xray-config/de")
        assert de["inbounds"][0]["settings"]["clients"] == [
            {"id": CLIENT_ID, "email": "fixture", "flow": "vision"}]
        pretty = json.dumps(de, indent=2)
        assert request(preview + "?server=us") == {"config": de, "json": pretty}
        assert not trace.exists()
        assert request(deploy) == {
            "ok": True, "serverId": "de", "message": "Deployed de config with 2 inbounds",
            "inbounds": [{"tag": "de-reality", "port": 23443, "clients": 1},
                         {"tag": "api", "port": 10085, "clients": 0}]}
        assert current.read_text() == pretty
        assert [x.split()[0] for x in trace.read_text().splitlines()] == [
            "cat", "/usr/local/bin/xray", "cp", "mv", "systemctl"]
        (root / "invalid").touch()
        assert request(deploy, 500) == {"ok": False, "error": "invalid"}
        assert trace.read_text().splitlines()[-1].startswith("rm ")
        (root / "invalid").unlink()
        (root / "inactive").touch()
        assert request(deploy + "?vps=qa&server=us", 500) == {"ok": False, "error": "inactive"}
        us = request("xray-config/us")
        assert json.loads(current.read_text()) == us
        assert us["inbounds"][0]["settings"]["clients"] == de["inbounds"][0]["settings"]["clients"]
        print("Three Xray routes passed with disposable PostgreSQL and fake SSH")
    finally:
        process.terminate()
