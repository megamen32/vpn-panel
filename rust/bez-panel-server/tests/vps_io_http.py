"""pg_virtualenv python3 tests/vps_io_http.py target/debug/bez-panel-server"""
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
from urllib.parse import quote

env = os.environ
assert "pg_virtualenv." in env["PGSYSCONFDIR"]
root = Path(env["PGSYSCONFDIR"])
from http_fixture import setup_panel
setup_panel()
subprocess.run(["psql", "-Xq", "-v", "ON_ERROR_STOP=1", "-c", """
insert into accounts(login,display_name,password_hash,role) values ('qa','QA','none','admin');
insert into sessions(id,account_id,expires_at) values ('qa',1,now()+interval '1 hour');
"""], check=True)
url = f"postgres://{env['PGUSER']}:{quote(env['PGPASSWORD'],safe='')}@127.0.0.1:{env['PGPORT']}/postgres"
secure = root / "secure.json"
secure.write_text(json.dumps({"nodes":[],"happ":dict(provider_code="fixture"),"defaults":dict(flow="vision",sni="example.org",fingerprint="chrome"),"vps_list": [
    dict(id="one", host="first.invalid", password="dummy-password"),
    dict(id="two", host="second.invalid", username="tester", port=2222,
         private_key="dummy-key", passphrase="dummy-phrase"),
    dict(id="bad", host="error.invalid", password="dummy-password")
]}))
secure.chmod(0o600)
infra = Path(__file__).resolve().parents[3] / "config/infrastructure.example.json"
ssh = root / "ssh"
ssh.write_text(r"""#!/usr/bin/python3
import os, sys, subprocess, pathlib
args = sys.argv[1:]
assert 'dummy-' not in str(args)
host, cmd = args[-2:]
def prompt(s):
    return subprocess.check_output([os.environ['SSH_ASKPASS'], s]).strip()
if host == 'error.invalid':
    sys.stderr.write('oops dummy-password\n')
    sys.exit(3)
if host == 'second.invalid':
    assert args[-7:-2] == ['-p','2222','-l','tester','--']
    key = pathlib.Path(args[args.index('-i')+1])
    assert key.read_text() == 'dummy-key' and key.stat().st_mode & 0o777 == 0o600
    assert prompt('Enter passphrase') == b'dummy-phrase'
    assert cmd == "ss -tnp | grep xray | awk '{print $4,$5,$6}' | head -30"
    print('connections')
else:
    assert host == 'first.invalid' and prompt('password:') == b'dummy-password'
    if cmd == 'ps aux --sort=-%mem | head -20':
        print('processes')
    else:
        assert 'hostname -s' in cmd and 'df -h /' in cmd
        print('\0'.join(['qa','','42','cpu','0.2 1 3','100 20 80','1T 30M 40G 3%','2']))
""")
ssh.chmod(0o700)

def get(path, status=200, cookie="qa"):
    conn = http.client.HTTPConnection(address, timeout=10)
    conn.request("GET", "/api/admin/vps/" + path, headers={"Cookie": "vpn_panel_sid=" + cookie})
    response = conn.getresponse()
    body = response.read()
    conn.close()
    assert response.status == status, (path, response.status, status)
    assert response.getheader("Content-Type").startswith("application/json")
    return json.loads(body)

with subprocess.Popen([sys.argv[1], ".", "0", "https://example.org"], stdout=subprocess.PIPE,
                      text=True, env=dict(PATH=str(root)+":/usr/bin:/bin", BEZ_PANEL_DATABASE_URL=url,
                      VPN_PANEL_SECURE_CONFIG=str(secure), VPN_PANEL_INFRA_CONFIG=str(infra))) as proc:
    try:
        address = proc.stdout.readline().strip()
        assert address
        for route in ("system", "connections", "processes"):
            assert get(route, 401, "missing") == {"error": "unauthorized"}
            assert get(route+"?vps=no", 400) == {"error": "VPS not configured"}
            prefix = "" if route == "system" else "Error: "
            assert get(route+"?vps=bad", 500) == {"error": prefix+"SSH command failed: oops [redacted]"}
        assert get("processes") == {"output": "processes\n"}
        assert get("connections?vps=two") == {"output": "connections\n"}
        stats = get("system")
        assert stats["cpu_count"] == 2 and stats["os"] == "Linux" and len(stats) == 15
        print("12 VPS HTTP checks passed")
    finally:
        proc.terminate()
