"""pg_virtualenv python3 tests/engine_read_http.py target/debug/bez-panel-server"""
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
from urllib.parse import quote

env = os.environ
root = Path(env['PGSYSCONFDIR'])
assert 'pg_virtualenv.' in str(root)
psql = ['psql', '-XAtq', '-v', 'ON_ERROR_STOP=1', '-c']
assert 'regress' in subprocess.check_output(psql + ['show cluster_name'], text=True)
from http_fixture import setup_panel
setup_panel()
subprocess.run(psql + ["""insert into accounts(login,display_name,password_hash,role) values
 ('fixture','Fixture','none','admin'),('reader','Reader','none','user');
insert into sessions(id,account_id,expires_at) values ('admin',1,now()+interval '1 hour'),('user',2,now()+interval '1 hour');
"""], check=True)
url = f"postgres://{env['PGUSER']}:{quote(env['PGPASSWORD'],safe='')}@127.0.0.1:{env['PGPORT']}/postgres"
config = root / 'fixture.json'
config.touch(mode=0o600)
config.write_text(json.dumps({'nodes':[], 'happ':dict(provider_code='fixture'),'defaults':dict(flow='vision',sni='example.org',fingerprint='chrome'),'vps_list':[{'id':k,'host':k+'.invalid'} for k in ('ok','fail','offline')]}))
ssh = root / 'ssh'
ssh.write_text(r"""#!/bin/bash
case "${@: -2:1}" in
  fail.invalid) echo failed >&2; exit 1;;
  offline.invalid) exit 255;;
  ok.invalid) ;;
  *) exit 2;;
esac
case "${!#}" in
  'systemctl show xray '*) echo -e 'MainPID=42\nActiveState=active';;
  'systemctl show sing-box '*) echo ActiveState=inactive;;
  'ps -p 42 '*) echo '2048 11 22';;
  binary=*/sing-box*) echo 'sing-box version 1';;
  binary=*/xray*) echo 'Xray 2';;
  *statsquery*) echo '{"stat":[{"name":"user>>>demo>>>traffic>>>uplink","value":"3"},{"name":"inbound>>>test>>>traffic>>>downlink","value":4}]}';;
  'cat /usr/local/etc/xray/config.json') echo '{ "raw": true }';;
  'journalctl -u xray --no-pager -n 50 '*|'journalctl -u sing-box --no-pager -n 500 '*) echo 'now host unit: ready';;
  *) exit 3;;
esac
""")
ssh.chmod(0o700)


def get(path, status=200, cookie='admin'):
    c = http.client.HTTPConnection(address, timeout=10)
    c.request('GET', '/api/admin/vps/'+path, headers={'Cookie':'vpn_panel_sid='+cookie})
    r = c.getresponse()
    body = r.read()
    c.close()
    assert r.status == status, (path, r.status, body)
    if status != 401:
        assert r.getheader('Content-Type') == 'application/json; charset=utf-8'
    return body if path == 'xray/config' and status == 200 else json.loads(body)


with subprocess.Popen([sys.argv[1], '.', '0', 'https://example.org'], stdout=subprocess.PIPE,
                      env={'PATH':str(root), 'VPN_PANEL_INFRA_CONFIG':env['VPN_PANEL_INFRA_CONFIG'], 'BEZ_PANEL_DATABASE_URL':url,
                           'VPN_PANEL_HEALTH_API_KEY':'fixture','VPN_PANEL_SECURE_CONFIG':str(config)},
                      text=True) as proc:
    try:
        address = proc.stdout.readline().strip()
        assert address
        for cookie in ('missing','user'):
            assert get('xray/config',401,cookie) == {'error':'unauthorized'}
        assert get('xray/status?vps=none',400) == {'error':'VPS not configured'}
        assert get('xray/status') == dict(running=True,pid=42,memory_mb=2,cpu_time='11',uptime='22',version='Xray 2')
        assert get('sing-box/status') == dict(running=False,pid=None,memory_mb=0,cpu_time='',uptime='',version='sing-box version 1')
        assert get('xray/config') == b'{ "raw": true }\n'
        assert get('xray/traffic/users')['users'][0]['uplink_bytes'] == 3
        assert get('xray/traffic/inbounds')['inbounds'][0]['downlink_bytes'] == 4
        for path in ('xray/logs','sing-box/logs?lines=700'):
            assert get(path) == {'logs':[dict(timestamp='now',message='ready')]}
        assert get('xray/traffic/users?vps=fail') == {'users':[]}
        assert get('xray/traffic/users?vps=offline',500)['statusCode'] == 500
        assert get('xray/config?vps=fail',500)['message'] == 'SSH command failed: failed'
        print('Seven engine GETs, admin guard, selection and SSH failures passed')
    finally:
        proc.terminate()
