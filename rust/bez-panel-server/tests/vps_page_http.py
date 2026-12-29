"""pg_virtualenv python3 tests/vps_page_http.py target/debug/bez-panel-server"""
import hashlib
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
from urllib.parse import quote


def sql(query):
    return subprocess.check_output(
        ['psql', '-XAtq', '-v', 'ON_ERROR_STOP=1', '-c', query], text=True
    ).strip()


env = os.environ
root = Path(env['PGSYSCONFDIR'])
assert 'pg_virtualenv.' in str(root) and 'regress' in sql('show cluster_name')
from http_fixture import setup_panel
setup_panel()
sql("""insert into accounts(login,display_name,password_hash,role) values
 ('fixture','Fixture','none','admin'),('reader','Reader','none','user');
insert into sessions(id,account_id,expires_at) values('qa',1,now()+interval '1 hour'),('user',2,now()+interval '1 hour');""")
url = f"postgres://{env['PGUSER']}:{quote(env['PGPASSWORD'], safe='')}@127.0.0.1:{env['PGPORT']}/postgres"
ssh = root/'ssh'
ssh.write_text(r"""#!/usr/bin/python3
import sys
from pathlib import Path
root = Path(__file__).parent
host, command = sys.argv[-2:]
with (root/'reads').open('a') as log:
    print(host, file=log)
if (root/'fail').exists() or ('sing-box' in command and (root/'optional').exists()):
    sys.exit(255)
if 'hostname -s' in command:
    print('\0'.join(['test','OS & Co','90000','model','2.25 1.25 0','100 75 25','100G 91G 9G 91%','2']))
elif 'statsquery' in command:
    print('{"stat":[]}')
elif 'systemctl show' in command:
    print('ActiveState=inactive')
elif ' version ' in command:
    print('v<1>')
else:
    sys.exit(1)
""")
ssh.chmod(0o700)
config = root/'secure.json'
cases = json.loads((Path(__file__).parents[1]/'src/sessions/vps_page/fixtures.json').read_text())
nodes = cases[2]['input']['vpsList']
config.touch(mode=0o600)
config.write_text(json.dumps({'nodes':[], 'defaults':dict(flow='vision',sni='example.org',fingerprint='chrome'),'happ':dict(provider_code='fixture'),'vps_list': [dict(v, password='never-emit') for v in nodes]}))
policy = root/'policy.json'
policy.write_text('{"rules":[]}')


def get(query='', cookie='qa', accept='*/*', expected=200):
    client = http.client.HTTPConnection(address, timeout=10)
    client.request('GET', '/admin/vps'+query, headers={
        'Cookie': 'vpn_panel_sid='+cookie, 'Accept': accept})
    response = client.getresponse()
    body = response.read()
    client.close()
    assert response.status == expected, (query, response.status, expected)
    if expected == 200:
        assert response.getheader('Content-Type') == 'text/html; charset=utf-8'
        assert b'never-emit' not in body
    if expected == 302:
        assert response.getheader('Location') == '/admin'
    return body


with subprocess.Popen([sys.argv[1], '.', '0', 'https://example.org'], stdout=subprocess.PIPE,
                      text=True, env={'PATH': str(root), 'VPN_PANEL_INFRA_CONFIG': env['VPN_PANEL_INFRA_CONFIG'], 'TMPDIR': str(root),
                      'BEZ_PANEL_DATABASE_URL': url, 'VPN_PANEL_SECURE_CONFIG': str(config),
                      'VPN_PANEL_SMART_DNS_POLICY': str(policy)}) as process:
    try:
        address = process.stdout.readline().strip()
        assert address.startswith('127.0.0.1:')
        get(cookie='', expected=401)
        get(cookie='user', expected=401)
        get(cookie='', accept='text/html', expected=302)
        assert b'VPS not configured' in get('?vps=missing')
        assert not (root/'reads').exists()
        body = get('?vps=second')
        assert b'Xray stopped' in body and b'id="singbox-card"' in body
        assert b'Start Xray' in body and b'v&lt;1&gt;' in body
        reads = (root/'reads').read_text().splitlines()
        assert len(reads) == 7 and all('second.invalid' in h for h in reads)
        (root/'optional').touch()
        body = get()
        assert b'Xray stopped' in body and b'id="singbox-card"' not in body
        (root/'fail').touch()
        assert b'Error: SSH connection failed' in get()
        config.write_text('{}')
        assert hashlib.sha256(get()).hexdigest() == cases[0]['sha256']
        print('VPS admin HTTP passed')
    finally:
        process.terminate()
