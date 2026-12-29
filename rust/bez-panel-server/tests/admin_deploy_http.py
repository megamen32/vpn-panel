"""pg_virtualenv python3 tests/admin_deploy_http.py target/debug/bez-panel-server"""
import http.client
import json
import os
from pathlib import Path
from http_fixture import setup_panel
import subprocess
import sys
from urllib.parse import quote


def sql(query):
    return subprocess.check_output(
        ['psql', '-XAtq', '-v', 'ON_ERROR_STOP=1', '-c', query], text=True
    ).strip()


def request(method, path, status=200, cookie='root', accept='application/json'):
    conn = http.client.HTTPConnection(address, timeout=5)
    conn.request(method, '/api/admin/deploy/' + path,
                 headers={'Cookie': 'vpn_panel_sid=' + cookie, 'Accept': accept})
    response = conn.getresponse()
    data = response.read()
    conn.close()
    assert response.status == status, (path, response.status, data)
    if status == 302:
        return response.getheader('Location')
    assert response.getheader('Content-Type').startswith('application/json')
    return json.loads(data)


env = os.environ
assert 'pg_virtualenv.' in env['PGSYSCONFDIR'] and 'regress' in sql('show cluster_name')
sandbox = Path(env['PGSYSCONFDIR'])
root = sandbox / 'panel root'
root.mkdir()
setup_panel()
sql((Path(__file__).resolve().parents[1] / 'src/telemetry_migration.sql').read_text())
sql("""insert into accounts(login,display_name,password_hash,role)
       values ('root','Admin','none','admin'), ('ordinary','User','none','user');
       insert into sessions(id,account_id,expires_at)
       select login,id,now()+interval '1 hour' from accounts;""")
url = f"postgres://{env['PGUSER']}:{quote(env['PGPASSWORD'], safe='')}@127.0.0.1:{env['PGPORT']}/postgres"
(root / 'scripts').mkdir()
script = root / 'scripts/deploy-all.sh'
script.write_text("""set -e
test "$PWD/scripts/deploy-all.sh" = "$0"
echo "$*" | tee -a logs/deploy/deploy.log
echo diagnostic >&2
test "$1" != all
""")
command = [Path(sys.argv[1]).resolve(), '.', '0', 'https://example.org']
server_env = {'PATH': '/usr/bin:/bin', 'BEZ_PANEL_DATABASE_URL': url}
with subprocess.Popen(command, cwd=sandbox, stdout=subprocess.PIPE, text=True,
                      env={**server_env, 'VPN_PANEL_DEPLOY_ROOT': str(root)}) as proc:
    try:
        address = proc.stdout.readline().strip()
        assert address
        for method, path in [('POST', 'vpn2'), ('GET', 'status')]:
            assert request(method, path, 401, 'ordinary') == {'error': 'unauthorized'}
            assert request(method, path, 302, '', 'text/html') == '/admin'
        logs = root / 'logs/deploy'
        assert 'ENOENT' in request('GET', 'status', 500)['error']
        logs.mkdir(parents=True)
        (logs / 'deploy.log.old').touch()
        assert request('GET', 'status') == {'output': '(no deploy log yet)'}
        targets = 'vpn2, vusa, server-44, server-88, smartdns, router-dns, router, all'
        assert request('POST', 'status', 400) == {'error': 'Unknown target: status. Use one of: ' + targets}
        log = logs / 'deploy.log'
        assert not log.exists()
        for value, args in [('true', '--dry-run '), ('1', '--dry-run '), ('True', ''),
                            ('1&dry_run=true', '')]:
            assert request('POST', 'vpn2?dry_run=' + value) == dict(ok=True, output=args+'vpn2\n')
        assert request('POST', 'all') == dict(ok=False, output='all\n', error='diagnostic\n')
        assert request('GET', 'status') == dict(file='deploy.log', output=log.read_text())
        lines = [str(i) for i in range(120)] + ['']
        log.write_text('\n'.join(lines))
        assert request('GET', 'status') == dict(file='deploy.log', output='\n'.join(lines[-100:]))
        assert not (sandbox / 'logs').exists()
    finally:
        proc.terminate()

# Local invocation with no override still uses the working directory.
with subprocess.Popen(command, cwd=root, stdout=subprocess.PIPE, text=True, env=server_env) as proc:
    try:
        address = proc.stdout.readline().strip()
        assert request('POST', 'vusa') == dict(ok=True, output='vusa\n')
        assert request('GET', 'status')['output'].endswith('vusa\n')
    finally:
        proc.terminate()

invalid = subprocess.run(command, cwd=sandbox, capture_output=True, text=True, timeout=5,
                         env={**server_env, 'VPN_PANEL_DEPLOY_ROOT': 'panel root'})
assert invalid.returncode != 0 and 'VPN_PANEL_DEPLOY_ROOT' in invalid.stderr
print('admin deploy HTTP parity passed, including explicit root and local fallback')
