"""pg_virtualenv python3 tests/engine_upgrade_http.py target/debug/bez-panel-server"""
from concurrent.futures import ThreadPoolExecutor
import time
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
subprocess.run(psql + ["""
create table accounts(id bigserial primary key, login text, role text, enabled boolean, display_name text);
create table sessions(id text primary key, account_id bigint references accounts, expires_at timestamptz);
insert into accounts(login,role,enabled,display_name) values ('fixture','admin',true,'Fixture'),('reader','user',true,'Reader');
insert into sessions values ('admin',1,now()+interval '1 hour'),('user',2,now()+interval '1 hour');
"""], check=True)
url = f"postgres://{env['PGUSER']}:{quote(env['PGPASSWORD'],safe='')}@127.0.0.1:{env['PGPORT']}/postgres"
config = root / 'fixture.json'
config.write_text(json.dumps({'nodes':[], 'happ':dict(provider_code='fixture'),'defaults':dict(flow='vision',sni='example.org',fingerprint='chrome'),'vps_list':[{'id':k,'host':k+'.invalid'} for k in ('ok','fail','offline')]}))
config.chmod(0o600)
infra = root / 'infra.json'
infra.write_text(json.dumps(dict(vpsRegistry=[], macosIpByHost={}, catalog=dict(
    retiredEndpointIds=[], endpointOrder=[], macosDirectEndpointOrder=[], macosRelayFallbackOrder=[], subscriptionEndpointOrder=[]))))
for tool in ('ssh', 'curl'):
    fake = root / tool
    fake.write_bytes((Path(__file__).resolve().parent / 'engine_upgrade' / (tool + '.sh')).read_bytes())
    fake.chmod(0o700)


def request(path, body=None, status=200, cookie='admin'):
    c = http.client.HTTPConnection(address, timeout=10)
    headers = {'Cookie': 'vpn_panel_sid=' + cookie}
    if body is not None:
        headers['Content-Type'] = 'application/json'
    c.request('GET' if body is None else 'POST', '/api/admin/vps/' + path, body, headers)
    r = c.getresponse()
    data = r.read()
    c.close()
    assert r.status == status, (path, r.status, data)
    if status != 401:
        assert r.getheader('Content-Type') == 'application/json; charset=utf-8'
    return json.loads(data)


with subprocess.Popen([sys.argv[1], str(root), '0', 'https://example.org'], stdout=subprocess.PIPE,
                      env={'PATH': str(root), 'TMPDIR': str(root), 'BEZ_PANEL_DATABASE_URL': url,
                           'VPN_PANEL_INFRA_CONFIG': str(infra), 'VPN_PANEL_SMART_DNS_POLICY': str(root / 'policy'),
                           'VPN_PANEL_HEALTH_API_KEY': 'fixture', 'VPN_PANEL_SECURE_CONFIG': str(config)},
                      text=True) as proc:
    try:
        address = proc.stdout.readline().strip()
        assert address
        wanted = '{"version":" v2.0.0 "}'
        for engine in ('xray', 'sing-box'):
            for cookie in ('missing', 'user'):
                assert request(engine + '/check-update', None, 401, cookie) == {'error': 'unauthorized'}
                assert request(engine + '/update', wanted, 401, cookie) == {'error': 'unauthorized'}
        assert request('xray/check-update?vps=none', None, 400) == {'error': 'VPS not configured'}
        assert request('xray/update', '{}', 400) == {'error': 'version field required'}
        assert request("xray/update", "{", 500)["error"].startswith("Body is not valid JSON")
        assert request("xray/update", "null", 500)["error"] == "Cannot read properties of null (reading 'version')"
        assert request("sing-box/update", "{\"version\":42}", 500)["error"].startswith("TypeError:")
        assert request('sing-box/update', '{"version":"bad"}') == {'ok': False, 'error': 'Invalid version format'}
        commands = root / 'commands'
        assert not commands.exists()
        assert request('xray/check-update?vps=ok')['current_version'] == '1.0.0'
        assert request('sing-box/check-update')['releases'][0]['version'] == '2.0.0'
        assert request('xray/update', '{"version":"9.9.9"}')['error'] == 'Release asset not found for xray 9.9.9'
        assert 'mkdir' not in commands.read_text()
        def reset(mode, active=True):
            commands.write_text('')
            (root / 'mode').write_text(mode + '\n')
            for name in ('running', 'installed', 'backup', 'waiting'):
                (root / name).unlink(missing_ok=True)
            if active:
                (root / 'running').touch()

        def upgrade(mode, active=True, engine='xray'):
            reset(mode, active)
            result = request(engine + '/update', wanted)
            log = commands.read_text()
            assert ' | head' not in log and ' | grep' not in log, log
            return result, log

        for mode in ('wrong', 'other', 'broken', 'partial'):
            reset(mode)
            result = request('xray/update', wanted)
            log = commands.read_text()
            assert not result['ok'] and 'systemctl stop' not in log, (mode, result, log)
            assert 'install -m' not in log and '.restore_' not in log
            assert (root / 'running').exists()

        for mode in ('invalid', 'start-fail', 'probe-fail', 'died', 'mismatch', 'read-fail'):
            result, log = upgrade(mode)
            assert not result['ok'] and 'recovery failed' not in result['error'], (mode, result)
            assert not (root / 'installed').exists() and (root / 'running').exists(), log
            assert '.restore_' in log and 'rm -rf' in log
            if mode in ('start-fail', 'probe-fail'):
                assert log.index('systemctl start') < log.rindex('systemctl stop') < log.index('.restore_')

        for mode in ('restore-fail', 'restart-fail'):
            result, log = upgrade(mode)
            assert not result['ok'] and 'recovery failed' in result['error'] and 'start failed' in result['error'], result

        result, log = upgrade('mismatch', False, 'sing-box')
        assert not result['ok'] and 'systemctl start' not in log
        assert not (root / 'installed').exists() and not (root / 'running').exists()
        result, log = upgrade('cleanup')
        assert result['ok'] and (root / 'running').exists() and (root / 'installed').exists()
        assert '.restore_' not in log and 'unzip -oq' in log and 'cleanup failed' in result['warning']
        result, log = upgrade('normal', False, 'sing-box')
        assert result == dict(ok=True, old_version='1.0.0', new_version='2.0.0')
        assert 'tar -xzf' in log and 'systemctl stop' not in log and 'systemctl start' not in log

        reset('overlap')
        with ThreadPoolExecutor(1) as pool:
            first = pool.submit(request, 'xray/update?vps=ok', wanted)
            for _ in range(200):
                if (root / 'waiting').exists():
                    break
                time.sleep(.01)
            assert (root / 'waiting').exists()
            second = request('sing-box/update', wanted)
            assert not second['ok'] and 'in progress' in second['error']
            (root / 'release').touch()
            assert first.result()['ok']
        assert commands.read_text().count('mkdir ') == 1
        (root / 'offline').touch()
        assert request('xray/check-update', None, 500)['error'] == 'Error: SSH connection failed'
        print('Four routes passed: auth, versions, overlap, partial backup, post-start failure, recovery, cleanup, inactive upgrade')
    finally:
        proc.terminate()
