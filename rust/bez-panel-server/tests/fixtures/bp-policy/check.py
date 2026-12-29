"""From repo root: pg_virtualenv python3 .../check.py path/to/bp-policy"""
import http.server, json, os, pathlib, subprocess, sys, tempfile, threading

assert os.environ['PGDATABASE'] == 'postgres' and 'PGPORT' in os.environ
token = 'DEMO-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL'
uuid = '00000000-0000-4000-8000-000000000001'
class Plain(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        self.send_response(200 if self.path == f'/sub/{token}/plain' else 404)
        self.send_header('routing', 'fixture')
        self.end_headers()
        self.wfile.write(f'vless://{uuid}@example.org?pbk=k&sid=ab&sni=ya.ru&flow=xtls-rprx-vision#Test%20DE'.encode())

with tempfile.TemporaryDirectory() as tmp, http.server.HTTPServer(('127.0.0.1', 0), Plain) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    root = pathlib.Path(tmp)
    policy, catalog, relay = (root / x for x in ('policy','catalog','relay'))
    for cmd in ('node','systemctl','service'):
        stub = root / cmd
        stub.write_text('#!/bin/sh\ntouch "$TRAP"; exit 99\n')
        stub.chmod(0o700)
    env = dict(os.environ, PATH=tmp+':/usr/bin:/bin', TRAP=str(root/'called'),
               VPN_PANEL_SMART_DNS_POLICY=str(policy), VPN_PANEL_RESTRICTED_SERVICES_CATALOG=str(catalog),
               DATABASE_URL='postgresql://localhost:'+os.environ['PGPORT']+'/postgres')
    def run(*args, code=0):
        p = subprocess.run([sys.argv[1], *args], env=env, capture_output=True, text=True)
        assert p.returncode == code and token not in p.stdout+p.stderr, (p.stdout,p.stderr)
        return p.stdout+p.stderr
    sync = 'sync:restricted-service-policy'
    catalog.write_bytes(pathlib.Path('vpn-testing/restricted-services.json').read_bytes())
    policy.write_text('{"rules":[]}')
    assert 'unified rules' in run(sync)
    before = policy.stat().st_ino, policy.read_bytes()
    assert any(r['id'].startswith('restricted:') for r in json.loads(before[1])['rules'])
    run(sync)
    catalog.write_text('{}')
    run(sync,code=1)
    assert before == (policy.stat().st_ino, policy.read_bytes())
    run('check:subscription',code=2)
    subprocess.run(['psql','-X','-v','ON_ERROR_STOP=1'],check=True,input=f'''
    create table accounts as select 1 id,'test' login;
    create table vpn_clients as select 1 id,1 account_id,'{uuid}'::uuid xray_uuid,true enabled;
    create table subscription_tokens as select 1 client_id,'{token}' token,true enabled;
    create table client_profiles as select 1 client_id,'smart-de-relay' endpoint_id;
    create table endpoints as select 'smart-de-relay' id,'Test DE' label,'example.org' address,443 port,
    'vless-reality' kind,1 sort_order,'{{"short_id":"ab","public_key":"k","sni":"ya.ru"}}'::jsonb config;
    '''.encode())
    rows = [dict(tag=f'{mode}-{country}-relay',settings=dict(clients=[dict(id=uuid)]),
                 streamSettings=dict(realitySettings=dict(shortIds=['ab'],serverNames=['ya.ru'])))
            for mode in ('smart','full') for country in ('de','us')]
    args = ('check:subscription','--token='+token,f'--base-url=http://127.0.0.1:{server.server_port}',f'--xray-config={relay}')
    relay.write_text(json.dumps(dict(inbounds=rows)))
    assert 'CONSISTENCY CHECK OK' in run(*args)
    relay.write_text(json.dumps(dict(inbounds=rows[1:])))
    assert 'smart-de-relay: missing' in run(*args,code=1)
    assert not (root/'called').exists()
    print('PASS: policy write/no-op/rejection, subscription OK/missing relay/usage, no Node or restart')
