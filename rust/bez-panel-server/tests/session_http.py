"""Run with pg_virtualenv python3 tests/session_http.py target/release/bez-panel-server."""
import hashlib
import json
import socket
from pathlib import Path
import http.client
import os
import subprocess
import sys
import time
from urllib.parse import quote


def sql(query):
    return subprocess.check_output(['psql', '-XAtq', '-v', 'ON_ERROR_STOP=1', '-c', query], text=True).strip()


def request(path, data=None, cookie='', mime='application/x-www-form-urlencoded', extra=None):
    client = http.client.HTTPConnection(address, timeout=10)
    client.request('GET' if data is None else 'POST', path, data, {'Cookie': cookie, 'Content-Type': mime, **(extra or {})})
    r = client.getresponse()
    body = r.read()
    client.close()
    return r.status, r.getheader('Location'), r.getheader('Set-Cookie'), body


env = os.environ
assert 'pg_virtualenv.' in env['PGSYSCONFDIR'] and 'regress' in sql('show cluster_name')
password = hashlib.scrypt(b'p+ss', salt=b'0'*32, n=16384, r=8, p=1).hex()
policy = Path(env['PGSYSCONFDIR'])/'rules.json'
policy.write_text('{"rules":[]}')
from http_fixture import setup_panel
setup_panel()
sql(f"""insert into accounts(login,role,display_name,password_hash)
select role,role,'Demo','scrypt${'0'*32}${password}' from (values ('user'),('admin')) t(role);
insert into smart_dns_clients(account_id,client_id) values(1,'demo'),(2,'other');
insert into vpn_clients(account_id,xray_uuid) select id,gen_random_uuid() from accounts;
insert into endpoints(id,label,kind,address,port,profile_id) values('a','A','vless','a.invalid',443,'a');""")
url = f"postgres://{env['PGUSER']}:{quote(env['PGPASSWORD'], safe='')}@127.0.0.1:{env['PGPORT']}/postgres"
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0))
    port = sock.getsockname()[1]
with subprocess.Popen([sys.argv[1], '.', '0', 'https://example.org'], stdout=subprocess.PIPE,
                      env={**env, 'BEZ_PANEL_DATABASE_URL': url,'VPN_PANEL_HEALTH_API_KEY':'test-key',
                           'VPN_PANEL_INTERNAL_SYNC_HOST':'127.0.0.1','VPN_PANEL_INTERNAL_SYNC_PORT':str(port),
                           'VPN_PANEL_SMART_DNS_POLICY':str(policy)}, text=True) as process:
    try:
        address = process.stdout.readline().strip()
        assert address and request('/login')[0] == 200, 'missing login page'
        sync = '/api/internal/smart-dns/clients'
        key = {'Authorization':'Bearer test-key'}
        assert request(sync)[0]==401
        doc = json.loads(request(sync,extra=key)[3])
        public = address
        address = f'127.0.0.1:{port}'
        assert request('/login')[0]==404 and request(sync)[0]==401
        assert json.loads(request(sync,extra=key)[3])['policy']==doc['policy']
        address = public
        assert doc['ok'] and doc['generatedAt'].endswith('Z')
        assert [c['clientId'] for c in doc['clients']]==['demo','smart-demo']
        assert [c['mode'] for c in doc['clients']]==['non_ru_via_proxy','smart']
        assert any(r['id']=='openai-us:suffix:chatgpt.com' for r in doc['policy']['rules'])
        assert len(doc['policy']['revision'])==64
        # A home gateway may name the person whose rules it puts first.
        sql("""insert into shared_policies(account_id,id,policy) values(1,'0123456789AB',
            '{"sites":{"own.example":"proxy"},"groups":[]}')""")
        def home(author):
            code,_,_,body = request(f'{sync}?author={author}',extra=key)
            return code, json.loads(body)['policy'] if code==200 else None
        code, own = home('0123-4567-89AB')
        assert code==200 and own['revision']!=doc['policy']['revision']
        assert any(r['text']=='own.example' and r['through']==['vpn2'] for r in own['rules'])
        assert home('ZZZZ-ZZZZ-ZZZZ')==(200,doc['policy']) and home('nobody')[0]==400
        sql('update shared_policies set policy=null')
        assert home('0123-4567-89AB')==(200,doc['policy'])
        sql('update vpn_clients set enabled=false')
        assert json.loads(request(sync,extra=key)[3])['clients']==[]
        policy.write_text('{')
        assert request(sync,extra=key)[0]==503
        health = '/api/admin/endpoint-health'
        payload = json.dumps({'results':[{'endpoint':'a','pass':3,'speed_mbps':16.5},{'endpoint':'b','error':'offline'}]})
        assert request(health)[0] == 401
        assert request(health, extra={'Accept':'text/html'})[:2] == (302,'/admin')
        assert request(health,payload,'','application/json')[0] == 401
        result = request(health,payload,'','application/json',{'Authorization':'Bearer test-key'})
        assert result[0]==200 and json.loads(result[3])=={'ok':True,'updated':2}
        assert sql('select count(*) from endpoint_health') == '1'
        for role, target in [('user', '/account'), ('admin', '/admin')]:
            path = f'/api/{role}/login'
            other = 'admin' if role == 'user' else 'user'
            assert request(path, f'login={other}&password=p%2Bss')[:3] == (401, None, None)
            assert request(path, f'login={role}&password=bad')[0] == 401
            result = (request(path, 'login=user&password=p%2Bss') if role == 'user' else
                      request(path, '{"login":"admin","password":"p+ss"}', '', 'application/json'))
            assert result[:2] == (302, target), result[:2]
            assert all(flag in result[2] for flag in ['Secure','HttpOnly','SameSite=Strict','Max-Age=2592000','Path=/'])
            cookie = result[2].split(';')[0]
            assert cookie.startswith('vpn_panel_sid=') and len(cookie.split('=')[1]) == 48
            assert sql("select count(*) from sessions where expires_at between now()+interval '29 days' and now()+interval '30 days'") == '1'
            assert request('/login', cookie=cookie)[0] == (302 if role == 'user' else 200)
            assert request(health,payload,cookie,'application/json')[0] == (403 if role=='user' else 200)
            response = request(health,cookie=cookie)
            if role == 'admin':
                entry, = json.loads(response[3])['health']
                assert entry['endpoint_id']=='a' and entry['speed_mbps']=='16.5' and entry['pass_count']==3
                assert entry['checked_at'].endswith('Z') and entry['sites']==[]
            else:
                assert response[0]==401
            sql('update accounts set enabled=false')
            assert request('/login', cookie=cookie)[0] == 200
            assert request(path, f'login={role}&password=p%2Bss')[0] == 401
            sql('update accounts set enabled=true; update sessions set expires_at=now()')
            assert request('/login', cookie=cookie)[0] == 200
            logout = request('/api/logout', '', cookie)
            assert logout[:2] == (302, '/login') and 'Max-Age=0' in logout[2]
            assert sql('select count(*) from sessions') == '0'
    finally:
        process.terminate()

# Telemetry brings its own tables, and its trouble never stops the panel.
event = {'schemaVersion':1,'eventId':'ev1','runId':'qa','sequence':1,'timestamp':'2026-12-26T12:00:00.000Z',
                    'type':'run_started','profile':'health','payload':{},
                    'target':{'id':'mac','client':'xray','accessMethod':'socks-proxy','hostRole':'mac','wireMethod':'wifi',
                              'networkClass':'external-wireless'}}
def start(event=event):
    """Starts the panel. Gives its page, its answer to an event, and whether it complained."""
    global address
    began = time.monotonic()
    process = subprocess.Popen([sys.argv[1], '.', '0', 'https://example.org'], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               env={**env, 'BEZ_PANEL_DATABASE_URL':url,'VPN_PANEL_HEALTH_API_KEY':'test-key',
                                    'VPN_PANEL_SMART_DNS_POLICY':str(policy)}, text=True)
    try:
        address = process.stdout.readline().strip()
        assert address and time.monotonic()-began < 9, 'the panel waits for telemetry'
        status = event and request('/api/telemetry/vpn-tests/events',json.dumps(event),'','application/json',{'Authorization':'Bearer test-key'})[0]
        page = request('/login')[0]
    finally:
        process.terminate()
    return page, status, 'telemetry tables are not ready' in process.communicate()[1]


def count():
    return sql('select count(*) from vpn_test_events')


assert count()=='0', 'the first start made no tables'
assert start()==(200,202,False) and count()=='1'
assert start()==(200,202,False) and count()=='1', 'the rows are kept'
holder = subprocess.Popen(['psql','-XAtq','-c','begin','-c','lock table vpn_test_events','-c','select 1','-c','select pg_sleep(60)'],
                          stdout=subprocess.PIPE, text=True)
assert holder.stdout.readline().strip()=='1'
assert start(None)==(200,None,True), 'somebody holds the table'
sql("select pg_terminate_backend(pid) from pg_stat_activity where query like '%pg_sleep%' and pid<>pg_backend_pid()")
holder.communicate()
sql("drop table vpn_test_runs; create table vpn_test_runs(run_id text primary key); insert into vpn_test_runs values('kept')")
assert start({**event,'eventId':'ev2','sequence':2})==(200,503,True), 'a damaged table'
assert sql('select run_id from vpn_test_runs')=='kept' and count()=='1'
