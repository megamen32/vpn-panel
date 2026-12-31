"""pg_virtualenv python3 tests/accounts_http.py target/release/bez-panel-server"""
import http.client
import base64
import json
import os
from pathlib import Path
from http_fixture import setup_panel
import subprocess
import sys
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
from threading import Thread
from urllib.parse import quote
from runtime_matrix import check_routes, internal_address


def sql(query):
    return subprocess.check_output(['psql','-XAtq','-v','ON_ERROR_STOP=1','-c',query],text=True).strip()


def call(path, data=None, method=None, cookie='root', expected=200,key=''):
    c=http.client.HTTPConnection(address,timeout=10)
    form=isinstance(data,str)
    c.request(method or ('GET' if data is None else 'POST'),'/api/'+path,
              data if form or data is None else json.dumps(data),
              {'Cookie':'vpn_panel_sid='+cookie,'Authorization':'Bearer '+key,'Content-Type':'application/x-www-form-urlencoded' if form else 'application/json'})
    r=c.getresponse()
    result=r.read()
    c.close()
    assert r.status==expected, (path,r.status,expected)
    return json.loads(result) if result and expected==200 else r.getheader('Location')


env=os.environ
assert 'pg_virtualenv.' in env['PGSYSCONFDIR'] and 'regress' in sql('show cluster_name')
setup_panel()
sql((Path(__file__).resolve().parents[1]/'src/telemetry_migration.sql').read_text())
sql("""insert into accounts(login,display_name,password_hash,role) values ('root','Admin','none','admin');
insert into sessions(id,account_id,expires_at) values ('root',1,now()+interval '1 hour');
insert into endpoints(id,label,kind,address,port,profile_id,enabled,sort_order,config)
values('active','a','vless','example.org',443,'a',true,1,'{}'),('extra','b','vless','example.org',444,'b',false,2,'{}');
insert into endpoint_health(endpoint_id,pass_count) values('active',3);""")
url=f"postgres://{env['PGUSER']}:{quote(env['PGPASSWORD'],safe='')}@127.0.0.1:{env['PGPORT']}/postgres"
secure=Path(env['PGSYSCONFDIR'])/'secure.json'
plan=secure.with_name('test-plan.json')
plan.write_text(json.dumps({'testTargets':[{'id':'qa','engine':'xray'},{'id':'other'}],'httpChecks':[]}))
plan_link=secure.with_name('plan-link.json')
plan_link.symlink_to(plan)
rendered=secure.with_name('rendered.json')
fixture=secure.with_name('nodes.json')
fixture.write_text(json.dumps(dict(nodes=[dict(id=k,enabled=k!='disabled',address='localhost',kind='vless',port=443) for k in ['smart-us-relay','de-test','disabled']],vps_list=[dict(label='Germany',host='192.0.2.2')],server_configs={'regional-relays':dict(geo_auto_enabled=True)})))
fixture.chmod(0o600)
infra=secure.with_name('infra.json')
orders=['endpointOrder','subscriptionEndpointOrder','macosDirectEndpointOrder','macosRelayFallbackOrder']
infra.write_text(json.dumps(dict(app=dict(certificateZone='example.com'),regionalRelays=dict(address='192.0.2.17'),catalog=dict(retiredEndpointIds=[],**{k:[] for k in orders}),macosIpByHost={},routing=dict(controlDirectCidrs=['192.0.2.1/32']),smartEdgePresets={k:dict(capabilities=dict(lanEgress=True,lanBalancerTag=k,publicDnsEdge=k=='vusa')) for k in ['vusa','lan']})))
draft=secure.with_name('service-catalog.json')
draft.write_text(json.dumps(dict(schemaVersion=2,updatedAt='2026-01-01T00:00:00Z',description='QA',services=[dict(id='qa',label='QA',workIn='both',routeTo=dict(kind='direct'),domains=[dict(match='exact',value='qa.example.org')])])))
subprocess.run([sys.argv[1],'render-test-plan',rendered,plan_link],env={**env,'VPN_PANEL_INFRA_CONFIG':str(infra),'VPN_PANEL_SECURE_CONFIG':str(fixture)},check=True)
view=json.loads(rendered.read_text())
assert view['testTargets']==json.loads(plan.read_text())['testTargets']
assert [item['id'] for item in view['endpointCatalog']]==['smart-us-relay','de-test','fi-helsinki-relay']
assert view['endpointExpectations']=={'smart-us-relay':dict(mode='smart',region='US'),'de-test':dict(mode='diagnostic',region='DE',exitIp='192.0.2.2'),'fi-helsinki-relay':dict(mode='full',region='FI')}
hook=secure.with_name('cert.py')
hook.write_text('''import sys,os,json
assert os.environ['SWEB_ZONE']=='example.com'
assert sys.argv[2:]==['_acme-challenge.qa','test_1']
print(json.dumps({'ok':True,'verb':sys.argv[1]}))
''')
recommendations=secure.with_name('recommendations.json')
policy_file=secure.with_name('policy.json')
policy_alias=secure.with_name('smart-dns-policy.json')
policy_alias.symlink_to(policy_file)
deploy=secure.with_name('apply.sh')
deploy.write_text('''set -eu
test "$1" = --apply-policy
r=$VPN_PANEL_EXPECTED_POLICY_REVISION
printf 'POLICY_RECEIPT {"revision":"%s","targets":{"haos":{"appliedPolicyRevision":"%s"},"standby":{"appliedPolicyRevision":"%s"}}}\\n' "$r" "$r" "$r"
''')
export=[sys.argv[1],'export-smart-dns-policy','--file',str(policy_file)]
assert subprocess.run(export,capture_output=True).returncode!=0
policy_file.write_text(json.dumps(dict(rules=[dict(id='check',text='qa.example.org',match='exact',through=['vpn2'],conditions=['internalDns','vpn'])])))
exported=json.loads(subprocess.check_output(export))
assert subprocess.check_output(export+['--revision'],text=True).strip()==exported['revision']
secure.write_text(json.dumps(dict(nodes=[dict(id='active',label='a',kind='vless',address='example.org',port=443,profiles=['a'])],vps=dict(host='Legacy.invalid'),defaults=dict(flow='vision',sni='example.org',fingerprint='chrome'),happ=dict(provider_code='fixture'))))
secure.chmod(0o600)
def subscription(token,fmt,device='first',expected=200,*,gift=False):
    c=http.client.HTTPConnection(address,timeout=15)
    c.request('GET','/sub/'+token+'/'+fmt,headers={'hwid':device})
    r=c.getresponse()
    b=r.read()
    c.close()
    assert r.status==expected,(fmt,r.status)
    if gift:
        return b, dict(r.getheaders())
    if expected==200 and not fmt.startswith(('sing-box','clash','xray-json')):
        assert r.getheader('providerid')=='fixture' and r.getheader('profile-title')=='BezVPN'
        assert r.getheader('announce').startswith('base64:')
    return b,r.getheader('routing')
gateway_calls=[]
class Gateway(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def handle_request(self):
        body=self.rfile.read(int(self.headers.get('Content-Length',0)))
        gateway_calls.append((self.command,self.path,json.loads(body) if body else None))
        if self.path.startswith(('/api/','/remote/')):
            assert 'auth_key=sample' in self.path and 'provider_code=fixture' in self.path
            self.send_response(200);self.end_headers()
            self.wfile.write(json.dumps(dict(rc=1,id=123,install_code='fixture',data=[{'hwid':'device','device_name':'phone'}])).encode())
            return
        assert self.headers['X-Edge-Auth-Token']=='test-only'
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(dict(ok=True,now=1000,ttlMs=10000,allowed=[dict(ip='203.0.113.1',until=11000,source='<test>')])).encode())
    do_GET=do_POST=do_DELETE=handle_request
gateway=HTTPServer(('127.0.0.1',0),Gateway)
infra.write_text(json.dumps(dict(**json.loads(infra.read_text()),networkMap=dict(publicDnsHost='dns.example.com',routerHost='invalid',routerAddress='192.0.2.1',serverAddress='192.0.2.2',serverLabel='QA',resolverAddress='127.0.0.1',backupResolverAddress='127.0.0.1',services=[],dnsChecks=[],paths=[]),vpsRegistry=[dict(label='Edge',publicIp='192.0.2.4',password='omit-qa',sshHost='omit-qa')])))
matrix=secure.with_name('matrix.sh')
matrix.write_text('''set -eu
if test -z "${TARGETS:-}"; then
  test "$HEALTH_APPLY_PROFILES" = 0 && test "$RENDER_TEST_PLAN" = 0 || exit 6
  echo 'EP:active TG:200 MS:81 SPEED:12.5 EXIT:192.0.2.1'
  exit 0
fi
test "$TARGETS" = other && test "$CHECKS" = telegram && test "$ENDPOINTS" = active || exit 4
test "$DIAGNOSTIC_SUBSCRIPTION" = 1 && test -n "$VPN_TOKEN" && test "$HEALTH_API_KEY" = synthetic || exit 5
sleep 0.3
test "$PROFILE" = quick
''')
Thread(target=gateway.serve_forever,daemon=True).start()
host, port = internal_address()
pending = Path(str(policy_file)+'.delivery.json')
pending.write_text('{}')
with subprocess.Popen([sys.argv[1],'.','0','https://example.org'],stdout=subprocess.PIPE,text=True,
                      env={**env,'BEZ_PANEL_DATABASE_URL':url,'VPN_PANEL_FULL_ACCESS_LOGINS':'other, owner','VPN_PANEL_HEALTH_API_KEY':'synthetic','MACOS_CONFIG_TOKEN':'test-mac',
                           'VPN_PANEL_BEZ_RECOMMENDATIONS_PATH':str(recommendations),
                           'VPN_PANEL_SMART_DNS_POLICY':str(policy_alias),
                           'VPN_PANEL_TEST_PLAN':str(plan_link),
                           'VPN_PANEL_SERVICE_CATALOG':str(draft),
                           'VPN_PANEL_DEFAULT_AUTHOR':'k7qm4txd9r2h',
                           'VPN_PANEL_INFRA_CONFIG':str(infra),'VPN_PANEL_ROUTER_HOST':'',
                           'VPN_PANEL_MATRIX_SCRIPT':str(matrix),
                           'VPN_PANEL_QUICK_SCRIPT':str(matrix),'VPN_PANEL_HEALTH_SCRIPT':str(matrix),
                           'VPN_PANEL_CERT_HOOK_API_KEY':'qa-cert','VPN_PANEL_CERT_SCRIPT':str(hook),
                           'VPN_PANEL_HAOS_POLICY_SCRIPT':str(deploy),
                           'VPN_PANEL_INTERNAL_SYNC_HOST':host,'VPN_PANEL_INTERNAL_SYNC_PORT':str(port),
                           'VPN_PANEL_SMART_DNS_DELIVERY_STATUS':str(pending),
                           'BEZ_NATIVE_RUNTIMES_DIR':str(secure.parent),'BEZ_RELEASES_DIR':str(secure.parent),
                           'SMART_DNS_TOKEN':'test-only','SMART_DNS_URL':'http://127.0.0.1:'+str(gateway.server_port),
                           'BEZ_BOOTSTRAP_DIR':str(secure.parent),'BEZ_CLIENT_VERSION':'1.4.0','BEZ_DESKTOP_INSTALLERS_DIR':str(secure.parent),
                           'VPN_PANEL_SECURE_CONFIG':str(secure),'BEZ_TEST_RESULTS_ROOT':env['PGSYSCONFDIR']}) as proc:
    try:
        address=proc.stdout.readline().strip()
        check_routes(address, (host, port))
        for _ in range(100):
            if json.loads(pending.read_text()).get('state') == 'applied':
                break
            time.sleep(.05)
        assert json.loads(pending.read_text())['desiredRevision'] == exported['revision']
        assert json.loads(pending.read_text())['state'] == 'applied'
        pending.unlink()
        assert json.loads(secure.read_text())['vps_list'][0]['id']=='legacy-invalid'
        assert sql("select sort_order from endpoints where id='active'")=='0'
        users='admin/users'
        probe='admin/probe/'
        call(probe+'status',cookie='absent',expected=401)
        call(probe+'run?node=no',{},expected=400)
        call(probe+'run?engine=no',{},expected=400)
        assert call(probe+'status')=={'status':'idle'}
        directory=secure.parent/'vpn-testing'
        results=directory/'results'
        results.mkdir(parents=True,exist_ok=True)
        for n in [1,3,2]:
            (results/f'qa-mac-{n}.json').write_text(json.dumps({'timestamp':f'2026-01-0{n}T00:00:00Z'}))
        (results/'bad-mac-data.json').write_text('broken')
        assert call(probe+'results?node=mac&limit=1')=={'total':3,'results':[{'timestamp':'2026-01-03T00:00:00Z','_filename':'qa-mac-3.json'}]}
        (directory/'probe.sh').write_text('''set -eu
test "$1" = --node=mac && test "$2" = --engine=both || exit 5
test -z "${VPN_PANEL_CERT_HOOK_API_KEY:-}" || exit 6
sleep 0.4
echo started
echo finished >&2
exit 7
''')
        started=call(probe+'run?node=mac&engine=both',{})
        assert started['pid']==call(probe+'status')['pid']
        call(probe+'run',{},expected=409)
        c=http.client.HTTPConnection(address,timeout=10)
        c.request('GET','/api/'+probe+'logs',headers={'Cookie':'vpn_panel_sid=root'})
        stream=c.getresponse()
        assert stream.getheader('Content-Type').startswith('text/event-stream')
        messages=[json.loads(line[5:]) for line in stream.read().splitlines() if line.startswith(b'data:')]
        assert messages[-1]=={'type':'done','status':7},messages
        assert {'[OUT] started','finished'} <= {s for m in messages for s in m.get('logs',[])}
        assert call(probe+'status')=={'status':'idle'}
        target='admin/endpoint-health/targets/'
        call(target+'qa',{'enabled':False},'PATCH',cookie='absent',expected=401)
        call(target+'qa',{'enabled':'false'},'PATCH',expected=400)
        call(target+'unknown',{'enabled':False},'PATCH',expected=404)
        assert call(target+'qa',{'enabled':False},'PATCH')=={'target':{'id':'qa','enabled':False}}
        assert plan_link.is_symlink() and json.loads(plan.read_text())=={'testTargets':[{'id':'qa','engine':'xray','enabled':False},{'id':'other'}],'httpChecks':[]}
        call(users,cookie='absent',expected=401)
        assert call(users)=={'users':[]}
        allow='admin/smart-dns/allowlist'
        call(allow+'/add','ip=203.0.113.1',cookie='absent',expected=401)
        assert not gateway_calls
        assert call(allow+'/add','ip=203.0.113.1&ttlHours=2&source=auto',expected=302)=='/'+allow
        assert gateway_calls[-1]==('POST','/edge-allowlist',dict(ip='203.0.113.1',ttlMs=7200000,source='auto'))
        c=http.client.HTTPConnection(address,timeout=10)
        c.request('GET','/'+allow,headers={'Cookie':'vpn_panel_sid=root'})
        r=c.getresponse();html=r.read().decode();c.close()
        assert r.status==200 and '203.0.113.1' in html and '&lt;test&gt;' in html and '<test>' not in html
        assert call(allow+'/remove','ip=203.0.113.1',expected=302)=='/'+allow
        assert gateway_calls[-1][:2]==('DELETE','/edge-allowlist?ip=203.0.113.1')
        call('admin/geo-auto/status',cookie='absent',expected=401)
        geo=call('admin/geo-auto/status')
        assert [g['id'] for g in geo['groups']]==['US','DE','FI','WORLD']
        assert all('candidates' in g and 'latency' in g for g in geo['groups'])
        def page(path,cookie='root',expected=200):
            c=http.client.HTTPConnection(address,timeout=10)
            c.request('GET',path,headers={'Cookie':'vpn_panel_sid='+cookie,'Accept':'text/html'})
            r=c.getresponse()
            text=r.read().decode()
            c.close()
            assert r.status==expected,(path,r.status)
            return text
        # Which devices lag: only consenting ones by name, the others as a number.
        page('/admin/devices',cookie='absent',expected=302)
        page('/admin/tests',cookie='absent',expected=302)
        page('/admin/network',cookie='absent',expected=302)
        api='admin/service-catalog'
        call(api+'/plan',cookie='absent',expected=401)
        preview=call(api+'/plan')
        assert preview['routeCount']==1 and preview['status']=='ready'
        form='serviceId=qa&workInLan=on&workInExternal=on&enabled=on&routeKind=vps-pool&revision='+preview['draftRevision']+'&allowedVpsIds='
        for bad in ['lan','unknown','vusa&allowedVpsIds=vusa','vusa&serviceId=qa']:
            call(api,form+bad,expected=400)
        assert call(api,form+'vusa',expected=303)=='/admin/smart-dns#service-catalog'
        call(api,form+'vusa',expected=409)
        blocked=call(api+'/plan')
        assert blocked['status']=='blocked' and blocked['routeCount']==0 and blocked['diagnostics']==[dict(serviceId='qa',scope='lan',domain='qa.example.org',code='lan-exact-proxy-unrepresentable')]
        network=page('/admin/network')
        assert 'omit-qa' not in network and 'Схема сети' in network
        snapshot=json.loads(network.split('id="network-data">',1)[1].split('</script>',1)[0])
        assert snapshot['status']['router']['reachable']==False and snapshot['status']['edges'][0]['id']=='active'
        original=plan.read_bytes()
        plan.write_text(json.dumps({'testTargets':[dict(id='qa',label='<LAN>',mode='native',enabled=False)],'httpChecks':[dict(id='telegram',label='TG',url='https://example.org',enabled=False)]}))
        center=page('/admin/tests')
        assert '&lt;LAN&gt;' in center and '<LAN>' not in center and 'Resume' in center
        assert 'data-test-check-id="telegram" checked disabled' in center and 'data-test-endpoint-id="active"' in center
        assert 'loadProbeResults()' in center and 'openEndpointDetail' in center and 'No completed endpoint checks' in center
        plan.write_bytes(original)
        sql("""insert into accounts(login,display_name,password_hash,role) values('lag','Отстающий <b>','none','user'),('silent','Молчащий','none','user'),('old','Давний','none','user');
        insert into bez_device_status(account_id,installation,state,last_seen)
          select id,'00000000-0000-4000-8000-000000000001'::uuid,'{"platform":"windows","arch":"x64","version":"1.3.0","lastError":{"code":"no-exit","mode":"vpn","at":"2026-12-24T10:00:00Z"}}'::jsonb,now() from accounts where login='lag'
          union all select id,'00000000-0000-4000-8000-000000000002'::uuid,'{"platform":"macos","version":"1.4.0"}'::jsonb,now()-interval '40 days' from accounts where login='old'""")
        versions=page('/admin/devices')
        for text in ['Сейчас раздаётся 1.4.0','Отстают: 1','Обновлены: 0','Неизвестно: 2','Отстающий &lt;b&gt;','Windows x64','серверы VPN не отвечали']:
            assert text in versions,text
        assert 'Молчащий' not in versions and 'Давний' not in versions
        # The next account of this test must still get number two.
        sql("delete from accounts where login in ('lag','silent','old'); select setval(pg_get_serial_sequence('accounts','id'),1)")
        check='admin/smart-dns/check?url=https%3A%2F%2FQA.example.org%2Fpath'
        call(check,cookie='absent',expected=401)
        checked=call(check)
        assert checked['policy']==exported and checked['result']['route']=='local-proxy'
        assert checked['result']['vpnRoute']=='vpn2' and checked['result']['publicRoute']=='direct'
        delivery='admin/smart-dns/delivery'
        assert call(delivery)['state']=='pending'
        saved=Path(str(policy_file)+'.delivery.json')
        receipt=dict(desiredRevision=exported['revision'],state='applied',targets={})
        saved.write_text(json.dumps(receipt))
        assert call(delivery)['state']=='failed'
        receipt['targets']={t:dict(appliedPolicyRevision=exported['revision']) for t in ['haos','standby']}
        saved.write_text(json.dumps(receipt))
        assert call(delivery)==receipt
        assert call('admin/xray-policy',{},expected=303)=='/admin/smart-dns'
        quick='admin/smart-dns/quick-vpn-route'
        change=dict(revision=exported['revision'],input='qa.example.org',mode='direct')
        assert call(quick,change,expected=303).endswith('#smart-dns-check')
        call(quick,change,expected=409)
        updated=call(check)['policy']
        assert updated['revision']!=exported['revision'] and 'updatedAt' in updated
        call('admin/smart-dns/apply',dict(revision=exported['revision']),expected=409)
        assert call('admin/smart-dns/policy',dict(revision=updated['revision'],rules=json.dumps(exported['rules'])),expected=302)=='/admin/smart-dns'
        assert call('admin/smart-dns/apply',dict(revision=exported['revision']),expected=303).endswith('#policy-delivery')
        for _ in range(100):
            result=call(delivery)
            if result['state']=='applied':break
            time.sleep(.02)
        assert result['state']=='applied' and result['desiredRevision']==exported['revision']
        assert call(users,'login=guest&displayName=Guest&password=demo&endpointIds=active&endpointIds=extra',expected=302)=='/admin'
        guest,=call(users)['users']
        sql("update accounts set login='owner' where id=2")
        for kind in ['check','benchmark']:
            path='admin/endpoint-health/'+kind
            call(path,{},cookie='absent',expected=401)
            for bad in [dict(targets=[]),dict(targets=['qa']),dict(targets=['unlisted']),dict(checks=['a;b']),dict(endpoints=[])]:
                call(path,bad,expected=400)
            selection=dict(targets=['other'],checks=['telegram'],endpoints=['active'])
            assert call(path,selection)['ok']
            call(path,selection,expected=409)
            for _ in range(100):
                state=call(path+'/status')
                if not state['running']: break
                time.sleep(.02)
            assert not state['running'] and bool(state['error'])==(kind=='benchmark'),state
            assert call(path,{})['ok']
            for _ in range(100):
                state=call(path+'/status')
                if not state['running']: break
                time.sleep(.02)
            assert state=={'running':False,'error':None},state
        assert sql("select latency_ms from endpoint_health where endpoint_id='active'").strip()=='81'
        sql("delete from endpoint_health; insert into endpoint_health(endpoint_id,pass_count) values('active',3)")
        sql("update accounts set login='guest' where id=2")
        def dashboard(cookie):
            c=http.client.HTTPConnection(address,timeout=10)
            c.request('GET','/admin',headers={'Cookie':'vpn_panel_sid='+cookie})
            r=c.getresponse(); html=r.read().decode(); c.close()
            assert r.status==200,r.status
            assert 'no-store' in r.getheader('Cache-Control','')
            return html
        sql("insert into sessions(id,account_id,expires_at) values ('viewer',2,now()+interval '1 hour')")
        call(probe+'run',{},cookie='viewer',expected=401)
        for cookie in ('absent','viewer'):
            login=dashboard(cookie)
            assert '/api/admin/login' in login and guest['token'] not in login
        sql("update accounts set display_name='<b>Guest</b>' where id=2")
        home=dashboard('root')
        page('/admin/users/2',cookie='viewer',expected=302)
        page('/admin/users/1',expected=404)
        detail=page('/admin/users/2')
        assert all(k in detail for k in ['&lt;b&gt;Guest&lt;/b&gt;', '/api/admin/users/2/update','/smart-dns/generate','/routing/toggle','/endpoint-scope','/install/bez-windows','/happ/create-install','name="endpointIds"'])
        assert '<b>Guest</b>' not in detail
        assert '&lt;b&gt;Guest&lt;/b&gt;' in home and '<b>Guest</b>' not in home
        assert all(k in home for k in ['/admin/users/2', '/sub/'+guest['token']+'/plain', '/install/bez-windows','name="endpointIds"','data-geo-group="WORLD"','DNS off','/api/admin/clients/grant-'])
        sql("update accounts set display_name='Guest' where id=2")
        assert guest['profiles']==['active','extra'] and len(guest['token'])==43
        assert call('user/login',{'login':'guest','password':'demo'},expected=302)=='/account'
        path=users+'/'+guest['account_id']
        cert='admin/cert/sweb'
        proof=dict(action='auth',subdomain='_acme-challenge.qa',value='test_1')
        call(cert,proof,cookie='absent',key='synthetic',expected=401)
        call(cert,proof,cookie='viewer',expected=403)
        for wrong in [dict(zone='example.net'),dict(action='list'),dict(subdomain='www'),dict(value='x;y')]:
            call(cert,{**proof,**wrong},expected=400)
        assert call(cert,proof,cookie='absent',key='qa-cert')['verb']=='add'
        assert call(cert,dict(proof,action='cleanup'))['verb']=='del'
        happ=path+'/happ/'
        call(happ+'create-install',{},cookie='viewer',expected=401)
        call(happ+'create-install',{},expected=400)
        config=json.loads(secure.read_text());config['happ'].update(auth_key='sample',base_url='http://127.0.0.1:'+str(gateway.server_port));secure.write_text(json.dumps(config))
        assert call(happ+'create-install',{})['deeplink']=='happ://install/fixture/fixture'
        call(happ+'create-install',{},expected=409)
        assert call(happ+'sync-hwids',{})['hwid_count']==1
        assert all(k in page('/admin/users/2') for k in ['happ://install/fixture/fixture','phone','/hwid/1/delete','happ_subscription-auto-update-enable'])
        assert call('admin/happ/sync-all-hwids',{})==dict(ok=True,synced=1,errors=0,total_installs=1)
        assert call(happ+'settings','happ_dns=true&happ_mode=smart',expected=302)=='/admin/users/2'
        assert call(happ+'push-settings',{})['command_id']==123
        assert gateway_calls[-1][2]['settings']==dict(dns=True,mode='smart')
        assert call(happ+'push-subscription',{})['command_id']==123
        assert gateway_calls[-1][2]['hwid']=='device'
        call(happ+'update-limit',{'installLimit':101},expected=400)
        assert call(happ+'update-limit',{'installLimit':3})['install_limit']==3
        assert call(happ+'toggle-status',{})['new_status']==5
        assert call(happ+'toggle-status',{})['new_status']==10
        call('admin/users/1/happ/hwid/1/delete',{},expected=404)
        assert call(happ+'hwid/1/delete',{})['ok'] and sql('select count(*) from happ_hwids')=='0'
        sql("insert into sessions(id,account_id,expires_at) values('guest',2,now()+interval '1 hour')")
        call(path+'/rotate-token',{},cookie='guest',expected=401)
        assert call(path+'/rotate-token',{})['token']!=guest['token']
        assert sql('select count(*) from subscription_tokens where enabled')=='1'
        for action,body in [('smart-dns/generate',{}),('smart-dns/toggle','enabled=false'),('routing/toggle','enabled=true')]:
            assert call(path+'/'+action,body,expected=302)=='/admin/users/2'
        call(path+'/endpoint-scope',{'scope':'working'})
        call(path,{'displayName':'Renamed','enabled':False},'PATCH')
        guest,=call(users)['users']
        assert guest['display_name']=='Renamed' and not guest['client_enabled'] and guest['profiles']==['active']
        assert guest['routing_enabled'] and guest['endpoint_scope']=='working' and not guest['smart_dns_enabled']
        call(path+'/update','enabled=true&password=new',expected=302)
        call('user/login',{'login':'guest','password':'new'},expected=302)
        for action,n in [('grant-all',2),('grant-working',1)]:
            assert call('admin/clients/'+action,{})=={'ok':True,'granted':n,'users':1,'endpoints':n}
        assert sql("select count(*) from endpoint_scope_events where application='bez-panel-server' and actor='admin-id:1 via bez-panel-server' and account_ids=array[2]::bigint[]")=='3'
        events='telemetry/vpn-tests/events'
        runs='admin/vpn-tests/runs'
        event=dict(schemaVersion=1,eventId='ev1',runId='qa',sequence=1,timestamp='2026-12-23T12:01:00.000Z',
                   type='endpoint_finished',profile='health',endpoint='active',payload={'eligible':True},
                   target=dict(id='mac',client='xray',accessMethod='socks-proxy',hostRole='mac',wireMethod='wifi',networkClass='external-wireless'))
        call(events,event,expected=401)
        call(events,{**event,'target':{**event['target'],'networkClass':'lan'}},expected=400,key='synthetic')
        for key in ['synthetic','test-mac']:
            call(events,event,expected=202,key=key)
        call(events,{**event,'eventId':'ev2','sequence':2,'type':'run_finished','payload':{}},expected=202,key='synthetic')
        assert call(runs+'?networkClass=lan')['total']==0
        data=call(runs+'?status=passed&endpoint=active')
        assert data['total']==1 and data['runs'][0]['summary']=={'total':1,'eligible':1,'errors':0}
        assert [r['sequence'] for r in call(runs+'/qa')['events']]==[1,2]
        call(runs+'/qa',cookie='',expected=401)
        call(runs+'?limit=0',expected=400)
        folder=Path(env['PGSYSCONFDIR'])/'bench-results'
        folder.mkdir()
        (folder/'ok.json').write_text('{"ok":true}')
        call(events,{**event,'eventId':'ev3','sequence':3,'payload':{'artifactPath':'bench-results/ok.json'}},expected=202,key='synthetic')
        assert call(runs+'/qa/artifact')=={'ok':True}
        call(events,{**event,'eventId':'ev4','sequence':4,'payload':{'artifactPath':'../outside'}},expected=202,key='synthetic')
        call(runs+'/qa/artifact',expected=403)
        summary='admin/vpn-tests/endpoints/active/summary'
        call(summary,cookie='',expected=401)
        call(summary+'?days=31',expected=400)
        sql("update vpn_test_events set event_timestamp=now() where run_id='qa'")
        sql("""update vpn_test_events set event_type='stage_finished',stage='telegram',payload='{"ok":true,"latency_ms":42,"mbps":2.25}' where event_id='ev3';
            update vpn_test_events set target_id='server',network_class='lan',payload='{"error":"fixture"}' where event_id='ev4'""")
        detail=call(summary+'?days=2')
        assert detail['summary']['score']==100 and detail['summary']['runnerErrors']==1
        assert [row['networkClass'] for row in detail['matrix']]==['external-wireless','lan']
        assert detail['matrix'][0]['stages'][0]['medianMs']==42 and detail['matrix'][1]['stages']==[]
        assert call(summary.replace('/active/','/empty/'))['summary']['totalObservations']==0
        sql("""update accounts set endpoint_scope='all',routing_enabled=true where id=2;
            update endpoints set kind='hysteria2' where id='active';
            update endpoints set enabled=true,config='{"query":{"type":"ws"}}' where id='extra';
            insert into client_profiles(client_id,endpoint_id) select id,'extra' from vpn_clients where account_id=2 on conflict do nothing;
            insert into happ_installs(account_id,install_code,install_limit) values(2,'fixture',1) on conflict(account_id) do update set install_limit=1""")
        token=sql('select token from subscription_tokens where enabled limit 1')
        subscription('missing','plain',expected=404)
        plain,route=subscription(token,'plain')
        assert plain.startswith(b'hy2://') and b'\nvless://' in plain and plain.endswith(b'\n')
        assert route.startswith('happ://routing/onadd/')
        assert base64.b64decode(subscription(token,'v2ray','second')[0])==plain
        assert subscription(token,'happ')[0]==route.encode()+b'\n'+plain
        # Private fixture data only; the Rust runtime reads updates without a restart.
        sql("""update accounts set subscription_gift =
            '{"name":"Тест","signature":"Тестовая подпись","hints":["Проверьте Wi-Fi."],
              "festive_through":"9998-12-31"}' where role='user'""")
        plain_with_gift, gift_headers = subscription(token,'plain',gift=True)
        assert plain_with_gift == plain and gift_headers['routing'] == route
        assert gift_headers['cache-control'] == 'no-store'
        def decode_gift(header):
            assert header.startswith('base64:')
            return base64.b64decode(header[7:]).decode()
        assert decode_gift(gift_headers['profile-title']) == '🎄 BezVPN'
        shared = json.loads(decode_gift(gift_headers['bez-gift-v1']))
        assert shared['greeting'] == 'С Новым годом, Тест!'
        happ_with_gift, happ_headers = subscription(token,'happ',gift=True)
        assert happ_with_gift == route.encode()+b'\\n'+plain
        assert 'bez-gift-v1' not in happ_headers
        assert decode_gift(happ_headers['announce']) == '\\n'.join(
            [shared['greeting'], shared['hint'], '— '+shared['signature']])
        _, missing_headers = subscription('missing','plain',expected=404,gift=True)
        assert 'bez-gift-v1' not in missing_headers
        sql("""update accounts set subscription_gift = jsonb_set(
            subscription_gift,'{festive_through}','"2020-01-01"') where role='user'""")
        _, expired_headers = subscription(token,'plain',gift=True)
        assert expired_headers['profile-title'] == 'BezVPN'
        assert 'festive_until_ms' not in json.loads(decode_gift(expired_headers['bez-gift-v1']))
        sql("update accounts set subscription_gift=null where role='user'")
        assert sql('select hwid from happ_hwids')=='first'
        sql("""update endpoints set config='{"public_catalog":true}' where id='active'""")
        call('user/links',expected=401)
        call(path+'/links',cookie='guest',expected=401)
        sql("insert into sessions(id,account_id,expires_at) values('self',2,now()+interval '1 hour')")
        links=call('user/links',cookie='self')
        assert links==call(path+'/links')
        assert links['subscription']=='https://example.org/sub/'+token+'/plain'
        assert links['links'][0]['url'].startswith('hysteria2://')
        def account_page(cookie,status):
            c=http.client.HTTPConnection(address,timeout=10)
            c.request('GET','/account',headers={'Cookie':'vpn_panel_sid='+cookie,'Accept':'text/html'})
            r=c.getresponse()
            assert r.status==status and r.getheader('Cache-Control')=='no-store',r.status
            if status==302: assert r.getheader('Location')=='/login'
            return r.read().decode()
        assert token not in account_page('root',302)
        html=account_page('self',200)
        assert links['subscription'] in html and 'hysteria2://' in html and 'Smart DNS' in html
        assert 'bezmac1.2.' in html and 'bezwin1.2.' in html and 'smart-dns.mobileconfig' not in html
        call(path+'/smart-dns/toggle','enabled=true',expected=302)
        assert '/sub/'+token+'/smart-dns.mobileconfig' in account_page('self',200)
        sql("update sessions set expires_at=now() where id='self'")
        assert token not in account_page('self',302)
        import hashlib,datetime
        installation='12345678-1234-4123-8123-123456789012'
        state=dict(platform='windows',version='1.4.2',running=True,profile='smart',connection='vpn')
        status=dict(installation=installation,state=state)
        call('user/bez-device-status',status,expected=401)
        call('user/bez-device-status',dict(status,state=dict(state,unknown=True)),expected=400,key=token)
        call('user/bez-device-status',status,expected=202,key=token)
        assert sql('select count(*) from bez_device_status')=='1'
        device='a'*64
        until=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(minutes=10)).strftime('%Y-%m-%dT%H:%M:%SZ')
        data=dict(status,deviceKey=device,consentUntil=until)
        poll='user/bez-support/poll'
        assert call(poll,data,key=token)=={'request':None}
        assert '/bez-support/' in page('/admin/users/2')
        def send(action,expected,origin='https://example.org',cookie='root'):
            c=http.client.HTTPConnection(address,timeout=10)
            c.request('POST','/api/'+path+'/bez-support/'+hashlib.sha256(device.encode()).hexdigest(),'action='+action,
                      {'Origin':origin,'Cookie':'vpn_panel_sid='+cookie,'Content-Type':'application/x-www-form-urlencoded'})
            r=c.getresponse()
            assert r.status==expected,(r.status,expected)
            c.close()
        send('check',403,origin='https://bad.example.org')
        send('check',403,cookie='guest')
        send('connection-vpn',409)
        send('check',302)
        send('repair',409)
        req=call(poll,data,key=token)['request']
        assert req['action']=='check' and req['expiresAt'].endswith('Z')
        assert call(poll,dict(data,receipt=dict(id=req['id'],result='applied')),key=token)=={'request':None}
        send('update',302)
        call('user/bez-support/revoke',dict(deviceKey=device,installation=installation),expected=202,key=token)
        call(poll,data,key=token,expected=403)
        assert '/bez-support/' not in page('/admin/users/2')
        assert sql("select result from bez_support_requests where action='update'")=='declined'
        doc=json.loads(subscription(token,'sing-box')[0])
        assert doc['outbounds'][1]['outbounds']==['active']
        assert doc['outbounds'][2]['type']=='hysteria2' and doc['outbounds'][3]['transport']['type']=='ws'
        assert len(doc['route']['rule_set'])==2
        assert 'rule_set' not in json.loads(subscription(token,'sing-box?mode=all')[0])['route']
        subscription(token,'sing-box?mode=invalid',expected=400)
        clash=subscription(token,'clash')[0]
        assert b'hysteria2' in clash and b'GEOIP,RU,DIRECT' in clash and b'http/1.1' in clash
        assert b'GEOIP,RU,DIRECT' not in subscription(token,'clash?mode=all')[0]
        sql("update accounts set endpoint_scope='working',routing_enabled=false where id=2")
        reduced,route=subscription(token,'plain')
        assert route is None and reduced==plain.splitlines(keepends=True)[0]
        sql("update endpoints set kind='vless-ws' where id='extra'")
        subscription(token,'xray-json?diagnostic=1',expected=403)
        cfg=json.loads(subscription(token,'xray-json')[0])
        assert cfg['observatory']['subjectSelector']==['active']
        assert cfg['outbounds'][0]['protocol']=='hysteria'
        c=http.client.HTTPConnection(address,timeout=10)
        c.request('GET','/sub/'+token+'/xray-json?diagnostic=1',headers={'Authorization':'Bearer synthetic'})
        diagnostic=json.load(c.getresponse())
        assert diagnostic['observatory']['subjectSelector']==['active','extra']
        assert diagnostic['outbounds'][1]['streamSettings']['tlsSettings']['alpn']==['http/1.1']
        c.close()
        auto=json.loads(subscription(token,'happ-json?target=external-mac')[0])[0]
        assert auto['routing']['balancers'][-1]['selector']==['active']
        assert auto['routing']['rules'][0]['domain']==['geosite:category-ru']
        assert auto['observatory']['probeInterval']=='10s'
        subscription(token,'happ-json?target=bad',expected=400)
        sql('update endpoint_health set pass_count=0')
        assert len(subscription(token,'plain')[0].splitlines())==2
        def desktop(resource,key,status=200):
            c=http.client.HTTPConnection(address,timeout=10)
            c.request('GET','/api/user/'+resource,headers={'Authorization':'Bearer '+key})
            r=c.getresponse()
            assert r.status==status,(resource,r.status)
            assert r.getheader('Cache-Control')=='no-store'
            value=json.load(r)
            c.close()
            return value,r.getheader('x-bez-route-catalog-revision')
        desktop('client-policy','missing',401)
        desktop('macos-policy?schema=3',token,400)
        policy,rev=desktop('client-policy?schema=2',token)
        assert len(rev)==64 and policy['routeCatalog']['revision']==rev
        assert [r['id'] for r in policy['routeCatalog']['routes']]==['active','extra']
        for mode in ['smart','all','ru']:
            cfg,header=desktop('client-xray-config?mode='+mode,token)
            assert header==rev and cfg['observatory']['subjectSelector']==['active','extra']
            default = {"outboundTag": "direct"} if mode == "smart" else {"balancerTag": "bez-all"}
            assert cfg["routing"]["rules"][-1] == {"type": "field", "network": "tcp,udp", **default}
        desktop('macos-xray-config?mode=bad',token,400)
        desktop('macos-config?token='+token,'')
        desktop('macos-config',token,401)
        def publish(doc):
            recommendations.write_text(json.dumps(doc))
            return desktop('client-policy?schema=2',token)[0]['bezRecommendations']
        embedded=policy['bezRecommendations']
        day,number=embedded['revision'].split('.')
        fresh=dict(embedded,revision=f'{day}.{int(number)+10}',sites={'example.org':'direct'},groups=[dict(embedded['groups'][0],country='us')])
        assert publish(fresh)==fresh
        assert desktop('macos-policy',token)[0]['bezRecommendations']['ai']['country']=='us'
        assert publish(dict(fresh,revision=f'{day}.{int(number)-1}')) is None
        assert publish(dict(fresh,revision=embedded['revision'])) is None
        assert publish(dict(fresh,groups=fresh['groups']*2)) is None
        guard=dict(denyCountries=['RU'],denyIps=['192.0.2.0/24'],unknown='block')
        assert publish(dict(fresh,groups=[dict(fresh['groups'][0],egressGuard=guard)]))
        assert desktop('client-policy',token)[0]['bezRecommendations'] is None
        assert publish(dict(fresh,groups=[]))['groups']==[]
        assert desktop('client-xray-config?mode=smart',token)[0]['bezPolicy']['groups']==[]
        def ask(method,key='',doc=None,author='',status=200):
            c=http.client.HTTPConnection(address,timeout=10)
            c.request(method,'/api/user/shared-policy'+author,doc and json.dumps(doc),{'Authorization':'Bearer '+key})
            r=c.getresponse()
            assert r.status==status,(method,author,r.status)
            assert r.getheader('Cache-Control')=='no-store'
            value=json.loads(r.read())
            c.close()
            return value
        def own(key): return desktop('client-policy?schema=2',key)[0]['sharedPolicy']
        # Every account shares and has an ID of its own, also before sharing.
        sql("insert into accounts(login,display_name,password_hash,role) values('friend','Friend','none','user')")
        sql("insert into vpn_clients(account_id,enabled,xray_uuid) select id,true,gen_random_uuid() from accounts where login='friend'")
        sql("insert into subscription_tokens(client_id,token) select v.id,'friend-token' from vpn_clients v join accounts a on a.id=v.account_id where a.login='friend'")
        me,friend=own(token),own('friend-token')
        assert desktop('client-policy?schema=2',token)[0]['defaultAuthor']=='K7QM-4TXD-9R2H'
        assert me==own(token) and not me['active'] and me['id']!=friend['id']
        address_of=lambda who: '/'+who['id'].replace('-','')
        empty=ask('GET',author=address_of(me))
        assert empty==dict(id=me['id'],name=None,revision=0,policy=None),empty
        mine=dict(name=' Аня ',sites={'shared.example':'direct'},groups=fresh['groups'])
        ask('POST','missing',mine,status=401)
        ask('DELETE','missing',status=401)
        ask('POST',token,dict(mine,sites={'router.lan':'direct'}),status=400)
        assert ask('POST',token,mine)==dict(id=me['id'],active=True)
        ask('POST',token,mine)
        got=ask('GET',author='/'+me['id'].lower())
        assert (got['name'],got['revision'],got['policy']['sites'])==('Аня',1,mine['sites']),got
        assert own(token)['active'] and not own('friend-token')['active']
        # Nobody receives the rules without asking for them.
        assert 'shared.example' not in desktop('client-policy?schema=2','friend-token')[0]['bezRecommendations']['sites']
        ask('POST','friend-token',dict(sites={'other.example':'proxy'},groups=[]))
        assert ask('GET',author=address_of(friend))['policy']['sites']=={'other.example':'proxy'}
        assert ask('GET',author=address_of(me))==got
        assert ask('DELETE',token)==dict(id=me['id'],active=False)
        gone=ask('GET',author=address_of(me))
        assert gone['policy'] is None and gone['name'] is None and gone['revision']==2
        sql("update accounts set enabled=false where login='friend'")
        ask('GET',author=address_of(friend),status=404)
        sql("delete from accounts where login='friend'")
        for unknown in [address_of(friend),'/ZZZZZZZZZZZZ','/short']: ask('GET',author=unknown,status=404)
        recommendations.unlink()
        assert desktop('client-policy?schema=2',token)[0]['bezRecommendations']==embedded
        call(path,method='DELETE')
        assert call(users)=={'users':[]}
        assert sql('select count(*) from accounts')=='1'
        subscription(token,'plain',expected=404)
    finally:
        proc.terminate()
