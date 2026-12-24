"""pg_virtualenv python3 tests/bootstrap_http.py target/release/bez-panel-server"""
import datetime, hashlib, hmac, http.client, io, json, os, plistlib, subprocess, sys, zipfile
from pathlib import Path
from urllib.parse import quote

env=os.environ
root=Path(env['PGSYSCONFDIR'])
assert 'pg_virtualenv.' in str(root) and 'regress' in subprocess.check_output(['psql','-XAtc','show cluster_name'],text=True)
password=hashlib.scrypt(b'fixture',salt=b'a'*32,n=16384,r=8,p=1).hex()
subprocess.run(['psql','-Xq','-v','ON_ERROR_STOP=1','-c',f"""
create table accounts(id bigint primary key,login text,password_hash text,role text,enabled boolean);
insert into accounts values(1,'demo','scrypt${'a'*32}${password}','user',true);
create table sessions(id text,account_id bigint,expires_at timestamptz);
insert into sessions values('demo',1,now()+interval '1 hour');
create table vpn_clients(id bigint,account_id bigint,enabled boolean);
create table smart_dns_clients(account_id bigint,client_id text,enabled boolean);
insert into smart_dns_clients values(1,'Test_DNS',true);
create table bez_endpoint_reports(account_id bigint,installation uuid,checked_at timestamptz,strategy text,samples jsonb,primary key(account_id,installation));
insert into vpn_clients values(1,1,true);
create table subscription_tokens(client_id bigint,token text,enabled boolean,created_at timestamptz,last_used_at timestamptz);
insert into subscription_tokens values(1,'demo-token',true,now(),null);
"""],check=True)
url=f"postgres://{env['PGUSER']}:{quote(env['PGPASSWORD'],safe='')}@127.0.0.1:{env['PGPORT']}/postgres"
version='1.4.0'
release=root/version
release.mkdir()
for name in ['macos.sh','bez','bez-windows']:
    (release/name).write_text(name+':__BEZ_PERSONAL_TOKEN__')
(release/'mac-hosts.sh').write_text('hosts')
(root/'geoip.dat').write_bytes(b'test')
platform='macos-arm64'
name='Bez-1.4.0-macos-arm64.pkg'
(release/name).write_bytes(b'package')
(release/(name+'.json')).write_text(json.dumps(dict(schema='bez.desktop.installer.v1',platform=platform,version=version,file=name,size=7,sourceCommit='b'*40,sha256=hashlib.sha256(b'package').hexdigest())))


def call(path,token='',data=None,status=200,origin='https://example.org',method=None):
    c=http.client.HTTPConnection(address,timeout=15)
    c.request(method or ('POST' if data is not None else 'GET'),path,json.dumps(data) if data is not None else None,
              {'Content-Type':'application/json','Authorization':'Bearer '+token,'Origin':origin,'Cookie':'vpn_panel_sid=demo'})
    r=c.getresponse()
    body=r.read()
    c.close()
    assert r.status==status,(path,r.status,status)
    assert 'no-store' in r.getheader('Cache-Control','')
    return body


with subprocess.Popen([sys.argv[1],root,'0','https://example.org'],stdout=subprocess.PIPE,text=True,
                      env={**env,'BEZ_PANEL_DATABASE_URL':url,'BEZ_DESKTOP_INSTALLERS_DIR':str(root),
                           'BEZ_BOOTSTRAP_DIR':str(root),'BEZ_CLIENT_VERSION':version}) as proc:
    try:
        address=proc.stdout.readline().strip()
        activate='/install/bez-activate'
        data=dict(login='demo',password='fixture',platform=platform)
        call(activate,data={**data,'password':'bad'},status=401)
        grant=json.loads(call(activate,data=data))['grant']
        prefix,payload=grant.split('.',1)
        signed,mac=payload.rsplit('.',1)
        assert prefix=='bezmac1' and hmac.digest(b'demo-token',b'vpn-panel/macOS/install/GET:/install/bez/v1\0'+signed.encode(),'sha256').hex()==mac
        assert call('/install/bez',grant)==b'bez:demo-token'
        call('/install/bez?token='+grant,status=401)
        call('/install/bez',grant,status=401,method='HEAD')
        call('/install/bez-windows',grant,status=401)
        call('/install/bez-windows?format=native&token=demo-token',status=401)
        win=json.loads(call(activate,data={**data,'platform':'windows-x64'}))['grant']
        assert json.loads(call('/install/bez-windows?format=native',win))['configToken']=='demo-token'
        assert call('/install/macos.sh?token=demo-token')==b'macos.sh:demo-token'
        assert call('/install/mac-hosts.sh')==b'hosts'
        assert call('/api/user/client-geo/geoip.dat','demo-token')==b'test'
        call('/api/user/client-geo/geoip.dat',status=401)
        assert json.loads(call('/install/bez/version','demo-token'))['version']==version
        mobile='/sub/demo-token/smart-dns.mobileconfig'
        for suffix,client in [('', 'Test_DNS'),('?mode=smart','smart-Test_DNS')]:
            profile=plistlib.loads(call(mobile+suffix))
            assert profile['PayloadContent'][0]['DNSSettings']['ServerURL']=='https://dns.example.com/dns-query/'+client
            assert profile['PayloadUUID'].replace('-','')==hashlib.sha256(('profile:'+client).encode()).hexdigest()[:32].upper()
        call(mobile+'?mode=bad',status=400)
        assert b'<svg' in call('/sub/demo-token/qr')
        report='/api/user/bez-endpoint-health'
        now=datetime.datetime.now(datetime.timezone.utc)
        def stamp(seconds):
            return (now+datetime.timedelta(seconds=seconds)).isoformat().replace('+00:00','Z')
        sample=dict(group='vpn',endpoint='us-hysteria2',latencyMs=45,speedMbps=None,reachable=True)
        payload=dict(installation='611cd6de-e914-4835-9a69-b19924de77e2',checkedAt=stamp(0),strategy='maxspeed',samples=[sample])
        call(report,data=payload,status=401)
        for change in [dict(checkedAt=stamp(-3700)),dict(checkedAt=stamp(90)),dict(samples=[{**sample,'speedMbps':0}]),dict(extra=1),dict(installation='oops')]:
            call(report,'demo-token',{**payload,**change},400)
        call(report,'demo-token',payload,202)
        call(report,'demo-token',{**payload,'checkedAt':stamp(-2),'strategy':'leastping'},202)
        assert subprocess.check_output(['psql','-XAtc',"select account_id,strategy,samples->0->>'endpoint' from bez_endpoint_reports"],text=True).strip()=='1|maxspeed|us-hysteria2'
        personal='/api/user/bez-installer/macos-arm64/'
        call(personal+'self',data={},origin='https://invalid.test',status=403)
        call(personal+'2',data={},status=403)
        archive=zipfile.ZipFile(io.BytesIO(call(personal+'self',data={})))
        assert archive.read(name)==b'package'
        assert call('/install/bez',json.loads(archive.read('Activate.bezactivation'))['grant'])==b'bez:demo-token'
        subprocess.run(['psql','-Xq','-c','update subscription_tokens set enabled=false'],check=True)
        call('/install/bez',grant,status=401)
        call(mobile,status=404)
        call('/sub/demo-token/qr',status=404)
        for _ in range(9):
            call(activate,data=data,status=401)
        call(activate,data=data,status=429)
    finally:
        proc.terminate()
