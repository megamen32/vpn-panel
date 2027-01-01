"""pg_virtualenv python3 tests/bootstrap_http.py target/release/bez-panel-server"""
import datetime, hashlib, hmac, http.client, io, json, os, plistlib, re, subprocess, sys, zipfile
from pathlib import Path
from urllib.parse import quote

env=os.environ
root=Path(env['PGSYSCONFDIR'])
assert 'pg_virtualenv.' in str(root) and 'regress' in subprocess.check_output(['psql','-XAtc','show cluster_name'],text=True)
from http_fixture import setup_panel
setup_panel()
password=hashlib.scrypt(b'fixture',salt=b'a'*32,n=16384,r=8,p=1).hex()
subprocess.run(['psql','-Xq','-v','ON_ERROR_STOP=1','-c',f"""
insert into accounts(id,login,display_name,password_hash,role) values
 (1,'demo','Demo','scrypt${'a'*32}${password}','user'),(9,'boss','Boss','','admin');
insert into sessions(id,account_id,expires_at) select login,id,now()+interval '1 hour' from accounts;
insert into smart_dns_clients(account_id,client_id) values(1,'Test_DNS');
insert into vpn_clients(account_id,xray_uuid) values(1,gen_random_uuid());
insert into subscription_tokens(client_id,token) values(1,'demo-token');
"""],check=True)
# The sync reads each client's memberships under the endpoint kinds the catalog really stores.
subprocess.run(['psql','-Xq','-v','ON_ERROR_STOP=1','-c',"""
insert into endpoints(id,label,kind,address,port,profile_id)
 select kind,kind,kind,'sync.invalid',443,'sync' from unnest(array['vless','vless-reality','vless-ws','vless-xhttp','vless-grpc','hysteria2']) kind;
insert into client_profiles(client_id,endpoint_id) select c.id,e.id from vpn_clients c, endpoints e where e.profile_id='sync';
"""],check=True)
snapshot=json.loads(subprocess.check_output(['psql','-XAtq','-v','ON_ERROR_STOP=1','-f',str(Path(__file__).resolve().parents[1]/'src/xray_sync/snapshot.sql')],text=True))
assert [client['endpoints'] for client in snapshot['clients']]==[['vless','vless-grpc','vless-reality','vless-ws','vless-xhttp']],snapshot
subprocess.run(['psql','-Xqc',"delete from endpoints where profile_id='sync'"],check=True)
url=f"postgres://{env['PGUSER']}:{quote(env['PGPASSWORD'],safe='')}@127.0.0.1:{env['PGPORT']}/postgres"
version='1.4.0'
release=root/version
release.mkdir()
for name in ['macos.sh','bez','bez-windows']:
    (release/name).write_text(name+':__BEZ_PERSONAL_TOKEN__')
(release/'mac-hosts.sh').write_text('hosts')
(root/'mac-hosts.sh').write_text('shared hosts')
(root/'geoip.dat').write_bytes(b'test')
platform='macos-arm64'
name='Bez-1.4.0-macos-arm64.pkg'
(release/name).write_bytes(b'package')
(release/(name+'.json')).write_text(json.dumps(dict(schema='bez.desktop.installer.v1',platform=platform,version=version,file=name,size=7,sourceCommit='b'*40,sha256=hashlib.sha256(b'package').hexdigest())))


# The client that finds an invitation in the name of its installer.
newer=root/'1.5.0'
newer.mkdir()
for platform5,name5 in [('windows-x64','BezVPN-1.5.0-windows-x64.exe'),('linux-x64','BezVPN-1.5.0-linux-x64.tar.gz'),('linux-arm64','BezVPN-1.5.0-linux-arm64.tar.gz')]:
    text=name5.encode()
    # The last one is damaged on the disk.
    (newer/name5).write_bytes(text if platform5!='linux-arm64' else text[::-1])
    (newer/(name5+'.json')).write_text(json.dumps(dict(schema='bez.desktop.installer.v1',platform=platform5,version='1.5.0',file=name5,size=len(text),sourceCommit='b'*40,sha256=hashlib.sha256(text).hexdigest())))


def call(path,token='',data=None,status=200,origin='https://example.org',method=None,sid='demo',headers={}):
    c=http.client.HTTPConnection(address,timeout=15)
    c.request(method or ('POST' if data is not None else 'GET'),path,json.dumps(data) if data is not None else None,
              {'Content-Type':'application/json','Authorization':'Bearer '+token,'Origin':origin,'Cookie':'vpn_panel_sid='+sid})
    r=c.getresponse()
    body=r.read()
    c.close()
    assert r.status==status,(path,r.status,status)
    assert 'no-store' in r.getheader('Cache-Control','')
    for name,value in headers.items():
        assert r.getheader(name)==value,(path,name,r.getheader(name))
    return body


def server(version):
    return subprocess.Popen([sys.argv[1],root,'0','https://example.org'],stdout=subprocess.PIPE,text=True,
                            env={**env,'BEZ_PANEL_DATABASE_URL':url,'BEZ_DESKTOP_INSTALLERS_DIR':str(root),
                                 'BEZ_BOOTSTRAP_DIR':str(root),'BEZ_CLIENT_VERSION':version})


def sql(text):
    return subprocess.check_output(['psql','-XAtqc',text],text=True).strip()


with server('1.5.0') as proc:
    try:
        address=proc.stdout.readline().strip()
        make='/api/user/invite/'
        gone=dict(status=410)
        # Earlier clients ask here for their next version.
        for script,line in [('bez',b"CONFIG_TOKEN='demo-token'\n"),('bez-windows',b"$ConfigToken = 'demo-token'\n"),('macos.sh?token=demo-token',b"BASE_URL='https://example.org'\n")]:
            text=call('/install/'+script,'demo-token')
            assert line in text and b'__BEZ_' not in text,script
        call('/install/bez','wrong',status=401)
        assert call('/install/mac-hosts.sh')==b'shared hosts'
        # A stranger gets a button for the file, not commands to copy.
        for page in ['/','/install']:
            shown=call(page).decode()
            assert 'data-ready="windows-x64 linux-x64 linux-arm64" data-site="https://example.org"' in shown and 'bez install' not in shown
        script=call('/install/linux').decode()
        assert "link=''\npackages='https://example.org/install/bez-package'" in script and subprocess.run(['sh','-n'],input=script,text=True).returncode==0
        def invite(settings={}):
            made=json.loads(call(make+'self',data=settings))
            assert re.fullmatch(r'https://example\.org/join/[0-9A-Z]{4}(-[0-9A-Z]{4}){3}',made['link'])
            days=(datetime.datetime.fromisoformat(made['expiresAt'].replace('Z','+00:00'))-datetime.datetime.now(datetime.timezone.utc)).total_seconds()/86400
            assert 2.99<days<3.01
            return made['link'],made['link'].removeprefix('https://example.org')
        # Who may make a link, and for whom.
        call(make+'self',data={},sid='nobody',status=401)
        call(make+'self',data={},origin='https://invalid.test',status=403)
        call(make+'2',data={},status=403)
        call(make+'2',data={},sid='boss',status=404)
        call(make+'1',data={},sid='boss')
        link,path=invite()
        code=path.split('/')[-1]
        kept=sql('select string_agg(t::text,\' \') from bez_invites t')
        assert code not in kept and code.replace('-','') not in kept
        # Looking takes nothing: messengers open every link they carry.
        for _ in range(3):
            shown=call(path,headers={'referrer-policy':'no-referrer','x-robots-tag':'noindex'}).decode()
            assert 'data-state="fresh" data-ready="windows-x64 linux-x64 linux-arm64"' in shown and 'demo-token' not in shown
        assert b'<svg' in call(path+'/qr')
        # The same file for everybody under a name of its own, and never a damaged one.
        assert call(path.lower()+'/download/windows-x64',headers={'content-disposition':f'attachment; filename="BezVPN-{code}_example.org_.exe"'})==b'BezVPN-1.5.0-windows-x64.exe'
        call(path+'/download/linux-x64',headers={'content-disposition':f'attachment; filename="BezVPN-{code}_example.org_.tar.gz"'})
        for missing in ['linux-arm64','macos-x64','..%2f..%2fetc']:
            call(path+'/download/'+missing,status=404)
        script=call(path+'/linux').decode()
        assert f"link='{link}'" in script and subprocess.run(['sh','-n'],input=script,text=True).returncode==0
        # One device, however often it asks.
        call(path,data=dict(device='short'),status=400)
        mine,other=dict(device='device-of-the-person-1'),dict(device='device-of-somebody-else')
        for _ in range(2):
            assert json.loads(call(path,data=mine))==dict(schema='bez.native.provision.v1',version='1.5.0',baseUrl='https://example.org',configToken='demo-token')
        refusal=json.loads(call(path,data=other,**gone))
        assert refusal['reason']=='used' and 'уже подключила другое устройство' in refusal['error']
        assert b'data-state="used"' in call(path)
        call(path+'/download/windows-x64',**gone)
        told=subprocess.run(['sh'],input=call(path+'/linux').decode(),capture_output=True,text=True)
        assert told.returncode==1 and 'уже подключила другое устройство' in told.stderr
        # Settings that come with a link: shown before, given with the account.
        _,ready=invite(dict(profile='all',country='',follow='self'))
        shown=call(ready).decode()
        assert 'через VPN идёт всё;' in shown and 'можно отписаться' in shown and '__SETTINGS__' not in shown
        settings=json.loads(call(ready,data=mine))['settings']
        assert settings['profile']=='all' and 'country' not in settings and re.fullmatch(r'[0-9A-Z]{4}(-[0-9A-Z]{4}){2}',settings['follow'])
        _,again=invite(dict(country='de',follow=settings['follow'].lower()))
        assert json.loads(call(again,data=mine))['settings']==dict(country='de',follow=settings['follow'])
        for wrong in [dict(follow='somebody'),dict(follow='0000-0000-0000'),dict(profile='custom'),dict(profile='smart',country='us'),dict(more=1)]:
            call(make+'self',data=wrong,status=400)
        # Browser clients keep their subscription links; the phone answer also
        # preserves the ready settings without requiring a second redemption.
        prepared=dict(profile='all',country='us',follow=settings['follow'])
        _,phone=invite(prepared)
        assert b'#Intent;scheme=bezvpn;package=com.bezrabotnyi.mobile;end' in call(phone)
        first,second=dict(device='phone-number-one-1'),dict(device='phone-number-two-2')
        call(phone+'/phone',data=first,origin='https://invalid.test',status=403)
        call(phone+'/phone',data={},status=400)
        for _ in range(2):
            got=json.loads(call(phone+'/phone',data=first))
            assert got['settings']==prepared
            assert got['link']=='https://example.org/sub/demo-token/plain' and got['v2box'].startswith('v2box://') and got['happ'].startswith('happ://')
        _,plain_phone=invite()
        assert 'settings' not in json.loads(call(plain_phone+'/phone',data=first))
        call(phone+'/phone',data=second,**gone)
        call(phone,data=mine,**gone)
        # Old and invented ones, and an account that is switched off.
        _,late=invite()
        sql("update bez_invites set expires_at=now()-interval '1 second' where used_at is null")
        assert json.loads(call(late,data=mine,**gone))['reason']=='expired' and b'data-state="expired"' in call(late)
        unknown='/join/0000-0000-0000-0000'
        call(unknown,status=404)
        call(unknown,data=mine,status=404)
        # Signing in on the site: from the client and back to it with a link.
        def visit(path,cookie='',form=None):
            asked=http.client.HTTPConnection(address,timeout=8)
            asked.request('POST' if form else 'GET',path,form,{'Cookie':cookie,'Content-Type':'application/x-www-form-urlencoded'})
            r=asked.getresponse();text=r.read().decode();asked.close()
            return r.status,r.getheader('Location'),r.getheader('Set-Cookie') or '',text
        step=lambda path,cookie='':re.search(r'data-step="(\w+)"',visit(path,cookie)[3])
        assert step('/connect')[1]=='again' and not step('/connect?here') and not step('/connect?go')
        assert 'action="/api/user/login?connect"' in visit('/connect?here')[3]
        wrong=visit('/api/user/login?connect',form='login=demo&password=no')
        assert wrong[0]==401 and 'не подошли' in wrong[3] and 'login?connect' in wrong[3]
        entered=visit('/api/user/login?connect',form='login=demo&password=fixture')
        assert entered[:2]==(302,'/connect?go'),entered[:2]
        cookie=entered[2].split(';')[0]
        assert step('/connect?go',cookie)[1]=='go' and step('/connect',cookie)[1]=='ask'
        assert visit('/api/user/login',form='login=demo&password=fixture')[1]=='/account'
        # Clients before 1.5.0 ask for the password themselves.
        assert json.loads(call('/install/bez-activate',data=dict(login='demo',password='fixture',platform='client')))['configToken']=='demo-token'
        call('/install/bez-activate',data=dict(login='demo',password='fixture',platform='linux-x64'),status=400)
        call('/api/user/bez-installer/linux-x64/self',data={},status=404)
        _,last=invite()
        sql('update accounts set enabled=false where id=1')
        call(last,data=mine,status=404)
        sql('update accounts set enabled=true where id=1')
    finally:
        proc.terminate()

with server(version) as proc:
    try:
        address=proc.stdout.readline().strip()
        # Its installer does not look for a code, so nothing is offered.
        made=json.loads(call('/api/user/invite/self',data={}))['link'].removeprefix('https://example.org')
        assert b'data-ready=""' in call(made)
        call(made+'/download/macos-arm64',status=404)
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
        hints='/api/user/bez-network-hints'
        known=['hint-one','hint-two']
        subprocess.run(['psql','-Xqv','ON_ERROR_STOP=1','-c',"insert into endpoints(id,label,kind,address,port,profile_id) select id,id,'vless','hint.invalid',443,'hint' from unnest(array['hint-one','hint-two']) id"],check=True)
        def waits(kind,*values):
            return dict(kind=kind,waits=dict(zip(known,values)))
        call(hints,data=dict(networks=[]),status=401)
        for bad in [dict(),dict(networks=[waits('home',500)]),dict(networks=[waits('wifi',0)]),dict(networks=[waits('wifi')]),dict(networks=[{**waits('wifi',500),'key':'x'}]),dict(networks=[],account=1),dict(networks=[waits('wifi',500)]*9)]:
            call(hints,'demo-token',bad,400)
        assert json.loads(call(hints,'demo-token',dict(networks=[])))==dict(ok=True,kinds={})
        call(hints,'demo-token',dict(networks=[waits('wifi',100,300),dict(kind='wifi',waits={'not-a-server':10})]))
        told=json.loads(call(hints,'demo-token',dict(networks=[waits('wifi',10000),waits('cellular',700)])))
        assert told['kinds']==dict(wifi={known[0]:1000,known[1]:300},cellular={known[0]:700}),told
        assert subprocess.check_output(['psql','-XAtc',"select string_agg(column_name,',' order by ordinal_position) from information_schema.columns where table_name='bez_network_hints'"],text=True).strip()=='day,kind,endpoint_id,voices,log_wait'
        subprocess.run(['psql','-Xqc',"update bez_network_hints set day=day-61 where kind='wifi'"],check=True)
        assert json.loads(call(hints,'demo-token',dict(networks=[])))['kinds']==dict(cellular={known[0]:700})
        call(hints,'demo-token',dict(networks=[waits('ethernet',50)]))
        assert subprocess.check_output(['psql','-XAtc',"select string_agg(distinct kind,',') from bez_network_hints"],text=True).strip()=='cellular,ethernet'
        subprocess.run(['psql','-Xqc',"delete from endpoints where profile_id='hint'"],check=True)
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
