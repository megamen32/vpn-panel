"""pg_virtualenv python3 tests/runtime_http.py target/release/bez-panel-server"""
from pathlib import Path
from http.client import HTTPConnection
from urllib.parse import quote
import os, sys, shutil, subprocess, hashlib, json, tempfile


def sql(query):
    return subprocess.check_output(['psql','-XAtq','-v','ON_ERROR_STOP=1','-c',query],text=True).strip()


def get(path, token, status):
    c = HTTPConnection(address, timeout=10)
    c.request('GET', '/install/bez/runtime/macos-x64/' + path, headers={'Authorization':'Bearer '+token})
    r = c.getresponse()
    data = r.read()
    c.close()
    assert r.status == status, (path, r.status, status)
    assert r.getheader('Cache-Control') == 'private, no-store'
    assert r.getheader('X-Content-Type-Options') == 'nosniff'
    return data


env = os.environ
assert 'pg_virtualenv.' in env['PGSYSCONFDIR'] and 'regress' in sql('show cluster_name')
sql('''create table accounts(id bigint, enabled boolean);
create table vpn_clients(id bigint, account_id bigint, enabled boolean);
create table subscription_tokens(client_id bigint, token text, enabled boolean, last_used_at timestamptz);
insert into accounts values(1,true); insert into vpn_clients values(2,1,true);
insert into subscription_tokens values(2,'test-sub',true,null);''')
url = f"postgres://{env['PGUSER']}:{quote(env['PGPASSWORD'], safe='')}@127.0.0.1:{env['PGPORT']}/postgres"
with tempfile.TemporaryDirectory(dir=env['PGSYSCONFDIR']) as root:
    rev = 'b'*40
    release = Path(root)/'macos-x64'/rev
    release.mkdir(parents=True)
    names = ['bez', 'bez-tray', 'bez-native-xray', 'bez-native-dns']
    artifacts = {name:{'bytes':len(name),'sha256':hashlib.sha256(name.encode()).hexdigest()} for name in names}
    manifest = dict(schema='bez.runtime.v1',version='1.4.2',platform='macos-x64',sourceCommit=rev,artifacts=artifacts)
    for name in names:
        (release/name).write_text(name)
    for dest in [release/'runtime-manifest.json', release.parent/'current.json']:
        dest.write_text(json.dumps(manifest))
    with subprocess.Popen([sys.argv[1],root,'0','https://example.org'],stdout=subprocess.PIPE,text=True,
                          env={**env,'BEZ_PANEL_DATABASE_URL':url,'MACOS_CONFIG_TOKEN':'fixture',
                               'BEZ_NATIVE_RUNTIMES_DIR':root}) as proc:
        try:
            address = proc.stdout.readline().strip()
            get('manifest.json','missing',401)
            assert json.loads(get('manifest.json','test-sub',200)) == manifest
            assert sql('select last_used_at is not null from subscription_tokens') == 't'
            for name in names:
                assert get(rev+'/'+name,'fixture',200) == name.encode()
            # 1.4.5 stays for Macs that cannot install the newest version.
            step = release.parent/('c'*40)
            shutil.copytree(release, step)
            between = {**manifest, 'version':'1.4.5', 'sourceCommit':step.name}
            for dest in [step/'runtime-manifest.json', release.parent/'bridge.json']:
                dest.write_text(json.dumps(between))
            assert json.loads(get('manifest.json','fixture',200)) == between
            assert json.loads(get('manifest.json?from=1.4.5','fixture',200)) == manifest
            assert get(step.name+'/bez','fixture',200) == b'bez'
            (step/'bez').write_bytes(b'bad')
            get('manifest.json','fixture',503)
            get('manifest.json?from=1.4.5','fixture',200)
            (release.parent/'bridge.json').unlink()
            sql('update accounts set enabled=false')
            get('manifest.json','test-sub',401)
            get(rev+'/unknown','fixture',404)
            (release/'bez').write_bytes(b'bad')
            get('manifest.json','fixture',503)
            get(rev+'/bez-tray','fixture',503)
        finally:
            proc.terminate()
