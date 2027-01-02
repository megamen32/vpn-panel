"""Run with python3 check.py /path/to/bp-relays. Needs PostgreSQL tools and Xray."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile


def check(root, pg):
    secure, infra, out = (root / n for n in ('secure.json', 'infra.json', 'relay.json'))
    infra.write_bytes((Path(__file__).resolve().parents[5] / 'config/infrastructure.example.json').read_bytes())
    env = dict(PATH=os.environ['PATH'], VPN_PANEL_SECURE_CONFIG=str(secure),
               VPN_PANEL_INFRA_CONFIG=str(infra), XRAY_LOCATION_ASSET=str(root),
               DATABASE_URL=f'postgres://fixture@localhost/postgres?host={root}')

    def sql(statement):
        return sp.check_output([pg/'psql', '-XAtq', '-h', root, '-U', 'fixture', '-d', 'postgres',
                                '-v', 'ON_ERROR_STOP=1', '-c', statement], env=env, text=True).strip()

    def run(*args, fails=False, secure_file=secure):
        result = sp.run([sys.argv[1], *args], capture_output=True,
                        env=dict(env, VPN_PANEL_SECURE_CONFIG=str(secure_file)), text=True)
        assert (result.returncode != 0) == fails, result.stderr
        if not fails:
            return json.loads(result.stdout)

    # Minimal protobuf GeoIPList and GeoSiteList with synthetic entries.
    def entry(code, value):
        body = bytes([10, len(code)]) + code + bytes([18, len(value)]) + value
        return bytes([10, len(body)]) + body

    (root/'geoip.dat').write_bytes(b''.join(entry(c, b'\x0a\x04\xc0\x00\x02\x00\x10\x18')
                                            for c in [b'RU', b'PRIVATE']))
    (root/'geosite.dat').write_bytes(entry(b'RU-INSIDE', b'\x08\x02\x12\x04test'))
    sql('''create table servers(id text primary key,label text,roles text[],enabled bool,config jsonb,updated_at timestamp);
    create table endpoints(id text primary key,label text,kind text,server_id text references servers,address text,port int,profile_id text,enabled bool,sort_order int,config jsonb,updated_at timestamp);
    create table accounts(id int primary key,login text,role text,enabled bool,endpoint_scope text);
    create table vpn_clients(id int primary key,account_id int,xray_uuid uuid,enabled bool);
    create table client_profiles(client_id int,endpoint_id text references endpoints,primary key(client_id,endpoint_id));
    insert into accounts values(1,'fixture','user',true,'public'),(2,'off','user',false,'all');
    insert into vpn_clients select id,id,gen_random_uuid(),true from accounts;
    create function reject() returns trigger language plpgsql as $$begin raise exception 'rollback'; end$$;
    create constraint trigger stop after insert on client_profiles deferrable initially deferred for each row execute function reject();''')
    key = base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip('=')
    nodes = [dict(id=i, address='fixture.test', port=443, public_key=key, short_id='abcd')
             for i in 'ru-smart-relay us-reality de-xhttp de-httpupgrade de-direct-ws de-grpc de-cdn de-cdn2'.split()]
    ru = dict(private_key=key, short_ids=['abcd'], de_public_key=key, de_short_id='abcd',
              relay_uuid='00000000-0000-4000-8000-000000000001')
    raw = dict(nodes=nodes, server_configs=dict(ru=ru, de={}, us={}))
    migrate, write = 'migrate:regional-relays', 'write:xray-relay-config'
    secure.write_text(json.dumps(dict(raw, nodes=nodes[1:])))
    secure.chmod(0o600)
    before = secure.read_bytes()
    run(migrate, fails=True)
    assert secure.read_bytes() == before and not list(root.glob('*.bak_*'))
    secure.write_text(json.dumps(raw))
    before = secure.read_bytes()
    assert run(migrate, '--dry-run')['nodeCount'] == 24 and secure.read_bytes() == before
    run(migrate, fails=True)
    assert secure.read_bytes() == before and sql('select count(*) from servers') == '0'
    sql('drop trigger stop on client_profiles')
    backup = Path(run(migrate)['backupPath'])
    assert backup.read_bytes() == before
    after = secure.read_bytes()
    # Canonical JSON of the migrated file with the names of the example configuration.
    digest = hashlib.sha256(json.dumps(json.loads(after), sort_keys=True).encode()).hexdigest()
    assert digest == '6531a2db60deafbdef236b0e412381db9932e262c9995ef46ffec6c65048e62d'
    assert run(migrate)['backupPath'] is None and secure.read_bytes() == after
    assert sql('select count(*),max(client_id) from client_profiles') == '18|1'
    out.write_text('previous')
    run(write, out, 'invalid', fails=True)
    assert out.read_text() == 'previous'
    preflight = 'check:xray-relay-config'
    run(preflight, fails=True)
    run(write, out, 'regional-relays', fails=True)
    assert secure.read_bytes() == after and out.read_text() == 'previous'
    staged = json.loads(after)
    staged['server_configs']['regional-relays'].update(
        de_connect_address='192.0.2.15', us_cdn2_address='exit.example.test')
    source, reviewed, candidate = (root / n for n in ('source.json', 'reviewed.json', 'candidate.json'))
    source.write_text(json.dumps(staged))
    source.chmod(0o600)
    source_bytes = source.read_bytes()
    reviewed.write_text(json.dumps({'wrong': '192.0.2.15'}))
    reviewed.chmod(0o600)
    stage = 'stage:relay-exit-pins'
    run(stage, reviewed, candidate, 'regional-relays', secure_file=source, fails=True)
    assert not candidate.exists() and source.read_bytes() == source_bytes
    reviewed.write_text(json.dumps({
        **dict.fromkeys(('to-de-httpupgrade', 'to-de-ws',
                         'to-de-reality-firefox'), '192.0.2.15'),
        'to-us-cdn2': '192.0.2.16'}))
    assert run(stage, reviewed, candidate, 'regional-relays', secure_file=source) == dict(
        serverId='regional-relays', approvedTransports=4)
    assert source.read_bytes() == source_bytes and candidate.stat().st_mode & 0o777 == 0o600
    candidate_before = candidate.read_bytes()
    run(stage, reviewed, candidate, 'regional-relays', secure_file=source, fails=True)
    assert candidate.read_bytes() == candidate_before and secure.read_bytes() == after
    assert run(preflight, secure_file=candidate) == dict(serverId='regional-relays', approvedTransports=4)
    assert out.read_text() == 'previous'
    report = run(write, out, 'regional-relays', secure_file=candidate)
    assert all(i['clients'] == 1 for i in report['inbounds'])
    assert all(p.stat().st_mode & 0o777 == 0o600 for p in (secure, backup, out))
    sp.run(['xray', 'run', '-test', '-config', out], env=env, check=True)
    print('PASS: invalid input, dry run, deferred rollback, backup, repeat, assignments, modes, Xray')


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    pg = Path(sp.check_output(['pg_config', '--bindir'], text=True).strip())
    data = root/'db'
    sp.run([pg/'initdb', '-D', data, '-U', 'fixture', '-A', 'trust', '--no-sync'], check=True, stdout=sp.DEVNULL)
    sp.run([pg/'pg_ctl', '-D', data, '-l', root/'log', '-o', f"-k {root} -c listen_addresses=''", 'start'], check=True)
    try:
        check(root, pg)
    finally:
        sp.run([pg/'pg_ctl', '-D', data, 'stop'], check=True)
