#!/usr/bin/env python3
"""Actual installed admin target account links using only the scoped existing account reader."""
import argparse
import json
from pathlib import Path
import select
import subprocess
from catalog_owner_http import fixture_directory, request, assert_status, ORIGIN

PORT=55499
API="/api/admin/users"

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary",required=True,type=Path)
    parser.add_argument("--launcher",type=Path)
    parser.add_argument("--pg-bin",required=True,type=Path)
    args=parser.parse_args()
    binary=args.binary.resolve(strict=True)
    pg=args.pg_bin.resolve(strict=True)
    with fixture_directory() as root:
        db=root/"db"; sock=root/"socket"; sock.mkdir(mode=0o700)
        assets=root/"assets"; assets.mkdir()
        (root/"artifacts/1.4.4").mkdir(parents=True,mode=0o700)
        manifest=root/"account.json"
        manifest.write_text(json.dumps({"schemaVersion":1,"readPgEnv":"STAGE_READER","locale":"node-ascii-v1",
            "builtInOrder":["second","missing"],"defaults":{"flow":"fixture-flow","sni":"fixture.example.test","fingerprint":"firefox","fragment":None},
            "artifacts":{"directory":"artifacts","version":"1.4.4"}}));manifest.chmod(0o600)
        env={"PATH":"/usr/bin:/bin","HOME":str(root),"LANG":"C"}
        def pgcmd(name,*arguments):
            return subprocess.run([pg/name,*arguments],env=env,check=True,text=True,capture_output=True,timeout=30)
        def sql(query,user="fixture_owner"):
            return pgcmd("psql","-X","-A","-t","-h",sock,"-p",str(PORT),"-U",user,"-d","postgres",
                         "-v","ON_ERROR_STOP=1","-c",query).stdout
        panel=None
        try:
            pgcmd("initdb","-D",db,"-A","trust","--no-locale","--no-sync","-U","fixture_owner")
            pgcmd("pg_ctl","-D",db,"-l",root/"postgres.log","-w","-o",f"-k {sock} -p {PORT} -c listen_addresses=","start")
            sql("""create role fixture_login login noinherit;
                create role fixture_bundle_reader login noinherit;
                create table accounts(id bigint primary key,login text not null, role text not null, enabled boolean not null,
                    password_hash text not null, display_name text not null default 'Fixture Customer',endpoint_scope text not null default 'working');
                create table sessions(id text primary key,account_id bigint references accounts(id),expires_at timestamptz not null);
                insert into accounts(id,login,role,enabled,password_hash) values
                    (1,'customer','user',true,'synthetic'),(2,'other','user',true,'synthetic'),(3,'disabled','user',false,'synthetic'),
                    (4,'missing-client','user',true,'synthetic'),(5,'disabled-client','user',true,'synthetic'),(6,'without-token','user',true,'synthetic'),
                    (9,'admin','admin',true,'synthetic'),(10,'disabled-admin','admin',false,'synthetic');
                insert into sessions values ('admin-fixture',9,now()+interval '1 hour'),('user-fixture',1,now()+interval '1 hour'),
                    ('other-fixture',2,now()+interval '1 hour'),('disabled-fixture',10,now()+interval '1 hour'),
                    ('expired-fixture',9,now()-interval '1 hour');
                create table vpn_clients(id bigint primary key,account_id bigint unique references accounts(id),xray_uuid uuid unique,enabled boolean not null);
                create table subscription_tokens(client_id bigint references vpn_clients(id),token text unique,enabled boolean,created_at timestamptz,last_used_at timestamptz);
                create table smart_dns_clients(account_id bigint primary key,client_id text,enabled boolean);
                create table endpoints(id text primary key,label text,kind text,address text,port integer,profile_id text,enabled boolean,sort_order integer,config jsonb);
                create table client_profiles(client_id bigint references vpn_clients(id),endpoint_id text references endpoints(id));
                create table vpn_test_events(endpoint_id text,event_type text,event_timestamp timestamptz,stage text,payload jsonb);
                create table endpoint_health(endpoint_id text primary key,latency_ms integer,pass_count integer,fail_count integer,checked_at timestamptz);
                insert into vpn_clients values (11,1,'00000000-0000-4000-8000-000000000011',true),(22,2,'00000000-0000-4000-8000-000000000022',true),
                    (33,3,'00000000-0000-4000-8000-000000000033',true),(55,5,'00000000-0000-4000-8000-000000000055',false),(66,6,'00000000-0000-4000-8000-000000000066',true);
                insert into subscription_tokens values (11,'older-synthetic',true,now()-interval '2 hours',null),(11,'selected-synthetic',true,now()-interval '1 hour',null),
                    (11,'disabled-synthetic',false,now(),null),(22,'other-synthetic',true,now(),null),(33,'disabled-owner-synthetic',true,now(),null),
                    (55,'disabled-client-synthetic',true,now(),null),(66,'only-disabled-synthetic',false,now(),null);
                insert into endpoints values ('second','Second','vless-reality','example.test',443,'second',true,30,'{}'),
                    ('first','First','vless-ws','example.test',443,'first',true,10,'{"public_catalog":true,"query":{"z":"z","type":"ws","zz":"multi","a":"one","12":"numeric","ignore":false}}'),
                    ('other','Other','vless-reality','example.test',443,'other',true,5,'{}');
                insert into client_profiles values (11,'second'),(11,'first'),(22,'other');
                insert into endpoint_health values('first',12,7,0,now()),('second',12,7,0,now()),('other',12,7,0,now());
                grant usage on schema public to fixture_login,fixture_bundle_reader;
                grant select(id,login,role,enabled,password_hash) on accounts to fixture_login;
                grant insert(id,account_id,expires_at) on sessions to fixture_login;
                grant select(id,enabled,role,display_name,endpoint_scope) on accounts to fixture_bundle_reader;
                grant select(id,account_id,expires_at) on sessions to fixture_bundle_reader;
                grant select on vpn_clients,client_profiles,endpoints,smart_dns_clients,vpn_test_events,endpoint_health to fixture_bundle_reader;
                grant select(client_id,token,enabled,created_at) on subscription_tokens to fixture_bundle_reader;""")
            assert sql("select not has_column_privilege('accounts','login','SELECT') and not has_column_privilege('accounts','password_hash','SELECT') and not has_table_privilege('subscription_tokens','UPDATE')",
                       "fixture_bundle_reader").strip()=="t"
            def dsn(user):
                return json.dumps({"socket":str(sock),"port":PORT,"user":user,"database":"postgres"})
            command=[args.launcher.resolve(strict=True)] if args.launcher else [binary,assets]
            panel=subprocess.Popen([*command,"0",ORIGIN,"--session-login-pg-env","STAGE_LOGIN",
                "--account-settings-manifest",manifest],env={**env,"STAGE_LOGIN":dsn("fixture_login"),
                "STAGE_READER":dsn("fixture_bundle_reader")},cwd=root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            assert select.select([panel.stdout],[],[],10)[0],"native listener timeout"
            address=panel.stdout.readline().strip()
            if not address.startswith("127.0.0.1:"):
                stdout,stderr=panel.communicate(timeout=5)
                raise AssertionError(f"native listener unavailable: {address} {stdout} {stderr}")
            def path(account):return API+f"/{account}/links"
            a=assert_status(request(address,"GET",path(1)),200)
            b=assert_status(request(address,"GET",path(2)),200)
            own1=assert_status(request(address,"GET","/api/user/links",cookie="user-fixture"),200)
            own2=assert_status(request(address,"GET","/api/user/links",cookie="other-fixture"),200)
            assert a[2]==own1[2] and b[2]==own2[2] and a[2]!=b[2]
            assert a[1]["content-type"]==own1[1]["content-type"] and a[1]["content-length"]==own1[1]["content-length"]
            fixture=Path(__file__).resolve().parents[1]/"runtime_session_login/user_links_node_fixture.jsonl"
            expected=json.loads(fixture.read_text().splitlines()[0])
            assert a[2].decode()==expected["body"]
            for cookie in [None,"user-fixture","other-fixture","disabled-fixture","expired-fixture"]:
                denied=assert_status(request(address,"GET",path(2),cookie=cookie),401)
                assert denied[2]==b'{"error":"unauthorized"}'
            browser=assert_status(request(address,"GET",path(2),cookie=None,extra={"Accept":"text/html"}),302)
            assert browser[1]["location"]=="/admin"
            for account in [3,4,5,6,42]:
                response=assert_status(request(address,"GET",path(account)),404)
                assert response[2]==b'{"error":"not found"}'
            assert assert_status(request(address,"GET",path("0001")),200)[2]==a[2]
            assert sql("select count(*) from subscription_tokens where last_used_at is not null").strip()=="0"
            print("native admin links HTTP: Node exact wire, distinct target, role/expiry, disabled/missing/token, no login/password grant or token writes passed")
        finally:
            if panel and panel.poll() is None:panel.terminate();panel.wait(timeout=5)
            if (db/"postmaster.pid").exists():pgcmd("pg_ctl","-D",db,"-m","fast","-w","stop")

if __name__=="__main__":main()
