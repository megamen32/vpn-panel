#!/usr/bin/env python3
"""Real authenticated native admin update against an isolated synthetic database."""
import argparse
import json
from pathlib import Path
import select
import subprocess
from urllib.parse import urlencode
from catalog_owner_http import fixture_directory, request, assert_status, ORIGIN

PORT=55500
API="/api/admin/users"
GOOD={"Content-Type":"application/json","Origin":ORIGIN,"Sec-Fetch-Site":"same-origin"}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary",required=True,type=Path)
    parser.add_argument("--launcher",type=Path)
    parser.add_argument("--pg-bin",required=True,type=Path)
    parser.add_argument("--node",type=Path)
    parser.add_argument("--settings",action="store_true")
    parser.add_argument("--node-oracle",type=Path)
    args=parser.parse_args()
    binary=args.binary.resolve(strict=True)
    pg=args.pg_bin.resolve(strict=True)
    with fixture_directory() as root:
        db=root/"db"; sock=root/"socket"; sock.mkdir(mode=0o700)
        assets=root/"assets"; assets.mkdir()
        env={"PATH":"/usr/bin:/bin","HOME":str(root),"LANG":"C"}
        def pgcmd(name,*arguments):
            return subprocess.run([pg/name,*arguments],env=env,check=True,text=True,capture_output=True,timeout=30)
        def sql(query,user="fixture_owner"):
            return pgcmd("psql","-X","-A","-t","-h",sock,"-p",str(PORT),"-U",user,"-d","postgres",
                         "-v","ON_ERROR_STOP=1","-c",query).stdout.strip()
        panel=None
        try:
            pgcmd("initdb","-D",db,"-A","trust","--no-locale","--no-sync","-U","fixture_owner")
            pgcmd("pg_ctl","-D",db,"-l",root/"postgres.log","-w","-o",f"-k {sock} -p {PORT} -c listen_addresses=","start")
            sql("""create role fixture_auth login noinherit;
                create role fixture_writer login noinherit;
                create role fixture_login login noinherit;
                create table accounts(id bigint primary key,login text not null unique,role text not null,enabled boolean not null,
                    password_hash text not null,display_name text not null,updated_at timestamptz not null default now());
                create table sessions(id text primary key,account_id bigint references accounts(id),expires_at timestamptz not null);
                insert into accounts(id,login,role,enabled,password_hash,display_name) values
                    (1,'customer','user',true,'synthetic-old-hash','Customer'),
                    (2,'other','user',true,'synthetic-other-hash','Other'),
                    (9,'admin','admin',true,'synthetic-admin-hash','Admin'),
                    (10,'disabled-admin','admin',false,'synthetic-disabled-hash','Disabled');
                insert into sessions values ('admin-fixture',9,now()+interval '1 hour'),('user-fixture',1,now()+interval '1 hour'),
                    ('disabled-fixture',10,now()+interval '1 hour'),('expired-fixture',9,now()-interval '1 hour');
                create table vpn_clients(id bigint primary key,account_id bigint unique references accounts(id),enabled boolean not null,updated_at timestamptz not null default now());
                create table endpoints(id text primary key,enabled boolean not null,config jsonb not null);
                create table client_profiles(client_id bigint references vpn_clients(id),endpoint_id text references endpoints(id),primary key(client_id,endpoint_id));
                create table subscription_tokens(client_id bigint references vpn_clients(id),token text);
                insert into vpn_clients(id,account_id,enabled) values (11,1,true),(22,2,true),(99,9,true);
                insert into endpoints values ('public-disabled',false,'{"public_catalog":true}'),('private-disabled',false,'{}'),
                    ('private-keep',false,'{}'),('public-enabled',true,'{"public_catalog":true}'),('private-enabled',true,'{}');
                insert into client_profiles values (11,'public-disabled'),(11,'private-disabled'),(22,'private-disabled'),(99,'private-disabled');
                grant usage on schema public to fixture_auth,fixture_writer,fixture_login;
                grant select(id,role,enabled) on accounts to fixture_auth;
                grant select(id,account_id,expires_at) on sessions to fixture_auth;
                grant select(id,role,login,display_name,enabled) on accounts to fixture_writer;
                grant update(login,display_name,password_hash,enabled,updated_at) on accounts to fixture_writer;
                grant select(id,account_id) on vpn_clients to fixture_writer;
                grant update(enabled,updated_at) on vpn_clients to fixture_writer;
                grant select(id,enabled,config) on endpoints to fixture_writer;
                grant select(client_id,endpoint_id),insert(client_id,endpoint_id),delete on client_profiles to fixture_writer;
                grant select(id,login,role,enabled,password_hash) on accounts to fixture_login;
                grant insert(id,account_id,expires_at) on sessions to fixture_login;""")
            if args.settings:
                sql("""alter table accounts add column endpoint_scope text not null default 'working';
                  alter table accounts add column routing_enabled boolean not null default true;
                  insert into accounts(id,login,role,enabled,password_hash,display_name) values
                    (21,'oracle-mirror','user',false,'synthetic-mirror','Mirror'),
                    (42,'no-client','user',true,'synthetic-no-client','No Client');
                  update accounts set enabled=false where id=2;
                  update vpn_clients set enabled=false where account_id=2;
                  insert into vpn_clients(id,account_id,enabled) values(211,21,false);
                  insert into client_profiles values(211,'private-disabled');
                  grant update(endpoint_scope,routing_enabled) on accounts to fixture_writer;""")
            assert sql("select not has_column_privilege('accounts','password_hash','SELECT') and has_column_privilege('accounts','password_hash','UPDATE') and not has_any_column_privilege('sessions','SELECT,INSERT,UPDATE') and not has_table_privilege('accounts','DELETE')","fixture_writer")=="t"
            def dsn(user):
                return json.dumps({"socket":str(sock),"port":PORT,"user":user,"database":"postgres"})
            command=[args.launcher.resolve(strict=True)] if args.launcher else [binary,assets]
            for invalid in ["fixture_auth","fixture_owner"]:
                denied=subprocess.run([*command,"0",ORIGIN,"--admin-users-pg-env","STAGE_AUTH",
                    "--session-login-pg-env","STAGE_LOGIN","--admin-account-writer-pg-env","STAGE_WRITER"],
                    env={**env,"STAGE_AUTH":dsn("fixture_auth"),"STAGE_LOGIN":dsn("fixture_login"),"STAGE_WRITER":dsn(invalid)},
                    cwd=root,capture_output=True,text=True,timeout=10)
                assert denied.returncode!=0 and not denied.stdout.startswith("127.0.0.1:")
            command += ["0",ORIGIN,"--admin-users-pg-env","STAGE_AUTH",
                "--session-login-pg-env","STAGE_LOGIN","--admin-account-writer-pg-env","STAGE_WRITER"]
            if args.settings:
                command+=["--admin-account-settings-write"]
                sql("revoke update(endpoint_scope,routing_enabled) on accounts from fixture_writer")
                denied=subprocess.run(command,env={**env,"STAGE_AUTH":dsn("fixture_auth"),"STAGE_LOGIN":dsn("fixture_login"),
                    "STAGE_WRITER":dsn("fixture_writer")},cwd=root,capture_output=True,text=True,timeout=10)
                assert denied.returncode!=0 and not denied.stdout.startswith("127.0.0.1:")
                assert "scope writer privileges" in denied.stderr
                sql("grant update(endpoint_scope,routing_enabled) on accounts to fixture_writer")
            panel=subprocess.Popen(command,
                env={**env,"STAGE_AUTH":dsn("fixture_auth"),"STAGE_LOGIN":dsn("fixture_login"),"STAGE_WRITER":dsn("fixture_writer")},
                cwd=root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            assert select.select([panel.stdout],[],[],10)[0],"native listener timeout"
            address=panel.stdout.readline().strip()
            if not address.startswith("127.0.0.1:"):
                stdout,stderr=panel.communicate(timeout=5)
                raise AssertionError(f"native listener unavailable: {address} {stdout} {stderr}")
            def patch(account,body,cookie="admin-fixture",extra=GOOD,status=200):
                response=assert_status(request(address,"PATCH",API+f"/{account}",json.dumps(body),cookie,extra),status)
                return json.loads(response[2])
            for cookie in [None,"user-fixture","disabled-fixture","expired-fixture"]:
                assert patch(1,{"login":"must-not-write"},cookie=cookie,status=401)=={"error":"unauthorized"}
            patch(1,{"login":"must-not-write"},extra={**GOOD,"Origin":"https://evil.example.test"},status=403)
            patch(1,{"login":""},status=400)
            assert sql("select login from accounts where id=1")=="customer"
            assert patch(1,{"login":"changed","displayName":"New Name","enabled":False,"endpointIds":["private-keep"]})=={"ok":True}
            assert sql("select login||'|'||display_name||'|'||enabled||'|'||password_hash from accounts where id=1")=="changed|New Name|false|synthetic-old-hash"
            assert sql("select enabled from vpn_clients where id=11")=="f"
            assert sql("select string_agg(endpoint_id,',' order by endpoint_id) from client_profiles where client_id=11")=="private-enabled,private-keep,public-disabled,public-enabled"
            assert sql("select string_agg(endpoint_id,',' order by endpoint_id) from client_profiles where client_id=22")=="private-disabled"
            patch(1,{"displayName":"rollback","endpointIds":["missing-fk"]},status=500)
            assert sql("select display_name from accounts where id=1")=="New Name"
            assert sql("select string_agg(endpoint_id,',' order by endpoint_id) from client_profiles where client_id=11")=="private-enabled,private-keep,public-disabled,public-enabled"
            patch(9,{"enabled":False},status=404)
            assert sql("select enabled from vpn_clients where id=99")=="t"
            patch(999,{"displayName":"missing"},status=404)
            result=assert_status(request(address,"POST",API+"/1/update",urlencode({"displayName":"Form Name"}),
                extra={**GOOD,"Content-Type":"application/x-www-form-urlencoded"}),302)
            assert result[1]["location"]=="/admin/users/1"
            assert sql("select display_name||'|'||enabled from accounts where id=1")=="Form Name|false"
            assert sql("select count(*) from client_profiles where client_id=11 and endpoint_id='private-keep'")=="0"
            patch(1,{"password":"synthetic-new-password","enabled":True})
            envelope=sql("select password_hash from accounts where id=1")
            assert envelope.startswith("scrypt$") and len(envelope)==168 and envelope!="synthetic-old-hash"
            if args.node:
                check=subprocess.run([args.node,"-e","const fs=require('fs'),c=require('crypto');const h=fs.readFileSync(0,'utf8').split('$');if(h[0]!=='scrypt'||c.scryptSync('synthetic-new-password',h[1],64).toString('hex')!==h[2])process.exit(1)"],
                    input=envelope,text=True,check=True,capture_output=True,timeout=10)
            login=assert_status(request(address,"POST","/api/user/login",urlencode({"login":"changed","password":"synthetic-new-password"}),
                cookie=None,extra={"Content-Type":"application/x-www-form-urlencoded"}),302)
            assert "vpn_panel_sid=" in login[1]["set-cookie"]
            patch(1,{"password":"synthetic-new-password","enabled":True})
            next_envelope=sql("select password_hash from accounts where id=1")
            assert next_envelope.split("$")[1]!=envelope.split("$")[1]
            assert sql("select enabled from vpn_clients where id=11")=="t"
            if args.settings:
                def setting(account,kind,body,status=200,cookie="admin-fixture",extra=GOOD):
                    return assert_status(request(address,"POST",API+f"/{account}/"+kind,json.dumps(body),cookie,extra),status)
                assert setting(2,"endpoint-scope",{"scope":"all"})[2]==b'{"ok":true}'
                assert setting(2,"routing/toggle",{"enabled":"false"},302)[1]["location"]=="/admin/users/2"
                assert sql("select endpoint_scope||'|'||routing_enabled from accounts where id=2")=="all|false"
                assert sql("select string_agg(endpoint_id,',' order by endpoint_id) from client_profiles where client_id=22")=="private-disabled,private-enabled,public-enabled"
                assert setting(2,"endpoint-scope",{"scope":"working"})[2]==b'{"ok":true}'
                assert sql("select count(*) from client_profiles where client_id=22")=="3"
                for denied in [None,"user-fixture","disabled-fixture","expired-fixture"]:
                    setting(2,"endpoint-scope",{"scope":"all"},401,cookie=denied)
                setting(2,"routing/toggle",{"enabled":"true"},403,extra={**GOOD,"Origin":"https://evil.example.test"})
                setting(2,"routing/toggle",{"enabled":True},400)
                setting(2,"endpoint-scope",{"scope":"oops"},400)
                for target in [9,42,99]:
                    assert setting(target,"endpoint-scope",{"scope":"all"},404)[2]==b'{"error":"user not found"}'
                    assert setting(target,"routing/toggle",{"enabled":"true"},404)[2]==b'{"error":"not found"}'
                if args.node_oracle:
                    repo=Path(__file__).resolve().parents[4]
                    response=subprocess.run([args.node_oracle,repo/"tests/admin-account-settings-oracle.mjs",
                        json.dumps({"host":str(sock),"port":PORT,"user":"fixture_owner","database":"postgres"})],
                        text=True,capture_output=True,check=True,timeout=30)
                    expected=json.loads(response.stdout)
                    assert expected=={"scope":sql("select endpoint_scope from accounts where id=2"),
                        "routing":sql("select routing_enabled from accounts where id=2")=="t",
                        "profiles":sql("select string_agg(endpoint_id,',' order by endpoint_id) from client_profiles where client_id=22").split(",")}
                sql("""delete from client_profiles where client_id=22 and endpoint_id='private-enabled';
                    create function fixture_fail_insert() returns trigger language plpgsql as $$
                    begin if new.client_id=22 and new.endpoint_id='private-enabled' then raise exception 'synthetic rollback'; end if; return new; end $$;
                    create trigger fixture_fail before insert on client_profiles for each row execute function fixture_fail_insert();""")
                setting(2,"endpoint-scope",{"scope":"all"},500)
                assert sql("select endpoint_scope from accounts where id=2")=="working"
                assert sql("select count(*) from client_profiles where client_id=22")=="2"
                print("native account settings: exact Node mirror scope/backfill/routing, disabled target, auth/CSRF, no client/admin denial, backfill rollback passed")
            print("native admin mutation HTTP: auth/CSRF, PATCH/form, no-password preserves hash without SELECT, FK rollback, role target fence, native and Node synthetic password verification passed")
        finally:
            if panel and panel.poll() is None:panel.terminate();panel.wait(timeout=5)
            if (db/"postmaster.pid").exists():pgcmd("pg_ctl","-D",db,"-m","fast","-w","stop")

if __name__=="__main__":main()
