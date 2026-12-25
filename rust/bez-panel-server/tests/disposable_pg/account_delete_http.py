#!/usr/bin/env python3
"""DELETE route acceptance only in private synthetic Unix PG cluster, no external cleanup."""
import argparse,json,secrets,select,subprocess
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from catalog_owner_http import fixture_directory,request,assert_status,ORIGIN
PORT=55482
MARKER=".bezvpn-account-delete-fixture"
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--binary",required=True,type=Path);p.add_argument("--launcher",type=Path);p.add_argument("--pg-bin",required=True,type=Path);p.add_argument("--baseline-red",action="store_true");a=p.parse_args()
 with fixture_directory() as lab:
  db=lab/"db";sock=lab/"socket";sock.mkdir(mode=0o700);assets=lab/"assets";assets.mkdir()
  nonce=secrets.token_hex(16);marker=lab/MARKER;marker.write_text(nonce);marker.chmod(0o600)
  env={"PATH":"/usr/bin:/bin","HOME":str(lab),"LANG":"C","TZ":"UTC"}
  def pgcmd(name,*arguments):return subprocess.run([a.pg_bin/name,*arguments],env=env,check=True,text=True,capture_output=True,timeout=30)
  def sql(query,user="fixture_owner"):return pgcmd("psql","-X","-A","-t","-h",sock,"-p",str(PORT),"-U",user,"-d","postgres","-v","ON_ERROR_STOP=1","-c",query).stdout.strip()
  def dsn(user):return json.dumps({"socket":str(sock),"port":PORT,"user":user,"database":"postgres"})
  panels=[]
  def launch(admitted=True,role="fixture_delete"):
   cmd=[a.launcher.resolve(strict=True)] if a.launcher else [a.binary.resolve(strict=True),assets]
   flags=["--admin-users-pg-env","STAGE_ADMIN"]
   if not a.baseline_red:flags+=["--admin-account-delete-fixture-pg-env","STAGE_DELETE"]
   panel=subprocess.Popen([*cmd,"0",ORIGIN,*flags],env={**env,"STAGE_ADMIN":dsn("fixture_admin"),"STAGE_DELETE":dsn(role)},cwd=lab,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);panels.append(panel)
   assert select.select([panel.stdout],[],[],10)[0],"native listener timeout"
   addr=panel.stdout.readline().strip()
   if not admitted:
    out,err=panel.communicate(timeout=5);assert panel.returncode!=0 and not addr and not out and ("fixture owner" in err or "scoped role" in err);return None
   if not addr.startswith("127.0.0.1:"):raise AssertionError(panel.communicate(timeout=5))
   return addr
  try:
   pgcmd("initdb","-D",db,"-A","trust","--no-locale","--no-sync","-U","fixture_owner")
   pgcmd("pg_ctl","-D",db,"-l",lab/"postgres.log","-w","-o",f"-k {sock} -p {PORT} -c listen_addresses= -c cluster_name=bezvpn-delete-fixture-{nonce}","start")
   sql((Path(__file__).with_name("account_lifecycle_seed.sql")).read_text())
   sql("""create role fixture_delete login noinherit;
    alter table sessions drop constraint sessions_account_id_fkey;
    alter table sessions add foreign key(account_id) references accounts(id) on delete cascade;
    create table smart_dns_clients(account_id bigint primary key references accounts(id) on delete cascade,client_id text,enabled boolean);
    create table happ_installs(account_id bigint primary key references accounts(id) on delete cascade,install_code text);
    create table happ_hwids(id bigint primary key,account_id bigint references accounts(id) on delete cascade,hwid text);
    create table bez_endpoint_reports(account_id bigint not null references accounts(id) on delete cascade,report text);
    create table bez_device_status(account_id bigint not null references accounts(id) on delete cascade,state text);
    create table bez_support_devices(account_id bigint not null references accounts(id) on delete cascade,device_id text,primary key(account_id,device_id));
    create table bez_support_requests(id bigint primary key,account_id bigint not null,device_id text,admin_id bigint references accounts(id) on delete set null,foreign key(account_id,device_id) references bez_support_devices(account_id,device_id) on delete cascade);
    create table usage_events(id bigint primary key,account_id bigint references accounts(id) on delete set null,client_id bigint references vpn_clients(id) on delete set null,event_type text);
    insert into smart_dns_clients values(2,'synthetic-a',true),(3,'synthetic-b',false);
    insert into happ_installs values(2,'fixture-code-a'),(3,'fixture-code-b');
    insert into happ_hwids values(21,2,'a'),(31,3,'b');
    insert into bez_endpoint_reports values(2,'a'),(3,'b');
    insert into bez_device_status values(2,'a'),(3,'b');
    insert into bez_support_devices values(2,'shared-device'),(3,'shared-device');
    insert into bez_support_requests values(21,2,'shared-device',1),(31,3,'shared-device',2);
    insert into usage_events values(21,2,20,'fixture-a'),(31,3,30,'fixture-b');
    grant usage on schema public to fixture_delete;
    grant select(id,role),delete on accounts to fixture_delete;
    """)
   assert sql("select not has_any_column_privilege('subscription_tokens','SELECT,INSERT,UPDATE') and not has_table_privilege('subscription_tokens','DELETE') and not has_column_privilege('accounts','password_hash','SELECT')","fixture_delete")=="t"
   addr=launch()
   def delete(id,cookie="admin-fixture",origin=ORIGIN):return request(addr,"DELETE",f"/api/admin/users/{id}",cookie=cookie,extra={"Origin":origin})
   def state():
    return sql("""select json_build_object('accounts',(select array_agg(id order by id) from accounts),'clients',(select array_agg(id order by id) from vpn_clients),'tokens',(select array_agg(id order by id) from subscription_tokens),'profiles',(select array_agg(client_id order by client_id) from client_profiles),'sessions',(select array_agg(account_id order by account_id) from sessions),'dns',(select array_agg(account_id order by account_id) from smart_dns_clients),'happ',(select array_agg(account_id order by account_id) from happ_installs),'hwids',(select array_agg(account_id order by account_id) from happ_hwids),'reports',(select array_agg(account_id order by account_id) from bez_endpoint_reports),'devices',(select array_agg(account_id order by account_id) from bez_device_status),'support',(select array_agg(account_id order by account_id) from bez_support_devices),'requests',(select json_agg(json_build_array(id,account_id,admin_id) order by id) from bez_support_requests),'usage',(select json_agg(json_build_array(id,account_id,client_id) order by id) from usage_events))""")
   before=state()
   if a.baseline_red:
    assert_status(delete(2),404);assert state()==before;print("BASELINE RED DELETE unavailable");return
   for cookie in [None,"user-fixture","disabled-fixture","expired-fixture"]:assert_status(delete(2,cookie=cookie),401)
   assert_status(delete(2,origin="https://other.invalid"),403)
   for invalid in ["02","0","-1","9223372036854775808"]:assert_status(delete(invalid),400)
   for ignored in [1,999]:
    rep=assert_status(delete(ignored),200);assert json.loads(rep[2])=={"ok":True};assert rep[1]["cache-control"]=="no-store"
   assert state()==before
   sql("""create function fixture_abort_cascade() returns trigger language plpgsql as $$begin if old.account_id=2 then raise exception 'synthetic rollback';end if;return old;end$$;
    create trigger fixture_abort_cascade before delete on happ_hwids for each row execute function fixture_abort_cascade();""")
   failed=assert_status(delete(2),500);assert json.loads(failed[2])=={"error":"account deletion rolled back"};assert state()==before
   sql("drop trigger fixture_abort_cascade on happ_hwids")
   rep=assert_status(delete(2),200);assert json.loads(rep[2])=={"ok":True}
   after=json.loads(state())
   assert 2 not in after["accounts"] and {1,3}.issubset(after["accounts"])
   assert 20 not in after["clients"] and 30 in after["clients"]
   assert 101 not in after["tokens"] and 102 not in after["tokens"] and 103 in after["tokens"]
   assert 20 not in after["profiles"] and 30 in after["profiles"] and 2 not in after["sessions"]
   for key in ["dns","happ","hwids","reports","devices","support"]:assert after[key]==[3],(key,after[key])
   assert after["requests"]==[[31,3,None]] and after["usage"]==[[21,None,None],[31,3,30]]
   assert json.loads(assert_status(delete(2),200)[2])=={"ok":True} and json.loads(state())==after
   with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(lambda _:delete(5),range(2)))
   assert all(x[0]==200 and json.loads(x[2])=={"ok":True} for x in results)
   assert sql("select count(*) from accounts where id=5")=="0" and sql("select count(*) from accounts where id=3")=="1"
   marker.unlink();launch(admitted=False);marker.write_text("0"*32);marker.chmod(0o600);launch(admitted=False);marker.write_text(nonce)
   for grant in ["grant select(password_hash) on accounts to fixture_delete","grant delete on smart_dns_clients to fixture_delete"]:
    sql(grant);launch(admitted=False);sql(grant.replace("grant ","revoke ",1).replace(" to fixture_delete"," from fixture_delete"))
   launch(admitted=False,role="fixture_create")
   print("DELETE exact isolated fixture gate, Node idempotent result, complete cascade/set-null, atomic rollback, concurrent same account, auth/CSRF/role/sentinel denial GREEN")
  finally:
   for panel in panels:
    if panel.poll() is None:panel.terminate();panel.wait(timeout=10)
   if (db/"postmaster.pid").exists():pgcmd("pg_ctl","-D",db,"-m","fast","-w","stop")
if __name__=="__main__":main()
