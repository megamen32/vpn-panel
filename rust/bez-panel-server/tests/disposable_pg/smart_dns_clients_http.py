#!/usr/bin/env python3
"""Actual installed SmartDNS generate/toggle, isolated exact writer role only."""
import argparse,json,re,select,subprocess
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from catalog_owner_http import fixture_directory,request,assert_status,ORIGIN
PORT=55478
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--binary",required=True,type=Path);p.add_argument("--launcher",type=Path);p.add_argument("--pg-bin",required=True,type=Path);p.add_argument("--baseline-red",action="store_true");a=p.parse_args()
 with fixture_directory() as lab:
  db=lab/"db";sock=lab/"socket";sock.mkdir(mode=0o700);assets=lab/"assets";assets.mkdir()
  env={"PATH":"/usr/bin:/bin","HOME":str(lab),"LANG":"C","TZ":"UTC"}
  def pgcmd(name,*arguments):return subprocess.run([a.pg_bin/name,*arguments],env=env,check=True,text=True,capture_output=True,timeout=30)
  def sql(query,user="fixture_owner"):return pgcmd("psql","-X","-A","-t","-h",sock,"-p",str(PORT),"-U",user,"-d","postgres","-v","ON_ERROR_STOP=1","-c",query).stdout.strip()
  def dsn(user):return json.dumps({"socket":str(sock),"port":PORT,"user":user,"database":"postgres"})
  panels=[]
  def launch(writer="fixture_dns",admitted=True):
   cmd=[a.launcher.resolve(strict=True)] if a.launcher else [a.binary.resolve(strict=True),assets]
   flags=["--admin-users-pg-env","STAGE_ADMIN"]
   if not a.baseline_red:flags+=["--admin-smart-dns-writer-pg-env","STAGE_DNS"]
   panel=subprocess.Popen([*cmd,"0",ORIGIN,*flags],env={**env,"STAGE_ADMIN":dsn("fixture_admin"),"STAGE_DNS":dsn(writer)},cwd=lab,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);panels.append(panel)
   assert select.select([panel.stdout],[],[],10)[0],"native listener timeout"
   addr=panel.stdout.readline().strip()
   if not admitted:
    out,err=panel.communicate(timeout=5);assert panel.returncode!=0 and not addr and not out and "scoped role" in err;return None
   if not addr.startswith("127.0.0.1:"):raise AssertionError(panel.communicate(timeout=5))
   return addr
  try:
   pgcmd("initdb","-D",db,"-A","trust","--no-locale","--no-sync","-U","fixture_owner")
   pgcmd("pg_ctl","-D",db,"-l",lab/"postgres.log","-w","-o",f"-k {sock} -p {PORT} -c listen_addresses=","start")
   sql((Path(__file__).with_name("account_lifecycle_seed.sql")).read_text())
   sql("""create role fixture_dns login noinherit;
    create table smart_dns_clients(account_id bigint primary key references accounts(id),client_id text not null unique,enabled boolean not null default true,created_at timestamptz not null default now(),updated_at timestamptz not null default now());
    insert into smart_dns_clients(account_id,client_id,enabled) values(3,repeat('b',48),false);
    update accounts set enabled=false where id=5;update vpn_clients set enabled=false where account_id=5;
    grant usage on schema public to fixture_dns;
    grant select(id,role) on accounts to fixture_dns;grant select(account_id) on vpn_clients to fixture_dns;
    grant select(account_id),insert(account_id,client_id,enabled,updated_at),update(client_id,enabled,updated_at) on smart_dns_clients to fixture_dns;
    """)
   assert sql("select not has_column_privilege('smart_dns_clients','client_id','SELECT') and not has_any_column_privilege('subscription_tokens','SELECT,INSERT,UPDATE') and not has_column_privilege('accounts','password_hash','SELECT')","fixture_dns")=="t"
   addr=launch()
   def post(id,action,body="{}",cookie="admin-fixture",origin=ORIGIN,ctype="application/json"):
    return request(addr,"POST",f"/api/admin/users/{id}/smart-dns/{action}",body,cookie=cookie,extra={"Content-Type":ctype,"Origin":origin})
   def observed(id):return sql(f"select client_id||':'||enabled::text||':'||created_at::text from smart_dns_clients where account_id={id}")
   other=observed(3)
   if a.baseline_red:
    assert_status(post(2,"generate"),404);assert observed(2)=="" and observed(3)==other;print("BASELINE RED SmartDNS routes absent");return
   for cookie in [None,"user-fixture","disabled-fixture","expired-fixture"]:
    assert_status(post(2,"generate",cookie=cookie),401)
   assert_status(post(2,"generate",origin="https://other.invalid"),403)
   for invalid in [True,False,"TRUE","",None,["true","false"]]:
    assert_status(post(3,"toggle",json.dumps({"enabled":invalid})),400)
   assert_status(post(3,"toggle","enabled=true&enabled=false",ctype="application/x-www-form-urlencoded"),400)
   assert_status(post("02","generate"),400)
   for missing in [1,4,999]:
    assert json.loads(assert_status(post(missing,"generate"),404)[2])=={"error":"not found"}
   assert json.loads(assert_status(post(2,"toggle",'{"enabled":"true"}'),404)[2])=={"error":"smart dns client not found"}
   assert observed(2)=="" and observed(3)==other
   rep=assert_status(post(2,"generate"),302);assert rep[1]["location"]=="/admin/users/2" and rep[1]["cache-control"]=="no-store" and not rep[2]
   before=observed(2);old,enabled,created=before.split(":",2);assert re.fullmatch("[0-9a-f]{48}",old) and enabled=="true"
   assert_status(post(2,"toggle","enabled=false",ctype="application/x-www-form-urlencoded"),302)
   assert observed(2)==old+":false:"+created
   assert_status(post(2,"generate"),302);new,enabled,same=observed(2).split(":",2);assert new!=old and enabled=="true" and same==created
   assert_status(post(5,"generate"),302);assert re.fullmatch("[0-9a-f]{48}",observed(5).split(":",1)[0])
   prior=observed(2)
   sql("""create function fixture_collision() returns trigger language plpgsql as $$begin if new.account_id=2 then new.client_id=repeat('b',48);end if;return new;end$$;
    create trigger fixture_collision before insert or update on smart_dns_clients for each row execute function fixture_collision();""")
   failed=assert_status(post(2,"generate"),500);assert "location" not in failed[1] and b"verify account state" in failed[2];assert observed(2)==prior and observed(3)==other
   sql("drop trigger fixture_collision on smart_dns_clients")
   with ThreadPoolExecutor(max_workers=2) as pool:
    results=list(pool.map(lambda _:post(2,"generate"),range(2)))
   assert all(x[0]==302 for x in results);assert sql("select count(*) from smart_dns_clients where account_id=2")=="1";assert observed(3)==other
   for extra in ["grant select(client_id) on smart_dns_clients to fixture_dns","grant select(token) on subscription_tokens to fixture_dns","grant update(enabled) on accounts to fixture_dns"]:
    sql(extra);launch(admitted=False);sql(extra.replace("grant ","revoke ",1).replace(" to fixture_dns"," from fixture_dns"))
   print("SmartDNS installed HTTP generate/rotate/toggle exact scoped CTE; auth/CSRF/body/target, disabled user, collision rollback, concurrent same user, overprivileged roles denied GREEN")
  finally:
   for panel in panels:
    if panel.poll() is None:panel.terminate();panel.wait(timeout=10)
   if (db/"postmaster.pid").exists():pgcmd("pg_ctl","-D",db,"-m","fast","-w","stop")
if __name__=="__main__":main()
