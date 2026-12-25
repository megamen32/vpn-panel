#!/usr/bin/env python3
"""Actual endpoint-health fixture-only POST→GET, existing API key and local atomic writer."""
import argparse,json,secrets,select,subprocess
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from catalog_owner_http import fixture_directory,request,assert_status,ORIGIN
PORT=55486
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--binary",required=True,type=Path);p.add_argument("--launcher",type=Path);p.add_argument("--pg-bin",required=True,type=Path);p.add_argument("--baseline-red",action="store_true");a=p.parse_args()
 with fixture_directory() as lab:
  db=lab/"db";sock=lab/"socket";sock.mkdir(mode=0o700);assets=lab/"assets";assets.mkdir()
  nonce=secrets.token_hex(16);marker=lab/".bezvpn-endpoint-health-fixture";marker.write_text(nonce);marker.chmod(0o600)
  env={"PATH":"/usr/bin:/bin","HOME":str(lab),"LANG":"C","TZ":"UTC"}
  def pgcmd(name,*arguments):return subprocess.run([a.pg_bin/name,*arguments],env=env,check=True,text=True,capture_output=True,timeout=30)
  def sql(query,user="fixture_owner"):return pgcmd("psql","-X","-A","-t","-h",sock,"-p",str(PORT),"-U",user,"-d","postgres","-v","ON_ERROR_STOP=1","-c",query).stdout.strip()
  def dsn(user):return json.dumps({"socket":str(sock),"port":PORT,"user":user,"database":"postgres"})
  panels=[]
  def launch(admitted=True,role="fixture_health",key=True):
   cmd=[a.launcher.resolve(strict=True)] if a.launcher else [a.binary.resolve(strict=True),assets]
   flags=["--admin-users-pg-env","STAGE_ADMIN"]
   if not a.baseline_red:flags+=["--admin-endpoint-health-fixture-pg-env","STAGE_HEALTH"]
   e={**env,"STAGE_ADMIN":dsn("fixture_admin"),"STAGE_HEALTH":dsn(role)}
   if key:e["VPN_PANEL_HEALTH_API_KEY"]="fixture-health-key"
   panel=subprocess.Popen([*cmd,"0",ORIGIN,*flags],env=e,cwd=lab,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);panels.append(panel)
   assert select.select([panel.stdout],[],[],10)[0],"native listener timeout"
   addr=panel.stdout.readline().strip()
   if not admitted:
    out,err=panel.communicate(timeout=5);assert panel.returncode!=0 and not addr and not out and ("fixture owner" in err or "scoped role" in err);return None
   if not addr.startswith("127.0.0.1:"):raise AssertionError(panel.communicate(timeout=5))
   return addr
  try:
   pgcmd("initdb","-D",db,"-A","trust","--no-locale","--no-sync","-U","fixture_owner")
   pgcmd("pg_ctl","-D",db,"-l",lab/"postgres.log","-w","-o",f"-k {sock} -p {PORT} -c listen_addresses= -c cluster_name=bezvpn-health-fixture-{nonce}","start")
   sql((Path(__file__).with_name("account_lifecycle_seed.sql")).read_text())
   sql("""create role fixture_health login noinherit;
    create table endpoint_health(endpoint_id text primary key references endpoints(id) on delete cascade,latency_ms integer,speed_mbps numeric(6,1),exit_ip text,pass_count integer not null default 0,fail_count integer not null default 0,sites jsonb not null default '[]',checked_at timestamptz not null default now());
    insert into endpoints values('first',true,'synthetic'),('second',true,'synthetic'),('ignored',true,'synthetic');
    insert into endpoint_health(endpoint_id,latency_ms,pass_count) values('enabled-a',1,5);
    grant usage on schema public to fixture_health;
    grant select(endpoint_id,latency_ms,speed_mbps,exit_ip,pass_count,fail_count,sites,checked_at) on endpoint_health to fixture_admin;
    grant select(endpoint_id),insert(endpoint_id,latency_ms,speed_mbps,exit_ip,pass_count,fail_count,sites,checked_at),update(latency_ms,speed_mbps,exit_ip,pass_count,fail_count,sites,checked_at) on endpoint_health to fixture_health;
    """)
   assert sql("select not has_column_privilege('endpoint_health','latency_ms','SELECT') and not has_any_column_privilege('subscription_tokens','SELECT,INSERT,UPDATE') and not has_table_privilege('endpoint_health','DELETE')","fixture_health")=="t"
   addr=launch()
   oracle=json.loads((Path(__file__).resolve().parents[1]/"endpoint_health_node_fixture.json").read_text())
   good=oracle["good"]["body"]
   def send(body,cookie="admin-fixture",origin=ORIGIN,key=None,address=None):
    headers={"Content-Type":"application/json","Origin":origin}
    if key is not None:headers["Authorization"]="Bearer "+key
    return request(address or addr,"POST","/api/admin/endpoint-health",json.dumps(body),cookie=cookie,extra=headers)
   def state():return sql("select coalesce(json_agg(e order by endpoint_id)::text,'[]') from endpoint_health e")
   before=state()
   if a.baseline_red:
    assert_status(send(good),405);assert state()==before;print("BASELINE RED health POST unavailable");return
   assert_status(send(good,cookie=None),401);assert_status(send(good,cookie=None,key="wrong"),401)
   assert_status(send(good,cookie="user-fixture"),403);assert_status(send(good,origin="https://other.invalid"),403)
   for cookie in ["disabled-fixture","expired-fixture"]:assert_status(send(good,cookie=cookie),401)
   for case in oracle["invalid"]:assert_status(send(case["body"]),400)
   assert_status(send(oracle["noninteger"]["body"]),400)
   assert_status(send({"results":[{"endpoint":"first","error":"x"*1048576}]}),400)
   assert state()==before
   partial={"results":good["results"][:3]}
   rep=assert_status(send(partial,cookie=None,key="fixture-health-key",origin="https://other.invalid"),200)
   assert json.loads(rep[2])=={"ok":True,"updated":3}
   assert rep[1]["cache-control"]=="no-store" and b"fixture-health-key" not in rep[2]
   rep=assert_status(request(addr,"GET","/api/admin/endpoint-health"),200)
   rows={r["endpoint_id"]:r for r in json.loads(rep[2])["health"]}
   assert rows["first"]["speed_mbps"]=="12.5" and rows["first"]["latency_ms"]==25 and rows["first"]["sites"]==[{"label":"fixture","code":"200","ms":25.5,"ok":True}]
   assert rows["second"]["latency_ms"] is None and rows["second"]["speed_mbps"] is None and rows["second"]["sites"]==[]
   assert "ignored" not in rows and rows["enabled-a"]["pass_count"]==5
   assert json.loads(assert_status(send(good,cookie="user-fixture",key="fixture-health-key"),200)[2])==oracle["good"]["result"]
   latest=json.loads(state());first=next(r for r in latest if r["endpoint_id"]=="first");assert first["pass_count"]==0 and first["fail_count"]==3 and first["latency_ms"] is None
   assert json.loads(assert_status(send({"results":[{"endpoint":"missing-skipped","error":"unavailable","latency_ms":1.5}]}),200)[2])=={"ok":True,"updated":1}
   assert json.loads(assert_status(send({"results":[]}),200)[2])=={"ok":True,"updated":0}
   checkpoint=state()
   for bad in [{"endpoint":"unknown"},{"endpoint":"second","speed_mbps":1000000}]:
    rep=assert_status(send({"results":[{"endpoint":"first","pass":123},bad]}),500)
    assert json.loads(rep[2])=={"error":"endpoint health batch rolled back"} and state()==checkpoint
   # Two real concurrent upserts preserve one complete row, never torn columns.
   with ThreadPoolExecutor(max_workers=2) as pool:
    results=list(pool.map(lambda n:send({"results":[{"endpoint":"first","latency_ms":n,"pass":n,"fail":n}]}),[2,3]))
   assert all(x[0]==200 for x in results)
   row=next(r for r in json.loads(state()) if r["endpoint_id"]=="first")
   assert (row["latency_ms"],row["pass_count"],row["fail_count"]) in [(2,2,2),(3,3,3)]
   disabled_key_addr=launch(key=False)
   assert_status(send(good,cookie=None,key="fixture-health-key",address=disabled_key_addr),401)
   assert_status(send(good,address=disabled_key_addr),200)
   marker.unlink();launch(admitted=False);marker.write_text("0"*32);marker.chmod(0o600);launch(admitted=False);marker.write_text(nonce)
   for grant in ["grant select(latency_ms) on endpoint_health to fixture_health","grant select(token) on subscription_tokens to fixture_health","grant delete on endpoint_health to fixture_health"]:
    sql(grant);launch(admitted=False);sql(grant.replace("grant ","revoke ",1).replace(" to fixture_health"," from fixture_health"))
   print("Health actual POST→GET, canonical bearer and admin cookie/CSRF, skip/duplicates/received count, atomic FK/numeric rollback, concurrent complete rows and fixture/role gates GREEN")
  finally:
   for panel in panels:
    if panel.poll() is None:panel.terminate();panel.wait(timeout=10)
   if (db/"postmaster.pid").exists():pgcmd("pg_ctl","-D",db,"-m","fast","-w","stop")
if __name__=="__main__":main()
