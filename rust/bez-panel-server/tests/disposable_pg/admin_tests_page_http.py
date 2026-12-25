#!/usr/bin/env python3
"""Actual installed admin test dashboard using only disposable PostgreSQL."""
import argparse, datetime, json, os, select, subprocess, hashlib, concurrent.futures
from pathlib import Path
from catalog_owner_http import fixture_directory, request, assert_status, ORIGIN
PORT=55497
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--binary",required=True,type=Path);p.add_argument("--launcher",type=Path);p.add_argument("--pg-bin",required=True,type=Path);p.add_argument("--legacy-tsx",type=Path);p.add_argument("--baseline-red",action="store_true");p.add_argument("--write",action="store_true");a=p.parse_args()
 with fixture_directory() as root:
  db=root/"db";sock=root/"socket";sock.mkdir(mode=0o700);assets=root/"assets";assets.mkdir()
  env={"PATH":"/usr/bin:/bin","HOME":str(root),"LANG":"C","TZ":"UTC"}
  def pgcmd(name,*args):return subprocess.run([a.pg_bin/name,*args],env=env,check=True,text=True,capture_output=True,timeout=30)
  def sql(query,user="fixture_owner"):return pgcmd("psql","-X","-A","-t","-h",sock,"-p",str(PORT),"-U",user,"-d","postgres","-v","ON_ERROR_STOP=1","-c",query).stdout.strip()
  plan={"httpChecks":[{"id":"telegram","label":"Telegram & <check>","url":"https://target.invalid/check","group":"gate","enabled":False}],"testTargets":[{"id":"fixture-runner","label":"Runner","runner":"ssh","sshHost":"hidden.fixture.invalid","sshPort":22,"mode":"docker","engine":"xray","enabled":False},{"id":"fixture-secondary","label":"Backup target","runner":"ssh","sshHost":"hidden.fixture.invalid","sshPort":22,"mode":"native","engine":"xray","enabled":False}]}
  # Explicit display owner; no real config.
  (root/"test-plan.json").write_text(json.dumps(plan))
  (root/"account-settings.json").write_text(json.dumps({"schemaVersion":1,"locale":"node-ascii-v1","readPgEnv":"UNUSED_FIXTURE","builtInOrder":[],"defaults":{},"artifacts":{}}))
  (root/"admin-tests.json").write_text(json.dumps({"schemaVersion":1,"timezone":"UTC","testPlanFile":"test-plan.json","accountSettingsFile":"account-settings.json"}))
  for path in (root/"test-plan.json",root/"account-settings.json",root/"admin-tests.json"):path.chmod(0o600)
  panel=None
  try:
   pgcmd("initdb","-D",db,"-A","trust","--no-locale","--no-sync","-U","fixture_owner")
   pgcmd("pg_ctl","-D",db,"-l",root/"postgres.log","-w","-o",f"-k {sock} -p {PORT} -c listen_addresses=","start")
   sql("""create role fixture_catalog_admin login noinherit;
    create role fixture_telemetry_reader login noinherit;
    create table accounts(id bigint primary key, role text not null, enabled boolean not null);
    create table sessions(id text primary key, account_id bigint references accounts(id), expires_at timestamptz not null);
    insert into accounts values(1,'admin',true),(2,'user',true),(3,'admin',false);
    insert into sessions values ('admin-fixture',1,now()+interval '1 hour'),('user-fixture',2,now()+interval '1 hour'),('disabled-fixture',3,now()+interval '1 hour');
    grant usage on schema public to fixture_catalog_admin,fixture_telemetry_reader;
    grant select(id,role,enabled) on accounts to fixture_catalog_admin;
    grant select(id,account_id,expires_at) on sessions to fixture_catalog_admin;
    create table endpoints(id text primary key,label text,kind text,enabled bool,sort_order int,private_fixture text,address text default 'fixture.invalid',port int default 443,profile_id text,config jsonb default '{}');
    insert into endpoints(id,label,kind,enabled,sort_order,private_fixture) values('fixture-ok','Works & <x>','vless-reality',true,1,'never-visible'),('fixture-fail','Fails','vless-reality',true,2,'never-visible'),('fixture-unknown','Disabled','vless-reality',false,3,'never-visible');
    create table endpoint_health(endpoint_id text,latency_ms int,speed_mbps numeric(9,2),exit_ip text,pass_count int,fail_count int,sites jsonb,checked_at timestamptz);
    insert into endpoint_health values('fixture-ok',10,12.30,null,2,0,'[{"ok":true,"label":"fixture","code":"a"}]',date_trunc('hour',now())-interval '2 hours 15 minutes'),('fixture-fail',null,null,null,0,1,'[{"ok":false,"label":"<failed>","code":"b"}]',date_trunc('hour',now())-interval '2 hours 15 minutes');
    grant select(id,label,kind,enabled,sort_order) on endpoints to fixture_catalog_admin;
    grant select on endpoint_health to fixture_catalog_admin;
    create table vpn_test_events(event_id text,run_id text,sequence integer,event_timestamp timestamptz,event_type text,profile text,target_id text,client text,access_method text,wire_method text,host_role text,network_class text,endpoint_id text,stage text,payload jsonb,received_at timestamptz);
    insert into vpn_test_events values ('a','r',1,now(),'endpoint_finished','quick','fixture','xray','socks-proxy','wifi','mac','lan','fixture-ok',null,'{"eligible":true}',now()),('b','r',2,now(),'stage_finished','quick','fixture','xray','socks-proxy','wifi','mac','lan','fixture-ok','telegram','{"ok":true,"latencyMs":100}',now());
    grant select on vpn_test_events to fixture_telemetry_reader;""")

   assert sql("select not has_column_privilege('endpoints','private_fixture','SELECT') and not has_table_privilege('vpn_test_events','SELECT')","fixture_catalog_admin")=="t"
   assert sql("select not has_table_privilege('accounts','SELECT') and not has_table_privilege('vpn_test_events','INSERT')","fixture_telemetry_reader")=="t"
   def dsn(user):return json.dumps({"socket":str(sock),"port":PORT,"user":user,"database":"postgres"})
   command=[a.launcher.resolve()] if a.launcher else [a.binary.resolve(),assets]
   command += ["0",ORIGIN,"--admin-users-pg-env","STAGE_ADMIN_DB","--vpn-tests-read-pg-env","STAGE_TELEMETRY_DB","--admin-tests-page-manifest",root/"admin-tests.json"]
   plan_path=root/"test-plan.json"
   def digest():return hashlib.sha256(plan_path.read_bytes()).hexdigest()
   def owner(op,sha,expected=True):
    done=subprocess.run([a.binary.resolve(),op,plan_path,sha],cwd=root,env=env,capture_output=True,text=True,timeout=10)
    assert (done.returncode==0)==expected,done.stderr
   def legacy_toggle(id,enabled,expected):
    if not a.legacy_tsx:return
    checkout=Path(__file__).resolve().parents[4]
    done=subprocess.run([a.legacy_tsx,checkout/"tests/admin-tests-page-runtime-oracle.ts",root,str(PORT),"toggle",id,str(enabled).lower()],cwd=checkout,env={**env,"VPN_PANEL_INFRA_CONFIG":str(checkout/"config/infrastructure.example.json")},capture_output=True,text=True,timeout=20)
    assert (done.returncode==0)==expected,done.stderr
   initial=digest()
   if a.write:
    if not a.baseline_red:
     owner("--fence-test-plan","0"*64,False)
     owner("--fence-test-plan",initial)
     legacy_toggle("fixture-runner",True,False)
     assert digest()==initial
    command += ["--admin-tests-targets-write"]
   panel=subprocess.Popen(command,env={**env,"STAGE_ADMIN_DB":dsn("fixture_catalog_admin"),"STAGE_TELEMETRY_DB":dsn("fixture_telemetry_reader")},cwd=root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
   assert select.select([panel.stdout],[],[],10)[0],"native listener timeout"
   address=panel.stdout.readline().strip()
   if a.baseline_red:
    assert not address.startswith("127.0.0.1:"),address
    assert panel.wait(timeout=5)!=0
    print("RED prior native binary rejects new startup option");return
   if not address.startswith("127.0.0.1:"):raise AssertionError(panel.stderr.read())
   def get(path,cookie="admin-fixture",extra=None):return request(address,"GET",path,cookie=cookie,extra=extra)

   def verify():
    body=assert_status(get("/admin/tests"),200)[2].decode()
    for snippet in ['id="current-endpoints"','id="test-status-bar"','12.30 Mbps','runQuickTest()','loadVpnTestHistory()','fixture-ok','&lt;failed&gt;','100.0%']:
     assert snippet in body,snippet
    assert "never-visible" not in body and "hidden.fixture.invalid" not in body
    if a.legacy_tsx:
     checkout=Path(__file__).resolve().parents[4]
     oracle=subprocess.run([a.legacy_tsx,checkout/"tests/admin-tests-page-runtime-oracle.ts",root,str(PORT)],cwd=checkout,env={**env,"VPN_PANEL_INFRA_CONFIG":str(checkout/"config/infrastructure.example.json")},capture_output=True,text=True,timeout=30)
     assert oracle.returncode==0,oracle.stderr
     if body!=oracle.stdout:
      at=next((i for i,(l,r) in enumerate(zip(body,oracle.stdout)) if l!=r),min(len(body),len(oracle.stdout)))
      raise AssertionError((at,body[max(0,at-60):at+150],oracle.stdout[max(0,at-60):at+150]))
   verify()
   assert "Resume" in assert_status(get("/admin/tests"),200)[2].decode()
   assert assert_status(get("/admin/endpoints"),302)[1]["location"]=="/admin/tests#current-endpoints"
   for cookie in [None,"user-fixture","disabled-fixture"]:
    assert_status(get("/admin/tests",cookie),401)
    assert_status(get("/admin/endpoints",cookie),401)
    assert assert_status(get("/admin/tests",cookie,{"Accept":"text/html"}),302)[1]["location"]=="/admin"
   if a.write:
    def patch(id,val,cookie="admin-fixture",origin=ORIGIN,raw=None):
     body=json.dumps({"enabled":val}) if raw is None else raw
     return request(address,"PATCH","/api/admin/endpoint-health/targets/"+id,body,cookie,{"Content-Type":"application/json","Origin":origin})
    assert_status(patch("fixture-runner",True,None),401)
    assert_status(patch("fixture-runner",True,origin="https://invalid.example"),403)
    assert_status(patch("fixture-runner","true"),400)
    assert_status(patch("fixture-runner",False,raw="{"),400)
    unknown=assert_status(patch("missing",True),404)
    assert json.loads(unknown[2])=={"error":"unknown test target: missing"}
    assert digest()==initial
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
     futures=[ex.submit(patch,id,True) for id in ["fixture-runner","fixture-secondary"]]
     responses=[f.result() for f in futures]
    for id,response in zip(["fixture-runner","fixture-secondary"],responses):
     assert response[0] in [200,409],response
     if response[0]==409:response=assert_status(patch(id,True),200)
     assert json.loads(response[2])=={"target":{"id":id,"enabled":True}}
    for row in plan["testTargets"]:row["enabled"]=True
    assert json.loads(plan_path.read_text())==plan
    assert "Pause" in assert_status(get("/admin/tests"),200)[2].decode()
    verify()
    latest=digest()
    owner("--rollback-test-plan",initial,False)
    pending=root/".test-plan.json.pending";pending.write_text("uncertain");pending.chmod(0o600)
    assert_status(patch("fixture-runner",False),500)
    assert_status(patch("fixture-runner",False,None),401)
    assert digest()==latest
    pending.unlink()
    owner("--rollback-test-plan",latest)
    assert_status(patch("fixture-runner",False),500)
    assert digest()==latest
    legacy_toggle("fixture-runner",False,True)
    if a.legacy_tsx:
     assert json.loads(plan_path.read_text())["testTargets"][0]["enabled"]==False
     verify()
    print("GREEN native PATCH→GET, stale fence/rollback, concurrent distinct changes without loss, malformed/unknown/CSRF/forbidden no-write, pending fail-closed and legacy owner rollback")
   else:
    plan["testTargets"][0]["enabled"]=True
    (root/"test-plan.json").write_text(json.dumps(plan))
    assert "Pause" in assert_status(get("/admin/tests"),200)[2].decode()
   (root/"test-plan.json").write_text("{}")
   assert_status(get("/admin/tests"),500)
   assert_status(get("/admin/tests",None),401)
   print("GREEN actual native admin page, scoped roles, same Node full HTML, alias, denied-before-source, plan refresh/fail-closed")

  finally:
   if panel and panel.poll() is None:panel.terminate();panel.wait(timeout=5)
   pgcmd("pg_ctl","-D",db,"-m","immediate","-w","stop")
if __name__=="__main__":main()
