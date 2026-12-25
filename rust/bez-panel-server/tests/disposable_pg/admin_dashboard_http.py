#!/usr/bin/env python3
"""Actual installed dashboard, only temporary Unix PG and owned fixed Geo fixture."""
import argparse,json,os,re,select,subprocess,threading,hashlib
from http.server import BaseHTTPRequestHandler,HTTPServer
from pathlib import Path
from catalog_owner_http import fixture_directory,request,assert_status,ORIGIN
PORT=55539
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--binary",required=True,type=Path);p.add_argument("--launcher",type=Path);p.add_argument("--pg-bin",required=True,type=Path);p.add_argument("--tsx",required=True,type=Path);p.add_argument("--baseline-red",action="store_true");a=p.parse_args()
 repo=Path(__file__).resolve().parents[4]
 with fixture_directory() as lab:
  db=lab/"db";sock=lab/"socket";sock.mkdir(mode=0o700);assets=lab/"assets";assets.mkdir()
  env={"PATH":"/usr/bin:/bin","HOME":str(lab),"LANG":"C","TZ":"UTC"}
  def pgcmd(name,*arguments):return subprocess.run([a.pg_bin/name,*arguments],env=env,check=True,text=True,capture_output=True,timeout=30)
  def sql(query,user="fixture_owner"):return pgcmd("psql","-X","-A","-t","-h",sock,"-p",str(PORT),"-U",user,"-d","postgres","-v","ON_ERROR_STOP=1","-c",query).stdout.strip()
  def dsn(user):return json.dumps({"socket":str(sock),"port":PORT,"user":user,"database":"postgres"})
  catalog=json.loads((repo/"config/infrastructure.example.json").read_text())["catalog"]["endpointOrder"];assert catalog and all(re.fullmatch(r"[a-z0-9-]+",i) for i in catalog)
  version=re.search(r'export const BEZ_CLIENT_VERSION = "([0-9.]+)"',(repo/"src/bez-version.ts").read_text()).group(1)
  artifacts=lab/"artifacts";(artifacts/version).mkdir(parents=True,mode=0o700)
  installer=artifacts/version/f"Bez-{version}-macos-arm64.pkg";installer.write_bytes(b"synthetic installed fixture")
  installer.with_name(installer.name+".json").write_text(json.dumps({"schema":"bez.desktop.installer.v1","platform":"macos-arm64","version":version,"file":installer.name,"size":installer.stat().st_size,"sourceCommit":"a"*40,"sha256":hashlib.sha256(installer.read_bytes()).hexdigest()}))
  account=lab/"account.json";account.write_text(json.dumps({"schemaVersion":1,"readPgEnv":"STAGE_ACCOUNT","locale":"node-ascii-v1","builtInOrder":catalog,"defaults":{"flow":"fixture-flow","sni":"fixture.example.test","fingerprint":"firefox","fragment":None},"artifacts":{"directory":"artifacts","version":version}}));account.chmod(0o600)
  cache=lab/"router-desync-status.json";cache.write_text(json.dumps({"serviceRunning":True,"scopeConfig":{"domains":["private.fixture.invalid"]},"checkedAt":"2026-01-02T03:04:05Z","rawRouterConfig":"DO_NOT_RENDER"}));cache.chmod(0o600)
  dashboard=lab/"dashboard.json";dashboard.write_text(json.dumps({"schemaVersion":1,"desyncCacheFile":str(cache)}));dashboard.chmod(0o600)
  hits=[]
  class Handler(BaseHTTPRequestHandler):
   def log_message(self,*args):pass
   def do_GET(self):
    hits.append(self.path);self.send_response(503);self.end_headers()
  # Bind only if free. Never probe an existing service or change its listener.
  server=HTTPServer(("127.0.0.1",21181),Handler,bind_and_activate=False);server.allow_reuse_address=False;server.server_bind();server.server_activate();thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
  panel=None
  try:
   pgcmd("initdb","-D",db,"-A","trust","--no-locale","--no-sync","-U","fixture_owner")
   pgcmd("pg_ctl","-D",db,"-l",lab/"postgres.log","-w","-o",f"-k {sock} -p {PORT} -c listen_addresses=","start")
   sql((Path(__file__).with_name("admin_detail_seed.sql")).read_text().replace("PRODUCT_ID",catalog[0]).replace("DIAGNOSTIC_ID","fixture-diagnostic"))
   sql("""grant select(login,display_name,routing_enabled,endpoint_scope,created_at) on accounts to fixture_admin;
    grant select(id,account_id,xray_uuid,enabled) on vpn_clients to fixture_admin;
    grant select(client_id,token,enabled,created_at) on subscription_tokens to fixture_admin;
    grant select(client_id,endpoint_id) on client_profiles to fixture_admin;
    grant select(id,label,kind,enabled,sort_order) on endpoints to fixture_admin;
    grant select(endpoint_id,latency_ms,speed_mbps,exit_ip,pass_count,fail_count,sites,checked_at) on endpoint_health to fixture_admin;
    grant select(account_id,status) on happ_installs to fixture_admin;
    grant select(account_id) on happ_hwids to fixture_admin;
    grant select(account_id,client_id,enabled) on smart_dns_clients to fixture_admin;
    insert into happ_hwids(id,account_id,install_code,hwid) values (1101,11,'unlinked','not-on-user-card');
    update accounts set created_at=now()+id*interval '1 second';
    update endpoint_health set checked_at=date_trunc('minute',now())-interval '10 minutes 30 seconds' where endpoint_id<>'fixture-diagnostic';
    """)
   cmd=[a.launcher.resolve()] if a.launcher else [a.binary.resolve(),assets]
   cmd+=["0",ORIGIN,"--admin-users-pg-env","STAGE_ADMIN","--session-login-pg-env","STAGE_LOGIN","--account-settings-manifest",account,"--geo-auto-status","--admin-dashboard-manifest",dashboard]
   panel=subprocess.Popen(cmd,env={**env,"STAGE_ADMIN":dsn("fixture_admin"),"STAGE_LOGIN":dsn("fixture_login"),"STAGE_ACCOUNT":dsn("fixture_account")},cwd=lab,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
   assert select.select([panel.stdout],[],[],12)[0],"native listener timeout"
   address=panel.stdout.readline().strip()
   if a.baseline_red:
    assert not address.startswith("127.0.0.1:");assert panel.wait(timeout=5)!=0;assert not hits;print("RED previous installed package has no dashboard startup flag");return
   if not address.startswith("127.0.0.1:"):raise AssertionError(panel.stderr.read())
   def get(cookie=None,extra=None):return request(address,"GET","/admin",cookie=cookie,extra=extra or {})
   def compare(body,mode='dashboard'):
    f=lab/"native-dashboard.html";f.write_bytes(body);f.chmod(0o600)
    result=subprocess.run([a.tsx.resolve(),repo/"tests/admin-dashboard-runtime-oracle.ts",str(lab),str(PORT),ORIGIN,str(f),mode],cwd=repo,env={**env,"VPN_PANEL_INFRA_CONFIG":str(repo/"config/infrastructure.example.json"),"BEZ_DESKTOP_INSTALLERS_DIR":str(artifacts)},capture_output=True,timeout=30)
    if result.returncode:raise AssertionError(result.stderr.decode(errors="replace")[-2400:])
    if body!=result.stdout:
     offset=next((i for i,(l,r) in enumerate(zip(body,result.stdout)) if l!=r),min(len(body),len(result.stdout)))
     raise AssertionError(f"whole actual Node HTML mismatch {mode} at {offset}, native={body[max(0,offset-20):offset+100]!r}, expected={result.stdout[max(0,offset-20):offset+100]!r}")
   login=None
   for cookie in [None,"user-fixture","disabled-admin","expired-fixture"]:
    for accept in ["text/html","application/json"]:
     _,headers,body=assert_status(get(cookie,{"Accept":accept}),200);assert "no-store" in headers["cache-control"];assert not hits
     if login is None:compare(body,"login");login=body
     else:assert body==login
   # Break the dashboard reader after startup, prove denial ignores it.
   sql("revoke select(login) on accounts from fixture_admin")
   assert_status(get(None),200);assert not hits
   assert_status(get("admin-fixture"),500);assert hits==["/status"]
   sql("grant select(login) on accounts to fixture_admin")
   _,headers,body=assert_status(get("admin-fixture"),200);assert "no-store" in headers["cache-control"];compare(body)
   assert b"customer-synthetic" in body and b"other-synthetic" in body and b"DO_NOT_RENDER" not in body and b"private.fixture.invalid" not in body and b"3<span" in body;assert hits==["/status","/status"]
   cache.unlink();_,_,body=assert_status(get("admin-fixture"),200);compare(body);assert b"unknown" in body
   assert sql("select count(*) from subscription_tokens where last_used_at is not null")=="0"
   assert sql("select not has_column_privilege('accounts','password_hash','SELECT') and not has_column_privilege('endpoints','config','SELECT') and not has_any_column_privilege('subscription_tokens','INSERT,UPDATE') and not has_table_privilege('accounts','DELETE,TRUNCATE')","fixture_admin")=="t"
   print("GREEN actual installed admin login + complete dashboard Node HTML (read-only role, denied zero Geo/data, global HWIDs, canonical cache, missing cache, shared Geo)")
  finally:
   if panel and panel.poll() is None:panel.terminate();panel.wait(timeout=5)
   if db.exists():pgcmd("pg_ctl","-D",db,"-m","immediate","-w","stop")
   server.shutdown();server.server_close();thread.join(timeout=3)
if __name__=="__main__":main()
