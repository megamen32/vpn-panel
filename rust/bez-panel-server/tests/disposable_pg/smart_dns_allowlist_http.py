#!/usr/bin/env python3
"""Actual installed allow-list routes with own Unix PG and temporary local owner."""
import argparse,json,os,select,subprocess,threading,time,http.client
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import urlparse,parse_qs,urlencode
from pathlib import Path
from catalog_owner_http import fixture_directory,request,assert_status,ORIGIN
PAGE="/admin/smart-dns/allowlist";ADD="/api/admin/smart-dns/allowlist/add";REMOVE="/api/admin/smart-dns/allowlist/remove"
PORT=55541;NOW=1700000000000;DAY=86400000
GOOD={"Origin":ORIGIN,"Content-Type":"application/json","X-Forwarded-For":"8.8.8.8"}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--binary",required=True,type=Path);p.add_argument("--launcher",type=Path);p.add_argument("--pg-bin",required=True,type=Path);p.add_argument("--tsx",required=True,type=Path);p.add_argument("--baseline-red",action="store_true");a=p.parse_args()
 repo=Path(__file__).resolve().parents[4]
 with fixture_directory() as lab:
  db=lab/"db";sock=lab/"socket";sock.mkdir(mode=0o700);assets=lab/"assets";assets.mkdir()
  env={"PATH":"/usr/bin:/bin","HOME":str(lab),"LANG":"C","TZ":"UTC"}
  def pgcmd(name,*arguments):return subprocess.run([a.pg_bin/name,*arguments],env=env,check=True,text=True,capture_output=True,timeout=30)
  def sql(query):return pgcmd("psql","-X","-A","-t","-h",sock,"-p",str(PORT),"-U","fixture_owner","-d","postgres","-v","ON_ERROR_STOP=1","-c",query).stdout.strip()
  dsn=json.dumps({"socket":str(sock),"port":PORT,"user":"fixture_admin","database":"postgres"})
  entries={"8.8.8.8":{"ip":"8.8.8.8","source":"auto","until":NOW+DAY,"lastSeen":NOW-60000}}
  calls=[];mode=["ok"]
  class Handler(BaseHTTPRequestHandler):
   def log_message(self,*args):pass
   def do_GET(self):self.handle_owner()
   def do_POST(self):self.handle_owner()
   def do_DELETE(self):self.handle_owner()
   def handle_owner(self):
    assert self.headers["X-Edge-Auth-Token"]=="fixture-synthetic"
    length=int(self.headers.get("Content-Length","0"));assert length<=16384
    body=json.loads(self.rfile.read(length)) if length else None
    calls.append((self.command,self.path,body))
    status=200
    if mode[0]=="error":status=503;out={"secretError":"DO_NOT_RENDER"}
    elif mode[0]=="bad":out={"ok":False}
    elif mode[0]=="mismatch":out={"ok":True,"ip":"wrong","until":0}
    elif mode[0]=="missing-fields":out={"ok":True,"ip":body["ip"],"until":0}
    elif mode[0]=="wrong-expiry":out={"ok":True,"ip":body["ip"],"until":1,"source":body["source"],"permanent":True}
    elif mode[0]=="timeout":
     time.sleep(9);out={"ok":True,"ip":body["ip"],"until":0}
    elif self.command=="GET":
     assert self.path=="/edge-allowlist";out={"ok":True,"now":NOW,"ttlMs":DAY,"allowed":[entries[k] for k in sorted(entries)]}
    elif self.command=="POST":
     assert self.path=="/edge-allowlist";assert set(body)=={"ip","ttlMs","source"};permanent=body["source"].startswith("panel");until=0 if permanent else NOW+(body["ttlMs"] if body["ttlMs"]>0 else DAY);key=body["ip"].strip().removeprefix("::ffff:").split(",")[0].strip();out={"ok":True,"ip":key,"until":until,"source":body["source"],"permanent":permanent};entries[key]={k:v for k,v in out.items() if k!="ok"}
    else:
     key=parse_qs(urlparse(self.path).query)["ip"][0].strip().removeprefix("::ffff:").split(",")[0].strip();entries.pop(key,None);out={"ok":True,"ip":key}
    data=json.dumps(out).encode();self.send_response(status);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(data)));self.end_headers()
    try:self.wfile.write(data)
    except BrokenPipeError:pass
  server=ThreadingHTTPServer(("127.0.0.1",8053),Handler,bind_and_activate=False);server.allow_reuse_address=False;server.server_bind();server.server_activate();thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
  panels=[]
  def stop(panel):
   if panel.poll() is None:panel.terminate();panel.wait(timeout=5)
  def launch(writes=True,configured=True,trust=True,url="http://127.0.0.1:8053",expected=True):
   manifest=lab/"allowlist.json";manifest.write_text(json.dumps({"schemaVersion":1,"writeEnabled":writes,"trustedIngress":"loopback-overwrite-v1" if trust else "none","timezone":"UTC"}));manifest.chmod(0o600)
   cmd=[a.launcher.resolve()] if a.launcher else [a.binary.resolve(),assets]
   cmd+=["0",ORIGIN,"--admin-users-pg-env","STAGE_ADMIN","--smart-dns-allowlist-manifest",manifest]
   panel=subprocess.Popen(cmd,env={**env,"STAGE_ADMIN":dsn,"SMART_DNS_URL":url,"SMART_DNS_TOKEN":"fixture-synthetic" if configured else ""},cwd=lab,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);panels.append(panel)
   assert select.select([panel.stdout],[],[],12)[0],"native listener timeout";addr=panel.stdout.readline().strip()
   if not expected:assert not addr.startswith("127.0.0.1:");assert panel.wait(timeout=5)!=0;return None
   if not addr.startswith("127.0.0.1:"):raise AssertionError(panel.stderr.read())
   return panel,addr
  def compare(html,detected,status=None,message=None,empty=False):
   doc={"status":status,"message":message,"detectedIp":detected,"entries":[] if empty else [entries[k] for k in sorted(entries)],"ttlMs":0 if empty else DAY,"serverNow":NOW,"panelBaseUrl":"http://127.0.0.1:8053"};f=lab/"oracle.json";f.write_text(json.dumps(doc));f.chmod(0o600)
   out=subprocess.run([a.tsx.resolve(),repo/"tests/smart-dns-allowlist-runtime-oracle.ts",f],cwd=repo,env={**env,"VPN_PANEL_INFRA_CONFIG":str(repo/"config/infrastructure.example.json")},capture_output=True,timeout=15)
   if out.returncode:raise AssertionError(out.stderr.decode(errors="replace")[-2000:])
   if html!=out.stdout:
    i=next((i for i,(l,r) in enumerate(zip(html,out.stdout)) if l!=r),min(len(html),len(out.stdout)));raise AssertionError(f"whole page mismatch at {i}: native={html[max(0,i-20):i+100]!r} expected={out.stdout[max(0,i-20):i+100]!r}")
  try:
   pgcmd("initdb","-D",db,"-A","trust","--no-locale","--no-sync","-U","fixture_owner")
   pgcmd("pg_ctl","-D",db,"-l",lab/"postgres.log","-w","-o",f"-k {sock} -p {PORT} -c listen_addresses=","start")
   sql("""create role fixture_admin login noinherit;create table accounts(id bigint primary key,login text,role text,enabled bool,password_hash text);create table sessions(id text primary key,account_id bigint,expires_at timestamptz);
    insert into accounts values(1,'fixture-admin','admin',true,'synthetic'),(2,'user','user',true,'synthetic'),(3,'disabled','admin',false,'synthetic');
    insert into sessions values('admin-fixture',1,now()+interval '1 hour'),('user-fixture',2,now()+interval '1 hour'),('disabled-fixture',3,now()+interval '1 hour'),('expired-fixture',1,now()-interval '1 hour');
    grant usage on schema public to fixture_admin;grant select(id,login,role,enabled) on accounts to fixture_admin;grant select(id,account_id,expires_at) on sessions to fixture_admin;""")
   if a.baseline_red:launch(expected=False);assert not calls;print("RED prior exact package no allowlist startup");return
   launch(url="https://example.invalid",expected=False);assert not calls
   panel,addr=launch()
   for cookie in [None,"user-fixture","disabled-fixture","expired-fixture"]:
    assert_status(request(addr,"GET",PAGE,cookie=cookie),401);assert_status(request(addr,"POST",ADD,json.dumps({"ip":"8.8.8.8"}),cookie,GOOD),401)
   assert not calls
   assert_status(request(addr,"POST",ADD,json.dumps({"ip":"8.8.8.8"}),extra={**GOOD,"Origin":"https://evil.invalid"}),403);assert not calls
   assert_status(request(addr,"POST",ADD,json.dumps({"ip":"bad"}),extra=GOOD),400);assert not calls
   _,h,html=assert_status(request(addr,"GET",PAGE,extra=GOOD),200);assert "no-store" in h["cache-control"];compare(html,"8.8.8.8")
   _,_,html=assert_status(request(addr,"GET",PAGE,extra={**GOOD,"X-Forwarded-For":"8.8.8.8, 1.1.1.1"}),200);compare(html,"127.0.0.1")
   conn=http.client.HTTPConnection(addr,timeout=5);conn.putrequest("GET",PAGE);conn.putheader("Cookie","vpn_panel_sid=admin-fixture");conn.putheader("X-Forwarded-For","8.8.8.8");conn.putheader("X-Forwarded-For","1.1.1.1");conn.endheaders();response=conn.getresponse();assert response.status==200;compare(response.read(),"127.0.0.1");conn.close()
   h=assert_status(request(addr,"POST",ADD,json.dumps({"ip":"1.1.1.1"}),extra=GOOD),302)[1];assert h["location"]==PAGE;assert calls[-1]==("POST","/edge-allowlist",{"ip":"1.1.1.1","ttlMs":DAY,"source":"panel:fixture-admin"})
   _,_,html=assert_status(request(addr,"GET",PAGE,extra=GOOD),200);compare(html,"8.8.8.8")
   form=urlencode({"ip":"2001:4860::1","ttlHours":"1.5","source":"auto"})
   assert_status(request(addr,"POST",ADD,form,extra={**GOOD,"Content-Type":"application/x-www-form-urlencoded"}),302);assert calls[-1][2]["ttlMs"]==5400000
   assert_status(request(addr,"POST",REMOVE,json.dumps({"ip":"2001:4860::1"}),extra=GOOD),302);assert calls[-1][1]=="/edge-allowlist?ip=2001%3A4860%3A%3A1"
   assert_status(request(addr,"POST",REMOVE,json.dumps({"ip":"1.1.1.1"}),extra=GOOD),302);assert "1.1.1.1" not in entries
   assert_status(request(addr,"POST",ADD,json.dumps({"ip":"1.0.0.1","ttlMs":"-1","source":"auto"}),extra=GOOD),302);assert calls[-1][2]["ttlMs"]==-1 and entries["1.0.0.1"]["until"]==NOW+DAY
   assert_status(request(addr,"POST",REMOVE,json.dumps({"ip":"1.0.0.1"}),extra=GOOD),302)
   for bad in ["bad","mismatch","missing-fields","wrong-expiry","error"]:
    mode[0]=bad;start=len(calls);assert_status(request(addr,"POST",ADD,json.dumps({"ip":"1.1.1.1"}),extra=GOOD),502);assert len(calls)==start+1
   mode[0]="error";_,_,html=assert_status(request(addr,"GET",PAGE,extra=GOOD),200);compare(html,"8.8.8.8","error","smartdns unreachable: HTTP 503",True);assert b"DO_NOT_RENDER" not in html
   mode[0]="timeout";start=len(calls);conn=http.client.HTTPConnection(addr,timeout=12);conn.request("POST",ADD,json.dumps({"ip":"1.1.1.1"}),{**GOOD,"Cookie":"DEMO-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL"});resp=conn.getresponse();assert resp.status==502;resp.read();conn.close();assert len(calls)==start+1
   mode[0]="ok";stop(panel)
   panel,addr=launch(writes=False,trust=False);start=len(calls);assert_status(request(addr,"POST",ADD,json.dumps({"ip":"1.1.1.1"}),extra=GOOD),404);assert len(calls)==start
   _,_,html=assert_status(request(addr,"GET",PAGE,extra=GOOD),200);compare(html,"127.0.0.1");stop(panel)
   panel,addr=launch(configured=False);start=len(calls);assert_status(request(addr,"POST",ADD,"invalid",extra=GOOD),503);_,_,html=assert_status(request(addr,"GET",PAGE,extra=GOOD),200);compare(html,"8.8.8.8","error","SMART_DNS_TOKEN is empty on the panel — fill it in /etc/vpn-panel/.env",True);assert len(calls)==start
   assert sql("select not has_column_privilege('fixture_admin','accounts','password_hash','SELECT') and not has_any_column_privilege('fixture_admin','accounts','INSERT,UPDATE') and not has_table_privilege('fixture_admin','accounts','DELETE,TRUNCATE')")=="t"
   print("GREEN actual native allowlist GET/add/remove, Node whole HTML and HTTP owner wire, explicit read-only/unconfigured, auth/CSRF, one-call uncertain results")
  finally:
   for panel in panels:stop(panel)
   if db.exists():pgcmd("pg_ctl","-D",db,"-m","immediate","-w","stop")
   server.shutdown();server.server_close();thread.join(timeout=3)
if __name__=="__main__":main()
