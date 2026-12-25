#!/usr/bin/env python3
"""Actual installed GeoAuto status on a synthetic fixed loopback owner, no real probe."""
import argparse,json,select,subprocess,threading,time,socket
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from catalog_owner_http import fixture_directory,request,assert_status,ORIGIN
PG_PORT=55529
OWNER_PORT=21181
class FixtureOwner(ThreadingHTTPServer):
 allow_reuse_address=True
 daemon_threads=True
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--binary",required=True,type=Path);p.add_argument("--launcher",type=Path);p.add_argument("--pg-bin",required=True,type=Path);p.add_argument("--tsx",required=True,type=Path);p.add_argument("--baseline-red",action="store_true");a=p.parse_args()
 repo=Path(__file__).resolve().parents[4];fixture=json.loads((repo/"rust/bez-panel-server/tests/fixtures/geo-auto-status-oracle.json").read_text())["cases"][0]["input"]
 with fixture_directory() as lab:
  db=lab/"db";sock=lab/"socket";sock.mkdir(mode=0o700);assets=lab/"assets";assets.mkdir();body_file=lab/"geo.json";body_file.write_text(json.dumps(fixture));body_file.chmod(0o600)
  state={"mode":"success","count":0}
  class Handler(BaseHTTPRequestHandler):
   protocol_version="HTTP/1.1"
   def log_message(self,*args):pass
   def do_GET(self):
    assert self.path=="/status" and self.headers.get("Accept")=="application/json"
    state["count"]+=1;mode=state["mode"];raw=body_file.read_bytes()
    if mode=="timeout":time.sleep(2.1)
    if mode=="404":status=404;raw=b""
    elif mode=="503":status=503;raw=b""
    elif mode=="redirect":status=302;raw=b""
    elif mode=="oversize":status=200;raw=b""
    elif mode=="bad-json":status=200;raw=b"not json"
    else:status=200
    try:
     self.send_response(status)
     self.send_header("Content-Type","application/json")
     self.send_header("Content-Length",str(1048577 if mode=="oversize" else len(raw)))
     self.send_header("Connection","close")
     if mode=="redirect":self.send_header("Location","http://127.0.0.1:21181/never-follow")
     self.end_headers();self.wfile.write(raw);self.close_connection=True
    except (BrokenPipeError,ConnectionResetError):pass
  # Acquire actual fixed owner port only if free. Never query or stop an existing service.
  server=FixtureOwner(("127.0.0.1",OWNER_PORT),Handler);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
  env={"PATH":"/usr/bin:/bin","HOME":str(lab),"LANG":"C","TZ":"UTC"}
  def pgcmd(name,*arguments):
   result=subprocess.run([a.pg_bin/name,*arguments],env=env,text=True,capture_output=True,timeout=30)
   if result.returncode:raise AssertionError(result.stderr)
   return result
  panel=None
  try:
   pgcmd("initdb","-D",db,"-A","trust","--no-locale","--no-sync","-U","fixture_owner")
   pgcmd("pg_ctl","-D",db,"-l",lab/"postgres.log","-w","-o",f"-k {sock} -p {PG_PORT} -c listen_addresses=","start")
   pgcmd("psql","-X","-A","-t","-h",sock,"-p",str(PG_PORT),"-U","fixture_owner","-d","postgres","-v","ON_ERROR_STOP=1","-c","""create role fixture_geo_admin login noinherit;
    create table accounts(id bigint primary key,role text,enabled bool);
    create table sessions(id text primary key,account_id bigint,expires_at timestamptz);
    insert into accounts values(1,'admin',true),(2,'user',true),(3,'admin',false);
    insert into sessions values('admin-fixture',1,now()+interval '1 hour'),('user-fixture',2,now()+interval '1 hour'),('disabled-fixture',3,now()+interval '1 hour'),('expired-fixture',1,now()-interval '1 hour');
    grant usage on schema public to fixture_geo_admin;grant select(id,role,enabled) on accounts to fixture_geo_admin;grant select(id,account_id,expires_at) on sessions to fixture_geo_admin;""")
   dsn=json.dumps({"socket":str(sock),"port":PG_PORT,"user":"fixture_geo_admin","database":"postgres"})
   cmd=[a.launcher.resolve()] if a.launcher else [a.binary.resolve(),assets]
   cmd+=["0",ORIGIN,"--admin-users-pg-env","STAGE_GEO_ADMIN","--geo-auto-status"]
   panel=subprocess.Popen(cmd,env={**env,"STAGE_GEO_ADMIN":dsn},cwd=lab,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
   assert select.select([panel.stdout],[],[],10)[0],"native listener timeout"
   address=panel.stdout.readline().strip()
   if a.baseline_red:
    assert not address.startswith("127.0.0.1:") and panel.wait(timeout=5)!=0
    assert state["count"]==0;print("RED prior exact native package has no GeoAuto status startup");return
   if not address.startswith("127.0.0.1:"):raise AssertionError(panel.stderr.read())
   def get(cookie="admin-fixture",extra=None):return request(address,"GET","/api/admin/geo-auto/status",cookie=cookie,extra=extra or {})
   for cookie in [None,"user-fixture","disabled-fixture","expired-fixture"]:assert_status(get(cookie),401)
   assert assert_status(get(None,{"Accept":"text/html"}),302)[1]["location"]=="/admin"
   assert state["count"]==0
   def oracle(mode):
    r=subprocess.run([a.tsx.resolve(),repo/"tests/geo-auto-runtime-oracle.ts",body_file,mode],cwd=repo,env={**env,"VPN_PANEL_INFRA_CONFIG":str(repo/"config/infrastructure.example.json")},capture_output=True,timeout=10)
    if r.returncode:raise AssertionError(r.stderr.decode(errors="replace")[-2000:])
    return json.loads(r.stdout)
   def check(mode,expected_mode=None):
    state["mode"]=mode;before=state["count"];started=time.monotonic();_,headers,body=assert_status(get(),200);elapsed=time.monotonic()-started
    assert headers["cache-control"]=="no-store" and state["count"]==before+1
    assert json.loads(body)==oracle(expected_mode or mode),(mode,json.loads(body))
    assert b"private-" not in body and b"DO_NOT_LEAK" not in body
    if mode=="timeout":assert 1.25<=elapsed<=3.0,elapsed
   check("success")
   body_file.write_text(json.dumps({**fixture,"updatedAt":4102444800}));check("success")
   body_file.write_text(json.dumps({**fixture,"stale":True}));check("success")
   body_file.write_text(json.dumps(fixture))
   for mode in ["404","503","bad-json","redirect","oversize","timeout"]:check(mode,"bad-json" if mode=="oversize" else None)
   # Keep the fixed port claimed by a non-listening socket to avoid touching an
   # owner that might appear after the synthetic HTTP server is stopped.
   server.shutdown();server.server_close();thread.join(timeout=3)
   with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as closed:
    closed.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);closed.bind(("127.0.0.1",OWNER_PORT))
    _,headers,body=assert_status(get(),200);assert headers["cache-control"]=="no-store" and json.loads(body)==oracle("unreachable")
   print("GREEN actual native admin GeoAuto GET fixed loopback, Node redacted DTO, auth before fetch, future/stale/errors/no redirect/bounded body/1500ms deadline/unreachable")
  finally:
   if panel and panel.poll() is None:panel.terminate();panel.wait(timeout=5)
   server.shutdown();server.server_close();thread.join(timeout=3)
   if (db/"postmaster.pid").exists():pgcmd("pg_ctl","-D",db,"-m","fast","-w","stop")
if __name__=="__main__":main()
