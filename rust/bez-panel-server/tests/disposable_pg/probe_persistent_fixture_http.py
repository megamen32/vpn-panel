#!/usr/bin/env python3
"""Actual installed synthetic probe fixture owner; never executes probe.sh."""
import argparse,json,os,select,subprocess,tempfile,time,shutil
from pathlib import Path
from catalog_owner_http import fixture_directory,request,assert_status,ORIGIN
PORT=55504
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--binary",required=True,type=Path);p.add_argument("--launcher",type=Path);p.add_argument("--pg-bin",required=True,type=Path);p.add_argument("--legacy-tsx",required=True,type=Path);p.add_argument("--baseline-red",action="store_true");a=p.parse_args()
 checkout=Path(__file__).resolve().parents[4]
 with fixture_directory() as lab:
  db=lab/"db";sock=lab/"socket";sock.mkdir(mode=0o700);assets=lab/"assets";assets.mkdir()
  env={"PATH":"/usr/bin:/bin","HOME":str(lab),"LANG":"C","TZ":"UTC"}
  def pgcmd(name,*arguments):return subprocess.run([a.pg_bin/name,*arguments],env=env,check=True,text=True,capture_output=True,timeout=30)
  def sql(query):return pgcmd("psql","-X","-A","-t","-h",sock,"-p",str(PORT),"-U","fixture_owner","-d","postgres","-v","ON_ERROR_STOP=1","-c",query).stdout
  def cli(op,root,expected=True):
   r=subprocess.run([a.binary.resolve(),op,root],env=env,cwd=lab,capture_output=True,text=True,timeout=10)
   assert (r.returncode==0)==expected,r.stderr
  roots=[];panels=[];children=[]
  def root_new():
   root=Path(tempfile.mkdtemp(prefix="bezvpn-probe-owner-fixture-",dir="/var/tmp"));roots.append(root);return root
  def legacy(root,expected):
   proc=subprocess.Popen([a.legacy_tsx.resolve(),checkout/"tests/probe-legacy-owner-fixture.ts",root],env=env,cwd=checkout,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
   if expected:
    assert select.select([proc.stdout],[],[],5)[0]
    assert proc.stdout.readline().strip()=="READY"
    return proc
   out,err=proc.communicate(timeout=5);assert proc.returncode!=0 and "READY" not in out
  def start(root,expect=True):
   cmd=[a.launcher.resolve()] if a.launcher else [a.binary.resolve(),assets]
   cmd+=["0",ORIGIN,"--admin-users-pg-env","STAGE_ADMIN_DB","--probe-fixture-owner",root]
   dsn=json.dumps({"socket":str(sock),"port":PORT,"user":"fixture_admin","database":"postgres"})
   proc=subprocess.Popen(cmd,env={**env,"STAGE_ADMIN_DB":dsn},cwd=lab,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
   panels.append(proc)
   assert select.select([proc.stdout],[],[],5)[0]
   address=proc.stdout.readline().strip()
   if not expect:
    assert not address.startswith("127.0.0.1:");assert proc.wait(timeout=5)!=0;return None
   if not address.startswith("127.0.0.1:"):raise AssertionError(proc.stderr.read())
   return proc,address
  def stop(proc):
   if proc.poll() is None:proc.terminate();proc.wait(timeout=5)
  def get(address,field):return request(address,"GET","/api/admin/probe/"+field)
  def run(address,query="node=server-88&engine=both",cookie="admin-fixture",origin=ORIGIN):
   return request(address,"POST","/api/admin/probe/run?"+query,cookie=cookie,extra={"Origin":origin})
  def assert_child_dead(pid):
   # Fixture child is a fixed one-second sleep; never kill based on a PID.
   deadline=time.time()+5
   while time.time()<deadline:
    try:s=Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].strip().split()[0]
    except FileNotFoundError:return
    if s=="Z":return
    time.sleep(.1)
   raise AssertionError("owned synthetic child did not exit; retain fixture")

  cleanup=True
  try:
   pgcmd("initdb","-D",db,"-A","trust","--no-locale","--no-sync","-U","fixture_owner")
   pgcmd("pg_ctl","-D",db,"-l",lab/"postgres.log","-w","-o",f"-k {sock} -p {PORT} -c listen_addresses=","start")
   sql("""create role fixture_admin login noinherit;
    create table accounts(id bigint primary key, role text not null, enabled boolean not null);
    create table sessions(id text primary key,account_id bigint references accounts(id),expires_at timestamptz not null);
    insert into accounts values(1,'admin',true),(2,'user',true);
    insert into sessions values ('admin-fixture',1,now()+interval '1 hour'),('user-fixture',2,now()+interval '1 hour');
    grant usage on schema public to fixture_admin;
    grant select(id,role,enabled) on accounts to fixture_admin;
    grant select(id,account_id,expires_at) on sessions to fixture_admin;""")
   root=root_new()
   if a.baseline_red:
    cli("--initialize-probe-fixture-owner",root,False)
    print("RED prior native package lacks persistent probe owner fixture")
    return
   old=legacy(root,True)
   cli("--initialize-probe-fixture-owner",root,False)
   assert not (root/"probe.fixture-native-owner").exists()
   assert old.wait(timeout=5)==0
   cli("--initialize-probe-fixture-owner",root)
   legacy(root,False)
   native,address=start(root)
   start(root,False)  # second process cannot join even Idle synthetic owner
   assert json.loads(assert_status(get(address,"status"),200)[2])=={"status":"idle"}
   assert_status(run(address,cookie=None),401)
   assert_status(run(address,cookie="user-fixture"),401)
   assert_status(run(address,origin="https://invalid.example"),403)
   assert_status(run(address,"node=unsafe&engine=xray"),400)
   assert_status(run(address,"node=mac&engine=unsafe"),400)
   response=json.loads(assert_status(run(address),200)[2])
   assert response["status"]=="running";pid=response["pid"];children.append(pid)
   live=json.loads(assert_status(get(address,"status"),200)[2]);assert live["pid"]==pid and live["status"]=="running"
   assert_status(run(address),409)
   logs=assert_status(get(address,"logs"),200)[2].decode()
   assert "--node=server-88 --engine=both" in logs and '"type":"done"' in logs and '"status":0' in logs,logs
   assert json.loads(assert_status(get(address,"status"),200)[2])=={"status":"idle"}
   stop(native)
   restarted,address=start(root)
   assert json.loads(assert_status(get(address,"status"),200)[2])=={"status":"idle"}
   assert '"type":"done"' in assert_status(get(address,"logs"),200)[2].decode()
   assert (root/"probe.lease").read_text().startswith("1|complete|1|")
   second_pid=json.loads(assert_status(run(address),200)[2])["pid"];children.append(second_pid)
   assert '"status":0' in assert_status(get(address,"logs"),200)[2].decode()
   assert (root/"probe.lease").read_text().startswith("1|complete|2|")
   stop(restarted)
   cli("--rollback-probe-fixture-owner",root)
   resumed=legacy(root,True);assert resumed.wait(timeout=5)==0
   running_root=root_new();cli("--initialize-probe-fixture-owner",running_root)
   native,address=start(running_root)
   pid=json.loads(assert_status(run(address),200)[2])["pid"];children.append(pid)
   before=(running_root/"probe.lease").read_bytes()
   assert before.startswith(b"1|running|1|")
   stop(native);assert_child_dead(pid)
   restarted,address=start(running_root)
   assert_status(get(address,"status"),503);assert_status(run(address),503);assert_status(get(address,"logs"),503)
   assert (running_root/"probe.lease").read_bytes()==before
   stop(restarted);cli("--rollback-probe-fixture-owner",running_root,False)
   assert (running_root/"probe.lease").read_bytes()==before
   print("GREEN actual persistent synthetic owner, legacy lifetime fence, admin/CSRF, progress/status/SSE, exclusive startup and restart/rollback fail-closed; no probe.sh")
  finally:
   for panel in panels:stop(panel)
   for child in children:
    try:assert_child_dead(child)
    except AssertionError:cleanup=False
   pgcmd("pg_ctl","-D",db,"-m","immediate","-w","stop")
   if cleanup:
    for root in roots:shutil.rmtree(root)
if __name__=="__main__":main()
