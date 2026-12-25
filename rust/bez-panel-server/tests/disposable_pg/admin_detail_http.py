#!/usr/bin/env python3
"""Actual installed admin user detail, exact Node oracle on disposable Unix PG only."""
import argparse, json, os, re, select, subprocess, hashlib, concurrent.futures, time
from pathlib import Path
from catalog_owner_http import fixture_directory, request, assert_status, ORIGIN
PORT=55518
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--binary",required=True,type=Path);p.add_argument("--launcher",type=Path);p.add_argument("--pg-bin",required=True,type=Path);p.add_argument("--tsx",required=True,type=Path);p.add_argument("--baseline-red",action="store_true");a=p.parse_args()
 repo=Path(__file__).resolve().parents[4]
 with fixture_directory() as lab:
  db=lab/"db";sock=lab/"socket";sock.mkdir(mode=0o700);assets=lab/"assets";assets.mkdir()
  env={"PATH":"/usr/bin:/bin","HOME":str(lab),"LANG":"C","TZ":"UTC"}
  def pgcmd(name,*arguments):
   result=subprocess.run([a.pg_bin/name,*arguments],env=env,text=True,capture_output=True,timeout=30)
   if result.returncode:raise AssertionError(result.stderr)
   return result
  def sql(query,user="fixture_owner"):return pgcmd("psql","-X","-A","-t","-h",sock,"-p",str(PORT),"-U",user,"-d","postgres","-v","ON_ERROR_STOP=1","-c",query).stdout.strip()
  def dsn(user):return json.dumps({"socket":str(sock),"port":PORT,"user":user,"database":"postgres"})
  panels=[]
  def stop(proc):
   if proc.poll() is None:proc.terminate();proc.wait(timeout=5)
  catalog=json.loads((repo/"config/infrastructure.example.json").read_text())["catalog"]["endpointOrder"]
  assert catalog and all(re.fullmatch(r"[a-z0-9-]+",i) for i in catalog)
  product=catalog[0];diagnostic="fixture-diagnostic"
  version=re.search(r'export const BEZ_CLIENT_VERSION = "([0-9.]+)"', (repo/"src/bez-version.ts").read_text()).group(1)
  artifacts=lab/"artifacts";(artifacts/version).mkdir(parents=True,mode=0o700)
  installer=artifacts/version/f"Bez-{version}-macos-arm64.pkg";installer.write_bytes(b"synthetic installed fixture")
  installer.with_name(installer.name+".json").write_text(json.dumps({"schema":"bez.desktop.installer.v1","platform":"macos-arm64","version":version,"file":installer.name,"size":installer.stat().st_size,"sourceCommit":"a"*40,"sha256":hashlib.sha256(installer.read_bytes()).hexdigest()}))
  account=lab/"account.json";account.write_text(json.dumps({"schemaVersion":1,"readPgEnv":"STAGE_ACCOUNT","locale":"node-ascii-v1","builtInOrder":catalog,"defaults":{"flow":"fixture-flow","sni":"fixture.example.test","fingerprint":"firefox","fragment":None},"artifacts":{"directory":"artifacts","version":version}}));account.chmod(0o600)
  details=lab/"detail.json";details.write_text(json.dumps({"schemaVersion":1,"readPgEnv":"STAGE_DETAIL","providerCode":"fixtureProvider"}));details.chmod(0o600)
  def start(role,expected=True):
   cmd=[a.launcher.resolve()] if a.launcher else [a.binary.resolve(),assets]
   cmd+=["0",ORIGIN,"--admin-users-pg-env","STAGE_ADMIN","--session-login-pg-env","STAGE_LOGIN","--account-settings-manifest",account,"--admin-detail-manifest",details]
   proc=subprocess.Popen(cmd,env={**env,"STAGE_ADMIN":dsn("fixture_admin"),"STAGE_LOGIN":dsn("fixture_login"),"STAGE_ACCOUNT":dsn("fixture_account"),"STAGE_DETAIL":dsn(role)},cwd=lab,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);panels.append(proc)
   assert select.select([proc.stdout],[],[],12)[0],"native listener timeout"
   addr=proc.stdout.readline().strip()
   if not expected:
    assert not addr.startswith("127.0.0.1:");assert proc.wait(timeout=5)!=0;return None
   if not addr.startswith("127.0.0.1:"):raise AssertionError(proc.stderr.read())
   return proc,addr
  try:
   pgcmd("initdb","-D",db,"-A","trust","--no-locale","--no-sync","-U","fixture_owner")
   pgcmd("pg_ctl","-D",db,"-l",lab/"postgres.log","-w","-o",f"-k {sock} -p {PORT} -c listen_addresses=","start")
   sql((Path(__file__).with_name("admin_detail_seed.sql")).read_text().replace("PRODUCT_ID",product).replace("DIAGNOSTIC_ID",diagnostic))
   if a.baseline_red:
    start("fixture_detail",False);print("RED exact previous package has no admin detail startup");return
   for role in ["fixture_admin","fixture_account","fixture_overbroad"]:start(role,False)
   proc,address=start("fixture_detail")
   def get(id,cookie="admin-fixture",extra=None):return request(address,"GET","/admin/users/"+str(id),cookie=cookie,extra=extra or {})
   for cookie in [None,"user-fixture","disabled-admin","expired-fixture"]:
    denial=assert_status(get(7,cookie),401);assert denial[2]==b'{"error":"unauthorized"}'
   assert assert_status(get(7,None,{"Accept":"text/html"}),302)[1]["location"]=="/admin"
   for id in [9,42,11]:assert assert_status(get(id),404)[2]==b"not found"
   for id in [7,8,10]:
    status,headers,body=assert_status(get(id),200);assert "no-store" in headers["cache-control"]
    f=lab/"native.html";f.write_bytes(body);f.chmod(0o600)
    result=subprocess.run([a.tsx.resolve(),repo/"tests/admin-detail-runtime-oracle.ts",str(lab),str(PORT),str(id),ORIGIN,str(f)],cwd=repo,env={**env,"VPN_PANEL_INFRA_CONFIG":str(repo/"config/infrastructure.example.json"),"BEZ_DESKTOP_INSTALLERS_DIR":str(artifacts)},capture_output=True,timeout=25)
    if result.returncode:raise AssertionError(result.stderr.decode(errors="replace")[-2000:])
    expected=result.stdout
    if body!=expected:
     at=next((i for i,(l,r) in enumerate(zip(body,expected)) if l!=r),min(len(body),len(expected)))
     raise AssertionError(f"whole actual Node HTML mismatch target {id} offset {at}, native={body[max(0,at-20):at+130]!r}, expected={expected[max(0,at-20):at+130]!r}")
    if id==7:
     assert b"customer-synthetic" in body and b"other-synthetic" not in body and b"OTHER-HWID" not in body and b"OTHER-REPORT" not in body and b"OTHER-RESULT" not in body
     assert b"local-hwid" in body and b"local-report" in body and b"applied" in body and b"expired, result unknown" in body
    if id==8:assert b"other-synthetic" in body and b"customer-synthetic" not in body and b"No links available" in body
    if id==10:assert b"No token" in body and b"bezmac1." not in body
   assert sql("select count(*) from subscription_tokens where last_used_at is not null")=="0"
   assert sql("select not has_column_privilege('accounts','password_hash','SELECT') and not has_any_column_privilege('sessions','SELECT,INSERT,UPDATE') and not has_any_column_privilege('subscription_tokens','INSERT,UPDATE') and not has_table_privilege('bez_support_requests','DELETE,TRUNCATE')","fixture_detail")=="t"
   # Hold only a synthetic support relation: the admitted target/health/profile
   # snapshot has already been read when the request blocks. Commit different
   # assignment and health while the read waits; ranking runs AFTER the block
   # and must still see the same old transaction snapshot.
   holder=subprocess.Popen([a.pg_bin/"psql","-X","-A","-t","-h",sock,"-p",str(PORT),"-U","fixture_owner","-d","postgres","-v","ON_ERROR_STOP=1"],env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
   try:
    holder.stdin.write(b"BEGIN; LOCK TABLE bez_device_status IN ACCESS EXCLUSIVE MODE;\n\\echo LOCKED\n");holder.stdin.flush()
    until=time.monotonic()+3;receipt=b""
    while time.monotonic()<until:
     if select.select([holder.stdout],[],[],0.1)[0]:
      chunk=os.read(holder.stdout.fileno(),4096)
      assert chunk,"fixture lock process closed"
      receipt+=chunk
      if b"LOCKED\n" in receipt:break
    else:raise AssertionError("support relation lock receipt absent")
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
     pending=pool.submit(get,7)
     until=time.monotonic()+4
     while time.monotonic()<until:
      waiting=sql("select count(*) from pg_stat_activity where usename='fixture_detail' and wait_event_type='Lock' and query ilike '%bez_device_status%'")
      if int(waiting)>0:break
      time.sleep(.05)
     else:raise AssertionError("detail did not reach actual blocked support read")
     holder.stdin.write(("UPDATE accounts SET display_name='Changed Fixture' WHERE id=7; DELETE FROM client_profiles WHERE client_id=70 AND endpoint_id='fixture-extra'; UPDATE endpoint_health SET pass_count=0,fail_count=7 WHERE endpoint_id='"+product+"'; COMMIT;\n\\q\n").encode());holder.stdin.flush()
     old=assert_status(pending.result(timeout=8),200)[2]
     assert b"Fixture Customer" in old and b"Changed Fixture" not in old and b"vless://00000000-0000-4000-8000-000000000070" in old
    assert holder.wait(timeout=5)==0
    fresh=assert_status(get(7),200)[2]
    assert b"Changed Fixture" in fresh and b"vless://00000000-0000-4000-8000-000000000070" not in fresh
   finally:
    if holder.poll() is None:holder.terminate();holder.wait(timeout=5)
   print("GREEN actual concurrent snapshot: old detail+rank retained until next GET")
   canonical=assert_status(get("0007"),200)[2]
   assert b"/api/admin/users/7/update" in canonical and b"/api/admin/users/0007/update" not in canonical
   sql("drop table bez_device_status")
   assert_status(get(7),500);assert_status(get(7,"user-fixture"),401)
   print("GREEN actual native detail GET whole Node HTML target7/8/10, ranked slots, distinct synthetic grants, target-scoped support, role/expiry/no-write, concurrent snapshot and missing dependency fail closed")
  finally:
   for panel in panels:stop(panel)
   if (db/"postmaster.pid").exists():pgcmd("pg_ctl","-D",db,"-m","fast","-w","stop")
if __name__=="__main__":main()
