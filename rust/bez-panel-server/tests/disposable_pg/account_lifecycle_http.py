#!/usr/bin/env python3
"""Actual installed lifecycle HTTP with disposable Unix PG and separate scoped roles."""
import argparse,json,os,re,select,subprocess,concurrent.futures,http.client
from pathlib import Path
from catalog_owner_http import fixture_directory,request,assert_status,ORIGIN
PORT=55545;CREATE="/api/admin/users";GOOD={"Origin":ORIGIN,"Content-Type":"application/json"}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--binary",required=True,type=Path);p.add_argument("--launcher",type=Path);p.add_argument("--pg-bin",required=True,type=Path);p.add_argument("--tsx",required=True,type=Path);p.add_argument("--baseline-red",action="store_true");a=p.parse_args()
 repo=Path(__file__).resolve().parents[4]
 with fixture_directory() as lab:
  db=lab/"db";sock=lab/"socket";sock.mkdir(mode=0o700);assets=lab/"assets";assets.mkdir()
  env={"PATH":"/usr/bin:/bin","HOME":str(lab),"LANG":"C","TZ":"UTC"}
  def pgcmd(name,*arguments):return subprocess.run([a.pg_bin/name,*arguments],env=env,check=True,text=True,capture_output=True,timeout=30)
  def sql(query,user="fixture_owner"):return pgcmd("psql","-X","-A","-t","-h",sock,"-p",str(PORT),"-U",user,"-d","postgres","-v","ON_ERROR_STOP=1","-c",query).stdout.strip()
  def dsn(user):return json.dumps({"socket":str(sock),"port":PORT,"user":user,"database":"postgres"})
  panels=[]
  def stop(panel):
   if panel.poll() is None:panel.terminate();panel.wait(timeout=5)
  def launch(expected=True,create="fixture_create",rotate="fixture_rotate",include_create=True,include_rotate=True):
   cmd=[a.launcher.resolve()] if a.launcher else [a.binary.resolve(),assets]
   cmd+=["0",ORIGIN,"--admin-users-pg-env","STAGE_ADMIN"]
   if include_create:cmd+=["--admin-account-create-pg-env","STAGE_CREATE"]
   if include_rotate:cmd+=["--admin-token-rotate-pg-env","STAGE_ROTATE"]
   panel=subprocess.Popen(cmd,env={**env,"STAGE_ADMIN":dsn("fixture_admin"),"STAGE_CREATE":dsn(create),"STAGE_ROTATE":dsn(rotate)},cwd=lab,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);panels.append(panel)
   assert select.select([panel.stdout],[],[],12)[0],"native listener timeout";addr=panel.stdout.readline().strip()
   if not expected:assert not addr.startswith("127.0.0.1:");assert panel.wait(timeout=5)!=0;return None
   if not addr.startswith("127.0.0.1:"):raise AssertionError(panel.stderr.read())
   return panel,addr
  def counts():return sql("select (select count(*) from accounts)||':'||(select count(*) from vpn_clients)||':'||(select count(*) from subscription_tokens)||':'||(select count(*) from client_profiles)")
  def active(id):return sql(f"select token from subscription_tokens s join vpn_clients vc on vc.id=s.client_id where vc.account_id={id} and s.enabled order by token")
  def active_count(id):return int(sql(f"select count(*) from subscription_tokens s join vpn_clients vc on vc.id=s.client_id where vc.account_id={id} and s.enabled"))
  password="synthetic <password> & 42"
  base={"login":"native-fixture-parity","displayName":"Fixture Name","password":password,"endpointIds":["disabled-c","enabled-a","disabled-c"],"role":"admin","enabled":False}
  try:
   pgcmd("initdb","-D",db,"-A","trust","--no-locale","--no-sync","-U","fixture_owner")
   pgcmd("pg_ctl","-D",db,"-l",lab/"postgres.log","-w","-o",f"-k {sock} -p {PORT} -c listen_addresses=","start")
   sql((Path(__file__).with_name("account_lifecycle_seed.sql")).read_text())
   if a.baseline_red:launch(expected=False);print("RED prior exact installed package has no lifecycle flags");return
   # Deliberately overprivileged roles on this disposable DB must fail startup.
   sql("grant select(password_hash) on accounts to fixture_create");launch(expected=False);sql("revoke select(password_hash) on accounts from fixture_create")
   sql("grant select(token) on subscription_tokens to fixture_rotate");launch(expected=False);sql("revoke select(token) on subscription_tokens from fixture_rotate")
   sql("grant usage on sequence private_fixture_id_seq to fixture_create");launch(expected=False);sql("revoke usage on sequence private_fixture_id_seq from fixture_create")
   launch(expected=False,create="fixture_rotate",rotate="fixture_create")
   panel,addr=launch()
   def make(body=base,cookie="admin-fixture",extra=GOOD,raw=False):
    # Debug profile scrypt takes several seconds; wait for its actual result.
    connection=http.client.HTTPConnection(addr,timeout=20)
    headers={"Accept":"application/json",**extra}
    if cookie is not None:headers["Cookie"]="vpn_panel_sid="+cookie
    try:
     connection.request("POST",CREATE,body if raw else json.dumps(body),headers)
     response=connection.getresponse();return response.status,{k.lower():v for k,v in response.getheaders()},response.read()
    finally:connection.close()
   def rotate(id,cookie="admin-fixture",extra=GOOD):return request(addr,"POST",CREATE+"/"+str(id)+"/rotate-token",None,cookie,extra)
   before=counts()
   for cookie in [None,"user-fixture","disabled-fixture","expired-fixture"]:
    assert_status(make(cookie=cookie),401);assert_status(rotate(2,cookie=cookie),401)
   assert_status(make(extra={**GOOD,"Origin":"https://evil.invalid"}),403);assert_status(rotate(2,extra={**GOOD,"Origin":"https://evil.invalid"}),403)
   assert_status(make({**base,"password":""}),400);assert_status(make({**base,"xrayUuid":"not-uuid"}),400);assert counts()==before
   # Create+backfill, explicitly selected disabled endpoint and duplicate dedup.
   _,h,body=assert_status(make(),302);assert h["location"]=="/admin" and "no-store" in h["cache-control"] and not body
   node=subprocess.run([a.tsx.resolve(),repo/"tests/account-lifecycle-runtime-oracle.ts",str(lab),str(PORT),base["login"],password],cwd=repo,env={**env,"VPN_PANEL_INFRA_CONFIG":str(repo/"config/infrastructure.example.json")},capture_output=True,timeout=30)
   assert node.returncode==0,node.stderr.decode(errors="replace")[-2000:];print(node.stdout.decode().strip())
   # Explicit UUID, URL-encoded repeated endpointIds, role still user.
   form="login=explicit-native&displayName=Explicit&password=synthetic&xrayUuid=ABCDEFAB-CDEF-4ABC-8DEF-ABCDEFABCDEF&endpointIds=disabled-c&endpointIds=disabled-c"
   assert_status(make(form,extra={**GOOD,"Content-Type":"application/x-www-form-urlencoded"},raw=True),302)
   assert sql("select vc.xray_uuid::text from vpn_clients vc join accounts a on a.id=vc.account_id where a.login='explicit-native'")=="abcdefab-cdef-4abc-8def-abcdefabcdef"
   before=counts()
   assert_status(make(),409);assert counts()==before
   assert_status(make({**base,"login":"duplicate-uuid","xrayUuid":"ABCDEFAB-CDEF-4ABC-8DEF-ABCDEFABCDEF"}),409);assert counts()==before
   assert_status(make({**base,"login":"unknown-endpoint","endpointIds":["enabled-a","missing-fk","disabled-c"]}),409);assert counts()==before
   # Force unique failure on token INSERT after account/client creation, only in own synthetic DB.
   sql("create function fixture_token_collision() returns trigger language plpgsql as $$begin raise unique_violation using message='synthetic collision';end$$; create trigger fixture_collision before insert on subscription_tokens for each row execute function fixture_token_collision()")
   assert_status(make({**base,"login":"token-collision"}),409);assert counts()==before
   assert_status(rotate(2),409);assert active(2)=="old-A-active";assert counts()==before
   sql("drop trigger fixture_collision on subscription_tokens;drop function fixture_token_collision()")
   # Actual rotate, old A token disabled, B/admin unaffected, response token only on commit.
   _,h,body=assert_status(rotate(2),200);token=json.loads(body)["token"];assert re.fullmatch(r"[A-Za-z0-9_-]{43}",token);assert "no-store" in h["cache-control"];assert active(2)==token
   assert active(3)=="old-B-active" and active(1)=="old-admin-active"
   for id in [1,4,999]:assert_status(rotate(id),404)
   assert_status(rotate("bad"),400)
   # Concurrent rotations on initially populated and empty-token users.
   for id in [2,5]:
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:results=list(ex.map(lambda _:rotate(id),range(2)))
    assert all(r[0] in [200,409] for r in results),[(r[0],r[2]) for r in results]
    tokens=[json.loads(r[2])["token"] for r in results if r[0]==200];assert tokens and active_count(id)==1 and active(id) in tokens
   # No password/token read rights on writer roles or unintended writes.
   assert sql("select not has_column_privilege('fixture_create','accounts','password_hash','SELECT') and not has_any_column_privilege('fixture_create','subscription_tokens','SELECT,UPDATE') and not has_any_column_privilege('fixture_rotate','accounts','INSERT,UPDATE') and not has_column_privilege('fixture_rotate','subscription_tokens','token','SELECT') and not has_table_privilege('fixture_rotate','accounts','DELETE,TRUNCATE')")=="t"
   assert sql("select count(*) from subscription_tokens where last_used_at is not null")=="0"
   assert sql("select count(*) from private_fixture where secret='synthetic-private'")=="1"
   print("GREEN actual native account create+rotate, exact Node schema/PG password/profile parity, atomic FK/unique rollback, old-token preservation on collision, concurrent rotation, scoped role denial/auth/CSRF/no retry")
  finally:
   for panel in panels:stop(panel)
   if db.exists():pgcmd("pg_ctl","-D",db,"-m","immediate","-w","stop")
if __name__=="__main__":main()
