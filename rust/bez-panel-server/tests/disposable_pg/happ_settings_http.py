#!/usr/bin/env python3
"""Real local Happ settings only, disposable Unix PostgreSQL, no provider."""
import argparse,concurrent.futures,json,select,subprocess,time
from pathlib import Path
from catalog_owner_http import fixture_directory,request,assert_status,ORIGIN
PORT=55506
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--binary",required=True,type=Path);p.add_argument("--launcher",type=Path);p.add_argument("--pg-bin",required=True,type=Path);p.add_argument("--baseline-red",action="store_true");a=p.parse_args()
 with fixture_directory() as lab:
  db=lab/"db";sock=lab/"socket";sock.mkdir(mode=0o700);assets=lab/"assets";assets.mkdir()
  env={"PATH":"/usr/bin:/bin","HOME":str(lab),"LANG":"C","TZ":"UTC"}
  def pgcmd(name,*arguments):return subprocess.run([a.pg_bin/name,*arguments],env=env,check=True,text=True,capture_output=True,timeout=30)
  def psql_args(user="fixture_owner"):return [a.pg_bin/"psql","-X","-A","-t","-h",sock,"-p",str(PORT),"-U",user,"-d","postgres","-v","ON_ERROR_STOP=1"]
  def sql(query,user="fixture_owner"):return subprocess.run([*psql_args(user),"-c",query],env=env,check=True,text=True,capture_output=True,timeout=20).stdout.strip()
  def dsn(user):return json.dumps({"socket":str(sock),"port":PORT,"user":user,"database":"postgres"})
  panels=[]
  def start(writer,expected=True):
   cmd=[a.launcher.resolve()] if a.launcher else [a.binary.resolve(),assets]
   cmd+=["0",ORIGIN,"--admin-users-pg-env","STAGE_ADMIN_DB","--admin-happ-settings-pg-env","STAGE_HAPP_DB"]
   proc=subprocess.Popen(cmd,env={**env,"STAGE_ADMIN_DB":dsn("fixture_admin"),"STAGE_HAPP_DB":dsn(writer)},cwd=lab,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
   panels.append(proc)
   assert select.select([proc.stdout],[],[],10)[0],"native listener timeout"
   address=proc.stdout.readline().strip()
   if not expected:
    assert not address.startswith("127.0.0.1:");assert proc.wait(timeout=5)!=0;return None
   if not address.startswith("127.0.0.1:"):raise AssertionError(proc.stderr.read())
   return proc,address
  def stopped(proc):
   if proc.poll() is None:proc.terminate();proc.wait(timeout=5)
  def settings(id):return json.loads(sql("select happ_settings::text from happ_installs where account_id="+str(id)))
  try:
   pgcmd("initdb","-D",db,"-A","trust","--no-locale","--no-sync","-U","fixture_owner")
   pgcmd("pg_ctl","-D",db,"-l",lab/"postgres.log","-w","-o",f"-k {sock} -p {PORT} -c listen_addresses=","start")
   sql("""create role fixture_admin login noinherit;
    create role fixture_happ_writer login noinherit;
    create role fixture_happ_overbroad login noinherit;
    create table accounts(id bigint primary key, role text not null, enabled boolean not null,password_hash text);
    create table sessions(id text primary key,account_id bigint references accounts(id),expires_at timestamptz not null);
    create table subscription_tokens(token text);
    create table happ_installs(account_id bigint primary key references accounts(id),install_id bigint,install_code text,status int,install_limit int,note text,happ_settings jsonb not null,updated_at timestamptz not null);
    insert into accounts values(1,'admin',true,'synthetic-hash'),(7,'user',true,'synthetic-hash'),(8,'user',true,'synthetic-hash'),(9,'admin',true,'synthetic-hash'),(10,'user',true,'synthetic-hash');
    insert into sessions values ('admin-fixture',1,now()+interval '1 hour'),('user-fixture',7,now()+interval '1 hour');
    insert into subscription_tokens values('synthetic-token-never-read');
    insert into happ_installs values(7,70,'synthetic-code',10,10,'note','{"untouched":"keep","flag":false,"nested":{"a":1},"number":4}',now()),
      (8,80,'synthetic-other',10,11,'other','{"other":"untouched"}',now()),
      (9,90,'synthetic-admin',10,12,'admin','{"admin":"untouched"}',now());
    grant usage on schema public to fixture_admin,fixture_happ_writer,fixture_happ_overbroad;
    grant select(id,role,enabled) on accounts to fixture_admin;
    grant select(id,account_id,expires_at) on sessions to fixture_admin;
    grant select(id,role) on accounts to fixture_happ_writer,fixture_happ_overbroad;
    grant select(account_id,happ_settings,updated_at),update(happ_settings,updated_at) on happ_installs to fixture_happ_writer,fixture_happ_overbroad;
    grant select(password_hash) on accounts to fixture_happ_overbroad;""")
   assert sql("select not has_column_privilege('accounts','password_hash','SELECT') and not has_column_privilege('happ_installs','install_code','SELECT') and not has_any_column_privilege('subscription_tokens','SELECT,INSERT,UPDATE') and not has_column_privilege('happ_installs','status','UPDATE')","fixture_happ_writer")=="t"
   if a.baseline_red:
    start("fixture_happ_writer",False);print("RED prior exact native package lacks local Happ settings writer");return
   start("fixture_admin",False)
   start("fixture_happ_overbroad",False)
   proc,address=start("fixture_happ_writer")
   def post(id,body,cookie="admin-fixture",origin=ORIGIN,content_type="application/json"):
    raw=json.dumps(body) if content_type=="application/json" else body
    return request(address,"POST","/api/admin/users/"+str(id)+"/happ/settings",raw,cookie,{"Origin":origin,"Content-Type":content_type})

   old=settings(7);other=settings(8);admin=settings(9)
   assert_status(post(7,{"happ_flag":"true"},cookie=None),401)
   assert_status(post(7,{"happ_flag":"true"},cookie="user-fixture"),401)
   assert_status(post(7,{"happ_flag":"true"},origin="https://invalid.example"),403)
   assert_status(post(7,{"happ___proto__":{"unsafe":True}}),400)
   assert_status(post(7,[]),400)
   assert json.loads(assert_status(post(10,{}),404)[2])=={"error":"no happ install"}
   assert_status(post(9,{}),404)
   assert settings(7)==old and settings(8)==other and settings(9)==admin
   changed=assert_status(post(7,{"happ_flag":"true","happ_hidden":"false","happ_upper":"TRUE","happ_empty":"","happ_number":9,"happ_array":["true","false"],"happ_null":None,"noPrefix":"ignored"}),302)
   assert changed[1]["location"]=="/admin/users/7"
   expected={**old,"flag":True,"hidden":False,"upper":"TRUE","empty":"","number":9,"array":["true","false"],"null":None}
   assert settings(7)==expected
   assert_status(post(7,"happ_repeat=a&happ_repeat=b&happ_form=true&ignored=x",content_type="application/x-www-form-urlencoded"),302)
   expected.update({"repeat":["a","b"],"form":True});assert settings(7)==expected
   # Real stale CAS: hold the synthetic target row with owner transaction;
   # HTTP writer reads old snapshot, blocks at UPDATE, then owner changes
   # row and commits. The HTTP CAS must return 409, not silently overwrite.
   holder=subprocess.Popen(psql_args(),env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1)
   try:
    holder.stdin.write("BEGIN; SELECT account_id FROM happ_installs WHERE account_id=7 FOR UPDATE;\n\\echo LOCKED\n");holder.stdin.flush()
    assert select.select([holder.stdout],[],[],5)[0]
    for _ in range(5):
     line=holder.stdout.readline()
     if line.strip()=="LOCKED":break
     assert line,"fixture lock process closed"
    else:raise AssertionError("fixture lock receipt absent")
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
     pending=pool.submit(post,7,{"happ_stale":"must-not-write"})
     until=time.monotonic()+3
     while time.monotonic()<until:
      waiting=sql("select count(*) from pg_stat_activity where usename='fixture_happ_writer' and wait_event_type='Lock' and query ilike '%update public.happ_installs%'")
      if int(waiting)>0:break
      time.sleep(.05)
     else:raise AssertionError("HTTP writer did not reach actual blocked CAS")
     holder.stdin.write("UPDATE happ_installs SET happ_settings=happ_settings||'{\"external\":\"new\"}'::jsonb,updated_at=clock_timestamp() WHERE account_id=7; COMMIT;\n\\q\n");holder.stdin.flush()
     assert_status(pending.result(timeout=5),409)
    assert holder.wait(timeout=5)==0
   finally:
    if holder.poll() is None:holder.terminate();holder.wait(timeout=5)
   expected["external"]="new";assert settings(7)==expected
   assert settings(8)==other and settings(9)==admin
   assert sql("select install_code||':'||status||':'||install_limit||':'||note from happ_installs where account_id=7")=="synthetic-code:10:10:note"
   print("GREEN actual local Happ settings POST, exact merge/form/redirect, scoped-role rejection, admin/CSRF/no-write denials, real blocked stale CAS409, other accounts/install metadata unchanged; no provider")
  finally:
   for panel in panels:stopped(panel)
   pgcmd("pg_ctl","-D",db,"-m","immediate","-w","stop")
if __name__=="__main__":main()
