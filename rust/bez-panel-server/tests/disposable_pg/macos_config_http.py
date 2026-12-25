#!/usr/bin/env python3
"""Actual installed diagnostic macOS config: one token touch, no HWID, canonical policy."""
import argparse,json,select,subprocess
from pathlib import Path
from catalog_owner_http import fixture_directory,request,assert_status,ORIGIN
PORT=55476
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--binary",required=True,type=Path);p.add_argument("--launcher",type=Path);p.add_argument("--pg-bin",required=True,type=Path);p.add_argument("--baseline-red",action="store_true");a=p.parse_args()
 with fixture_directory() as lab:
  db=lab/"db";sock=lab/"socket";sock.mkdir(mode=0o700);assets=lab/"assets";assets.mkdir()
  env={"PATH":"/usr/bin:/bin","HOME":str(lab),"LANG":"C","TZ":"UTC"}
  def pgcmd(name,*arguments):return subprocess.run([a.pg_bin/name,*arguments],env=env,check=True,text=True,capture_output=True,timeout=30)
  def sql(query,user="fixture_owner"):return pgcmd("psql","-X","-A","-t","-h",sock,"-p",str(PORT),"-U",user,"-d","postgres","-v","ON_ERROR_STOP=1","-c",query).stdout.strip()
  def dsn(user):return json.dumps({"socket":str(sock),"port":PORT,"user":user,"database":"postgres"})
  oracle=json.loads((Path(__file__).resolve().parents[1]/"macos_config_node_fixture.json").read_text())[0]
  policy=lab/"policy.json";policy.write_text(json.dumps({"rules":oracle["rules"]}));policy.chmod(0o600)
  delivery=lab/"delivery.json";delivery.write_text(json.dumps({"schemaVersion":1,"policyFile":str(policy),"deliveryEnabled":True,"defaultRules":oracle["rules"],"protectedProxySuffixes":["b.invalid"],"openaiLanSuffixes":["ai.invalid"],"openaiLanDomains":[]}));delivery.chmod(0o600)
  settings=lab/"sing-box.json";settings.write_text(json.dumps({"sni":"example.invalid","fingerprint":"chrome","flow":"xtls-rprx-vision","publicBaseUrl":ORIGIN,"catalogUserFacing":[]}));settings.chmod(0o600)
  panel=None
  try:
   pgcmd("initdb","-D",db,"-A","trust","--no-locale","--no-sync","-U","fixture_owner")
   pgcmd("pg_ctl","-D",db,"-l",lab/"postgres.log","-w","-o",f"-k {sock} -p {PORT} -c listen_addresses=","start")
   sql("""create role fixture_admin login noinherit;
    create role fixture_token login noinherit;
    create table accounts(id bigint primary key,login text,display_name text,role text,enabled boolean,endpoint_scope text,password_hash text);
    create table vpn_clients(id bigint primary key,account_id bigint,xray_uuid uuid,enabled boolean);
    create table subscription_tokens(client_id bigint,token text unique,enabled boolean,last_used_at timestamptz,touches integer not null default 0);
    create table endpoints(id text primary key,label text,kind text,address text,port integer,profile_id text,enabled boolean,sort_order integer,config jsonb);
    create table client_profiles(client_id bigint,endpoint_id text);
    create table vpn_test_events(endpoint_id text,event_type text,event_timestamp timestamptz,stage text,payload jsonb);
    create table endpoint_health(endpoint_id text primary key,latency_ms integer,pass_count integer,fail_count integer,checked_at timestamptz);
    create table happ_hwids(id bigint primary key,account_id bigint,hwid text);
    create function fixture_touch() returns trigger language plpgsql as $$begin new.touches=old.touches+1;return new;end$$;
    create trigger fixture_touch before update on subscription_tokens for each row execute function fixture_touch();
    insert into accounts values(1,'fixture','Synthetic','user',true,'all','synthetic'),(2,'other','Other','user',true,'all','synthetic'),(3,'disabled','Disabled','user',false,'all','synthetic'),(4,'empty','Empty','user',true,'all','synthetic');
    insert into vpn_clients values(11,1,'00000000-0000-4000-8000-000000000003',true),(22,2,'00000000-0000-4000-8000-000000000004',true),(33,3,'00000000-0000-4000-8000-000000000005',true),(44,4,'00000000-0000-4000-8000-000000000006',true);
    insert into subscription_tokens(client_id,token,enabled) values(11,'fixture+token',true),(11,'fixture-revoked',false),(22,'fixture-other',true),(33,'fixture-disabled',true),(44,'fixture-empty',true);
    insert into endpoints values('fake-hy','Fake','hysteria2','example.invalid',443,'fake-profile',true,0,'{"public_catalog":true}'),('outsider','Other','hysteria2','other.invalid',443,'other-profile',true,1,'{"public_catalog":true}');
    insert into client_profiles values(11,'fake-hy'),(22,'outsider');
    insert into happ_hwids values(1,1,'existing');
    grant usage on schema public to fixture_admin,fixture_token;
    grant select(id,login,display_name,endpoint_scope,enabled) on accounts to fixture_token;
    grant select(id,account_id,xray_uuid,enabled) on vpn_clients to fixture_token;
    grant select(client_id,token,enabled,last_used_at) on subscription_tokens to fixture_token;
    grant update(last_used_at) on subscription_tokens to fixture_token;
    grant select(client_id,endpoint_id) on client_profiles to fixture_token;
    grant select(id,label,kind,address,port,profile_id,enabled,sort_order,config) on endpoints to fixture_token;
    grant select(endpoint_id,event_type,event_timestamp,stage,payload) on vpn_test_events to fixture_token;
    grant select(endpoint_id,latency_ms,pass_count,fail_count,checked_at) on endpoint_health to fixture_token;""")
   assert sql("select not has_column_privilege('accounts','password_hash','SELECT') and not has_table_privilege('happ_hwids','SELECT') and not has_table_privilege('happ_hwids','INSERT') and not has_column_privilege('subscription_tokens','enabled','UPDATE')","fixture_token")=="t"
   cmd=[a.launcher.resolve(strict=True)] if a.launcher else [a.binary.resolve(strict=True),assets]
   flags=["--admin-users-pg-env","STAGE_ADMIN","--smart-dns-delivery-manifest",delivery,"--diagnostic-sing-box-ascii-pg-env","STAGE_TOKEN","--sing-box-settings",settings]
   if not a.baseline_red:flags+=["--diagnostic-macos-config"]
   panel=subprocess.Popen([*cmd,"0",ORIGIN,*flags],env={**env,"STAGE_ADMIN":dsn("fixture_admin"),"STAGE_TOKEN":dsn("fixture_token")},cwd=lab,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
   assert select.select([panel.stdout],[],[],10)[0],"native listener timeout"
   addr=panel.stdout.readline().strip()
   if not addr.startswith("127.0.0.1:"):
    raise AssertionError(panel.communicate(timeout=5))
   def get(q):return request(addr,"GET","/api/user/macos-config"+q,cookie=None,extra={"hwid":"must-not-capture"})
   def touches(token):return int(sql("select touches from subscription_tokens where token='"+token+"'"))
   if a.baseline_red:
    assert_status(get("?token=fixture%2Btoken"),404);assert touches("fixture+token")==0;print("BASELINE RED missing macOS route");return
   for q in ["","?token","?token=","?token=fixture%2Btoken&%74oken=other","?token=fixture-revoked","?token=fixture-disabled","?token=unknown"]:
    rep=assert_status(get(q),401);assert rep[1]["cache-control"]=="no-store";assert json.loads(rep[2])=={"error":"unauthorized"}
   assert touches("fixture+token")==touches("fixture-revoked")==touches("fixture-disabled")==0
   rep=assert_status(get("?token=fixture%2Btoken"),200);assert rep[1]["cache-control"]=="no-store";assert json.loads(rep[2])==oracle["expected"];assert touches("fixture+token")==1
   other=json.loads(assert_status(get("?token=fixture-other"),200)[2]);assert any(o.get("tag")=="outsider" and o.get("password")=="00000000-0000-4000-8000-000000000004" for o in other["outbounds"]);assert all(o.get("tag")!="fake-hy" for o in other["outbounds"]);assert touches("fixture-other")==1
   assert_status(get("?token=fixture-empty"),422);assert touches("fixture-empty")==1
   policy.write_text("{bad json");assert_status(get("?token=fixture%2Btoken"),500);assert touches("fixture+token")==2
   policy.unlink();assert json.loads(assert_status(get("?token=fixture%2Btoken"),200)[2])==oracle["expected"];assert touches("fixture+token")==3
   assert sql("select string_agg(hwid,',') from happ_hwids")=="existing"
   print("macOS installed GET exact Node body; auth and own scoped UUID, touch exactly once including downstream failure, no HWID, canonical ENOENT only GREEN")
  except Exception:
   print("fixture PostgreSQL diagnostics:",(lab/"postgres.log").read_text()[-3000:])
   raise
  finally:
   if panel and panel.poll() is None:panel.terminate();panel.wait(timeout=10)
   if (db/"postmaster.pid").exists():pgcmd("pg_ctl","-D",db,"-m","fast","-w","stop")
if __name__=="__main__":main()
