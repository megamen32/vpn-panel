-- Disposable fixture only. IDs, credentials and metadata synthetic.
do $$ begin if inet_server_addr() is not null or current_setting('listen_addresses')<>'' then raise exception 'not an isolated fixture';end if;end $$;
create role fixture_admin login noinherit;
create role fixture_account login noinherit;
create role fixture_detail login noinherit;
create role fixture_overbroad login noinherit;
create table accounts(id bigint primary key,login text not null,role text not null,enabled bool not null,password_hash text,display_name text,routing_enabled bool,endpoint_scope text,created_at timestamptz default now());
create table sessions(id text primary key,account_id bigint references accounts(id),expires_at timestamptz not null);
create table vpn_clients(id bigint primary key,account_id bigint unique references accounts(id),xray_uuid uuid unique,enabled bool not null);
create table subscription_tokens(client_id bigint references vpn_clients(id),token text unique,enabled bool,created_at timestamptz,last_used_at timestamptz);
create table smart_dns_clients(account_id bigint primary key,client_id text,enabled bool,created_at timestamptz default now(),updated_at timestamptz default now());
create table endpoints(id text primary key,label text,kind text,address text,port int,profile_id text,enabled bool,sort_order int,config jsonb);
create table client_profiles(client_id bigint references vpn_clients(id),endpoint_id text references endpoints(id));
create table vpn_test_events(endpoint_id text,event_type text,event_timestamp timestamptz,stage text,payload jsonb);
create table endpoint_health(endpoint_id text primary key,latency_ms int,speed_mbps numeric,exit_ip text,pass_count int,fail_count int,sites jsonb,checked_at timestamptz);
create table happ_installs(account_id bigint primary key,install_code text,install_id bigint,install_limit int,status int,note text,happ_settings jsonb,created_at timestamptz default now(),updated_at timestamptz default now());
create table happ_hwids(id bigint primary key,account_id bigint,install_code text,hwid text,device_name text,device_model text,os_version text,app_version text,recorded_at timestamptz default now(),last_seen_at timestamptz);
create table bez_endpoint_reports(account_id bigint,installation uuid,checked_at timestamptz,strategy text,samples jsonb);
create table bez_device_status(account_id bigint,installation uuid,state jsonb,last_seen timestamptz);
create table bez_support_devices(account_id bigint,device_id text,installation uuid,device_state jsonb,last_seen timestamptz,consent_until timestamptz,lease_until timestamptz);
create table bez_support_requests(account_id bigint,device_id text,action text,result text,claimed_at timestamptz,expires_at timestamptz,created_at timestamptz);
insert into accounts(id,login,role,enabled,password_hash,display_name,routing_enabled,endpoint_scope) values
 (7,'fixture<customer','user',true,'synthetic-hash','Fixture Customer',true,'working'),
 (8,'other','user',false,'synthetic-hash','Other Fixture',false,'all'),
 (9,'admin','admin',true,'synthetic-hash','Fixture Admin',false,'all'),
 (10,'no-token','user',true,'synthetic-hash','No Token',false,'all'),
 (11,'no-client','user',true,'synthetic-hash','No Client',false,'all'),
 (12,'disabled-admin','admin',false,'synthetic-hash','Disabled Admin',false,'all');
insert into sessions values ('admin-fixture',9,now()+interval '1 hour'),('user-fixture',7,now()+interval '1 hour'),('disabled-admin',12,now()+interval '1 hour'),('expired-fixture',9,now()-interval '1 hour');
insert into vpn_clients values (70,7,'00000000-0000-4000-8000-000000000070',true),(80,8,'00000000-0000-4000-8000-000000000080',true),(100,10,'00000000-0000-4000-8000-000000000100',true);
insert into subscription_tokens values (70,'customer-old',true,now()-interval '2 hours',null),(70,'customer-synthetic',true,now()-interval '1 hour',null),(70,'customer-disabled',false,now(),null),(80,'other-synthetic',true,now(),null),(100,'disabled-only',false,now(),null);
insert into endpoints values ('PRODUCT_ID','Fixture route','vless-ws','example.test',443,'fixture-profile',true,1,'{"public_catalog":true,"query":{"type":"ws","z":"last","a":"one","12":"numeric"}}'),('DIAGNOSTIC_ID','Diagnostic fixture','vless-ws','example.test',443,'diagnostic',false,2,'{}'),('fixture-extra','Additional public fixture','vless-ws','example.test',443,'extra',true,3,'{"public_catalog":true,"query":{"type":"ws","a":"two"}}');
insert into client_profiles values (70,'PRODUCT_ID'),(70,'DIAGNOSTIC_ID'),(70,'fixture-extra'),(80,'fixture-extra');
insert into endpoint_health values ('PRODUCT_ID',12,10.0,'192.0.2.1',7,0,'[{"ok":true,"label":"fixture","code":"200","ms":12}]',now()-interval '10 minutes 30 seconds'),('DIAGNOSTIC_ID',null,null,null,0,1,'[]',now()-interval '76 minutes 30 seconds'),('fixture-extra',90,12.0,'192.0.2.2',3,1,'[{"ok":false,"label":"site","code":"502","ms":90}]',now()-interval '10 minutes 30 seconds');
insert into vpn_test_events values ('PRODUCT_ID','endpoint_finished',now()-interval '1 hour',null,'{"eligible":true}'),('fixture-extra','endpoint_finished',now()-interval '1 hour',null,'{"eligible":true}'),('PRODUCT_ID','stage_finished',now()-interval '1 hour','telegram','{"latencyMs":12}'),('fixture-extra','stage_finished',now()-interval '1 hour','telegram','{"latencyMs":90}');
insert into smart_dns_clients(account_id,client_id,enabled) values (7,repeat('ab',24),true),(8,repeat('cd',24),false);
insert into happ_installs(account_id,install_code,install_id,install_limit,status,note,happ_settings) values (7,'fixtureHappA',71,1,10,'unused admin note','{"subscription-autoconnect":"true","ping-type":"icmp"}'),(8,'fixtureHappB',81,2,5,'other note','{}');
insert into happ_hwids(id,account_id,install_code,hwid,device_name,device_model,os_version,app_version,last_seen_at) values (701,7,'fixtureHappA','local-hwid','A<&>','modelA','osA','1.4',now()-interval '2 hours'),(801,8,'fixtureHappB','OTHER-HWID','other device',null,null,null,now());
insert into bez_endpoint_reports values (7,'00000000-0000-4000-8000-000000000071',now()-interval '15 minutes','manual','[{"group":"local-report","endpoint":"a","latencyMs":1.25,"speedMbps":2.55,"reachable":true}]'),(8,'00000000-0000-4000-8000-000000000081',now(),'manual','[{"group":"OTHER-REPORT","endpoint":"b","latencyMs":1,"speedMbps":2,"reachable":true}]');
insert into bez_device_status values (7,'00000000-0000-4000-8000-000000000071','{"platform":"macos","version":"1.4.4","running":true,"profile":"smart","connection":"vpn","strategy":"leastping"}',now()-interval '2 minutes'),(7,'00000000-0000-4000-8000-000000000079','{"platform":"windows","version":"9.9","running":false,"profile":"smart","connection":"off"}',now()-interval '31 days'),(8,'00000000-0000-4000-8000-000000000081','{"platform":"windows","version":"3.3","running":true,"profile":"full","connection":"global"}',now());
insert into bez_support_devices values
 (7,repeat('a',64),'00000000-0000-4000-8000-000000000071','{"platform":"macos","version":"1.4.4","running":true,"profile":"smart","connection":"vpn"}',now()-interval '2 minutes',now()+interval '2 hours',now()+interval '1 hour'),
 (7,repeat('b',64),'00000000-0000-4000-8000-000000000072','{"platform":"windows","version":"1.4.4","running":false,"profile":"smart","connection":"off"}',now()-interval '1 day',now()-interval '1 hour',now()+interval '1 hour'),
 (8,repeat('a',64),'00000000-0000-4000-8000-000000000081','{"platform":"windows","version":"3.3","running":true,"profile":"full","connection":"global"}',now(),now()+interval '2 hours',now()+interval '1 hour');
insert into bez_support_requests values
 (7,repeat('a',64),'check','applied',now()-interval '1 hour',now()+interval '1 hour',now()-interval '2 hours'),
 (7,repeat('b',64),'repair',null,now()-interval '3 hours',now()-interval '1 hour',now()-interval '2 hours'),
 (8,repeat('a',64),'update','OTHER-RESULT',now(),now()+interval '1 hour',now());
grant usage on schema public to fixture_admin,fixture_account,fixture_detail,fixture_overbroad;
grant select(id,role,enabled) on accounts to fixture_admin;
grant select(id,account_id,expires_at) on sessions to fixture_admin;
grant select(id,enabled,role,display_name,endpoint_scope) on accounts to fixture_account;
grant select(id,account_id,expires_at) on sessions to fixture_account;
grant select on vpn_clients,client_profiles,endpoints,smart_dns_clients,vpn_test_events,endpoint_health to fixture_account;
grant select(client_id,token,enabled,created_at) on subscription_tokens to fixture_account;
grant select(id,role,login,display_name,enabled,routing_enabled,endpoint_scope) on accounts to fixture_detail,fixture_overbroad;
grant select(id,account_id,xray_uuid,enabled) on vpn_clients to fixture_detail,fixture_overbroad;
grant select(client_id,token,enabled,created_at) on subscription_tokens to fixture_detail,fixture_overbroad;
grant select(client_id,endpoint_id) on client_profiles to fixture_detail,fixture_overbroad;
grant select(id,label,kind,enabled,sort_order,address,port,profile_id,config) on endpoints to fixture_detail,fixture_overbroad;
grant select(endpoint_id,latency_ms,pass_count,fail_count,sites,checked_at) on endpoint_health to fixture_detail,fixture_overbroad;
grant select(endpoint_id,event_type,event_timestamp,stage,payload) on vpn_test_events to fixture_detail,fixture_overbroad;
grant select(account_id,install_code,status,install_limit,happ_settings) on happ_installs to fixture_detail,fixture_overbroad;
grant select(account_id,id,hwid,device_name,device_model,os_version,app_version,last_seen_at) on happ_hwids to fixture_detail,fixture_overbroad;
grant select(account_id,client_id,enabled) on smart_dns_clients to fixture_detail,fixture_overbroad;
grant select(account_id,installation,checked_at,strategy,samples) on bez_endpoint_reports to fixture_detail,fixture_overbroad;
grant select(account_id,installation,state,last_seen) on bez_device_status to fixture_detail,fixture_overbroad;
grant select(account_id,device_id,installation,device_state,last_seen,consent_until,lease_until) on bez_support_devices to fixture_detail,fixture_overbroad;
grant select(account_id,device_id,action,result,claimed_at,expires_at,created_at) on bez_support_requests to fixture_detail,fixture_overbroad;
grant select(password_hash) on accounts to fixture_overbroad;
create role fixture_login login noinherit;
grant usage on schema public to fixture_login;
grant select(id,login,role,enabled,password_hash) on accounts to fixture_login;
grant insert(id,account_id,expires_at) on sessions to fixture_login;
