-- Only for a newly initialized Unix-socket fixture with no TCP listener.
CREATE TABLE endpoint_health (
    endpoint_id text PRIMARY KEY, latency_ms integer, pass_count integer NOT NULL,
    fail_count integer NOT NULL, checked_at timestamptz NOT NULL,
    speed_mbps numeric(6,1), exit_ip text, sites jsonb NOT NULL default '[]'
);
CREATE TABLE vpn_test_events (
    endpoint_id text, event_type text NOT NULL, stage text,
    event_timestamp timestamptz NOT NULL, payload jsonb NOT NULL
);
INSERT INTO endpoint_health VALUES
    ('working', 60, 7, 3, '2026-04-04 10:45:01.789+00'),
    ('boundary', 5, 10, 0, '2026-04-04 10:45:00.789+00'),
    ('failed', null, 0, 5, '2026-04-04 12:00:00.000+00'),
    ('infinite', null, 3, 0, 'infinity');
INSERT INTO vpn_test_events VALUES
    ('working', 'endpoint_finished', null, now()-interval '1 hour', '{"eligible":true}'),
    ('working', 'endpoint_finished', null, now()-interval '1 hour', '{"eligible":true}'),
    ('working', 'endpoint_finished', null, now()-interval '1 hour', '{"eligible":false}'),
    ('working', 'endpoint_finished', null, now()-interval '1 hour', '{"error":"synthetic runner error"}'),
    ('working', 'stage_finished', 'telegram', now()-interval '1 hour', '{"latencyMs":"1000"}'),
    ('working', 'stage_finished', 'telegram', now()-interval '1 hour', '{"latencyMs":"","latency_ms":"1500"}'),
    ('working', 'stage_finished', 'not-telegram', now()-interval '1 hour', '{"latencyMs":"1"}'),
    ('working', 'stage_finished', 'telegram', now()-interval '4 days', '{"latencyMs":"1"}'),
    ('runner-only', 'endpoint_finished', null, now()-interval '1 hour', '{"error":"synthetic runner error"}'),
    ('failed', 'endpoint_finished', null, now()-interval '1 hour', '{"eligible":false}'),
    ('old-only', 'endpoint_finished', null, now()-interval '4 days', '{"eligible":true}'),
    (null, 'endpoint_finished', null, now()-interval '1 hour', '{"eligible":true}');

CREATE TABLE endpoints (
    id text PRIMARY KEY, label text NOT NULL, kind text NOT NULL, address text NOT NULL,
    port integer NOT NULL, profile_id text NOT NULL, enabled boolean NOT NULL,
    sort_order integer NOT NULL, config jsonb NOT NULL
);
CREATE TABLE client_profiles (
    client_id bigint NOT NULL, endpoint_id text NOT NULL REFERENCES endpoints(id),
    PRIMARY KEY (client_id, endpoint_id)
);
INSERT INTO endpoints VALUES
    ('working', 'fixture-own', 'vless-reality', 'own.invalid', 10443, 'own-fixture', true, 0, '{"fixture":"own-assignment"}'),
    ('foreign', 'fixture-neighbor', 'vless-reality', 'neighbor.invalid', 10444, 'neighbor-fixture', true, -1, '{"fixture":"neighbor-assignment"}');
INSERT INTO client_profiles VALUES
    (9007199254740993, 'working'), (9007199254740992, 'foreign');
INSERT INTO endpoint_health VALUES
    ('foreign', 30, 10, 0, '2026-04-04 10:45:01.789+00');

INSERT INTO endpoints VALUES
    ('boundary', 'fixture-stale-at-legacy-boundary', 'vless-reality', 'boundary.invalid', 443, 'boundary-fixture', true, 1, '{}'),
    ('unknown', 'fixture-no-telemetry', 'vless-reality', 'unknown.invalid', 443, 'unknown-fixture', true, 3, '{}'),
    ('disabled', 'fixture-assigned-disabled', 'vless-reality', 'disabled.invalid', 443, 'disabled-fixture', false, -100, '{}'),
    ('z', 'A', 'vless-reality', 'unknown-z.invalid', 443, 'z-fixture', true, 1, '{}'),
    ('ä', 'Z', 'vless-reality', 'unknown-accent.invalid', 443, 'accent-fixture', true, 1, '{}');
INSERT INTO client_profiles VALUES
    (9007199254740993, 'boundary'), (9007199254740993, 'unknown'), (9007199254740993, 'disabled'),
    (9007199254740991, 'z'), (9007199254740991, 'ä');

-- Both acceptance clients connect as a read-only role, never as the seed owner.
CREATE ROLE rank_fixture_reader LOGIN;
GRANT SELECT ON endpoint_health, vpn_test_events, endpoints, client_profiles TO rank_fixture_reader;
ALTER ROLE rank_fixture_reader SET default_transaction_read_only = on;

CREATE TABLE accounts (
    id bigint PRIMARY KEY, role text NOT NULL, routing_enabled boolean
);
INSERT INTO accounts VALUES
    (9007199254740993, 'user', true),
    (9007199254740992, 'user', false),
    (9007199254740991, 'user', null),
    (9007199254740990, 'admin', true);
GRANT SELECT ON accounts TO rank_fixture_reader;

-- Exact dimensions read by the native and legacy endpoint detail queries.
ALTER TABLE vpn_test_events
    ADD COLUMN target_id text NOT NULL DEFAULT 'fixture-legacy',
    ADD COLUMN network_class text NOT NULL DEFAULT 'fixture-network',
    ADD COLUMN client text NOT NULL DEFAULT 'xray',
    ADD COLUMN access_method text NOT NULL DEFAULT 'socks-proxy',
    ADD COLUMN wire_method text NOT NULL DEFAULT 'wire-internal',
    ADD COLUMN host_role text NOT NULL DEFAULT 'fixture-host';
INSERT INTO endpoints VALUES
    ('quality-fixture','quality','vless-reality','quality.invalid',443,'quality',true,1,'{}'),
    ('quality-missing','absent','vless-reality','absent.invalid',443,'absent',true,2,'{}'),
    ('quality-other','neighbor','vless-reality','neighbor.invalid',443,'neighbor',true,1,'{}');
INSERT INTO client_profiles VALUES (71401, 'quality-fixture'), (71401, 'quality-missing'),
    (71402, 'quality-other');
INSERT INTO vpn_test_events(endpoint_id,event_type,stage,event_timestamp,payload,target_id,client,access_method)
SELECT endpoint,event_type,stage,now() - age,payload::jsonb,target,client,access
FROM (VALUES
 ('quality-fixture','endpoint_finished',NULL,'1 hour'::interval,'{"eligible":true}','external-mac','xray','a'),
 ('quality-fixture','endpoint_finished',NULL,'1 hour','{"error":"fixture runner only"}','external-mac','xray','a'),
 ('quality-fixture','endpoint_finished',NULL,'1 hour','{"eligible":true}','external-mac','xray','b'),
 ('quality-fixture','endpoint_finished',NULL,'1 hour','{"eligible":true}','external-mac','other-client','a'),
 ('quality-fixture','endpoint_finished',NULL,'1 hour','{"eligible":false}','external-wireless-android','xray','a'),
 ('quality-fixture','endpoint_finished',NULL,'1 hour','{"error":"fixture runner only"}','lan-server44','xray','a'),
 ('quality-fixture','endpoint_finished',NULL,'4 days','{"eligible":false}','external-mac','xray','a'),
 ('quality-fixture','stage_finished','telegram','1 hour','{"latencyMs":"11"}','external-mac','xray','a'),
 ('quality-fixture','stage_finished','telegram','1 hour','{"latency_ms":"22"}','external-mac','xray','a'),
 ('quality-fixture','stage_finished','telegram','1 hour','{"latencyMs":"999"}','external-mac','xray','b'),
 ('quality-fixture','stage_finished','telegram','1 hour','{"latencyMs":"70"}','external-wireless-android','xray','a'),
 ('quality-fixture','stage_finished','telegram','4 days','{"latencyMs":"9999"}','external-mac','xray','a'),
 ('quality-fixture','stage_finished','throughput','1 hour','{"mbps":"12.345"}','external-mac','xray','a'),
 ('quality-fixture','stage_finished','throughput','1 hour','{"mbps":"23.456"}','external-mac','xray','a'),
 ('quality-fixture','stage_finished','throughput','1 hour','{"mbps":""}','external-mac','xray','a'),
 ('quality-other','stage_finished','throughput','1 hour','{"mbps":"not numeric"}','external-mac','xray','a')
) AS entries(endpoint,event_type,stage,age,payload,target,client,access);

ALTER TABLE accounts ADD COLUMN display_name text, ADD COLUMN login text,
  ADD COLUMN endpoint_scope text, ADD COLUMN enabled boolean;
INSERT INTO accounts VALUES (71401,'user',true,'not used','Override','all',true);
CREATE TABLE vpn_clients (id bigint PRIMARY KEY, account_id bigint REFERENCES accounts(id), xray_uuid uuid, enabled boolean);
CREATE TABLE subscription_tokens (token text PRIMARY KEY, client_id bigint REFERENCES vpn_clients(id), enabled boolean,
  last_used_at timestamptz NOT NULL DEFAULT '2000-01-01 UTC');
INSERT INTO vpn_clients VALUES
  (71401,71401,'00000000-0000-4000-8000-000000000000',true),
  (71402,71401,'00000000-0000-4000-8000-000000000000',true);
INSERT INTO subscription_tokens(token,client_id,enabled) VALUES
  ('fixture-quality-allowed',71401,true), ('fixture-quality-disabled',71401,false),
  ('fixture-quality-neighbor',71402,true);
CREATE ROLE rank_fixture_http LOGIN;
CREATE ROLE rank_fixture_no_telemetry LOGIN;
GRANT SELECT ON accounts, vpn_clients, subscription_tokens, endpoints, client_profiles, endpoint_health
  TO rank_fixture_http, rank_fixture_no_telemetry;
GRANT UPDATE (last_used_at) ON subscription_tokens TO rank_fixture_http, rank_fixture_no_telemetry;
GRANT SELECT ON vpn_test_events TO rank_fixture_http;
UPDATE endpoints SET kind='vless-ws',
  config='{"subscription_pinned":true,"public_catalog":true,"query":{"ws":"fixture","type":"ws","security":"tls","path":"/fixture-ws"}}'
 WHERE id='quality-fixture';

-- Product schema, with adjacent bigint fixture account IDs to detect misbinding.
CREATE TABLE smart_dns_clients (
    account_id bigint PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    client_id text NOT NULL UNIQUE,
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
UPDATE accounts SET display_name=fixture.name, login=fixture.login, endpoint_scope='all', enabled=true
  FROM (VALUES
    (9007199254740993,'Fixture','Оператор & "A"'),
    (9007199254740992,'Neighbor','Neighbor'),
    (9007199254740991,'Missing','Missing')
  ) AS fixture(id,name,login) WHERE accounts.id=fixture.id;
INSERT INTO vpn_clients VALUES
    (9007199254740993,9007199254740993,'00000000-0000-4000-8000-000000000001',true),
    (9007199254740992,9007199254740992,'00000000-0000-4000-8000-000000000002',true),
    (9007199254740991,9007199254740991,'00000000-0000-4000-8000-000000000003',true);
INSERT INTO subscription_tokens(token,client_id,enabled) VALUES
    ('fixture-profile-enabled',9007199254740993,true),
    ('fixture-profile-disabled',9007199254740992,true),
    ('fixture-profile-missing',9007199254740991,true),
    ('fixture-profile-invalid-token',9007199254740993,false);
INSERT INTO smart_dns_clients(account_id,client_id,enabled) VALUES
    (9007199254740993,U&'\FEFFFi/A&B\+01F9EA\FEFF',true),
    (9007199254740992,'neighbor-dns-fixture-do-not-return',false);
GRANT SELECT ON smart_dns_clients TO rank_fixture_http;
CREATE ROLE rank_fixture_mobile_no_scope LOGIN;
GRANT rank_fixture_no_telemetry TO rank_fixture_mobile_no_scope;
GRANT SELECT ON smart_dns_clients TO rank_fixture_mobile_no_scope;

-- Combined process must route each request to its own role. The admin role
-- can read sessions/accounts but cannot touch subscription tokens or DNS.
CREATE ROLE rank_fixture_panel_admin LOGIN;
CREATE TABLE sessions (id text PRIMARY KEY, account_id bigint REFERENCES accounts(id), expires_at timestamptz NOT NULL);
UPDATE accounts SET enabled=true WHERE id=9007199254740990;
INSERT INTO sessions VALUES
 ('fixture-native-combined-admin',9007199254740990,now()+interval '1 day'),
 ('fixture-native-combined-user',9007199254740993,now()+interval '1 day');
GRANT SELECT ON accounts, sessions TO rank_fixture_panel_admin;

-- Exact stored endpoint and install data for the detached sing-box route.
INSERT INTO accounts VALUES (91000,'user',false,'Sing Fixture','fixture-sing','all',true),
  (91001,'user',false,'No Compatible','fixture-sing-none','all',true);
INSERT INTO vpn_clients VALUES
  (91000,91000,'00000000-0000-4000-8000-000000000001',true),
  (91001,91001,'00000000-0000-4000-8000-000000000001',true);
INSERT INTO subscription_tokens(token,client_id,enabled) VALUES
  ('fixture-singbox-ok',91000,true), ('fixture-singbox-denied',91000,false),
  ('fixture-singbox-empty',91001,true);
INSERT INTO endpoints VALUES
  ('fixture-hy','Hy','hysteria2','hy.fixture.invalid',443,'hy',true,1,'{"sni":"hy-sni.invalid","public_catalog":true}'),
  ('fixture-reality','Reality','vless-reality','reality.fixture.invalid',443,'reality',true,2,'{"public_key":"fixture-stored-public","short_id":"abcd","relay_entry":true}'),
  ('fixture-ws','WS','vless-ws','ws.fixture.invalid',443,'ws',true,3,'{"query":{"type":"ws","host":"host.fixture.invalid","path":"/ws","fp":12}}'),
  ('fixture-upgrade','Upgrade','vless-httpupgrade','upgrade.fixture.invalid',443,'upgrade',true,4,'{"query":{"type":"httpupgrade","path":"","sni":"override.fixture.invalid"}}'),
  ('fixture-hy-pinned','Hy pinned','hysteria2','pinned.fixture.invalid',443,'hy-pinned',true,5,'{"public_catalog":false,"query":{"sni":"pinned-sni.invalid"}}'),
  ('fixture-unusable','Unusable','vless-reality','none.fixture.invalid',443,'none',true,6,'{"query":{"pbk":"not-a-top-level-key","sid":"aa"}}');
INSERT INTO client_profiles VALUES (91000,'fixture-hy'),(91000,'fixture-reality'),(91000,'fixture-ws'),
  (91000,'fixture-upgrade'),(91000,'fixture-hy-pinned'),(91000,'fixture-unusable'),(91001,'fixture-unusable');

CREATE TABLE happ_installs (
 account_id bigint PRIMARY KEY REFERENCES accounts(id), install_code text NOT NULL UNIQUE,
 install_limit integer NOT NULL
);
CREATE TABLE happ_hwids (
 account_id bigint REFERENCES accounts(id), install_code text NOT NULL, hwid text NOT NULL,
 device_name text, device_model text, os_version text, app_version text, last_seen_at timestamptz NOT NULL,
 UNIQUE(install_code,hwid)
);
INSERT INTO happ_installs VALUES (91000,'fixture-sing-install',2);
INSERT INTO happ_hwids VALUES (91000,'fixture-sing-install','known-device','Old name','Old model',NULL,NULL,'2000-01-01 UTC');
GRANT SELECT ON happ_installs,happ_hwids TO rank_fixture_http;
GRANT INSERT ON happ_hwids TO rank_fixture_http;
GRANT UPDATE (device_name,device_model,os_version,app_version,last_seen_at) ON happ_hwids TO rank_fixture_http;

-- No Smart DNS client or admin session grants on installed sing-box role.
CREATE ROLE rank_fixture_sing_box LOGIN;
GRANT rank_fixture_no_telemetry TO rank_fixture_sing_box;
GRANT SELECT ON vpn_test_events,happ_installs,happ_hwids TO rank_fixture_sing_box;
GRANT INSERT ON happ_hwids TO rank_fixture_sing_box;
GRANT UPDATE (device_name,device_model,os_version,app_version,last_seen_at) ON happ_hwids TO rank_fixture_sing_box;

-- Native plain/V2Ray body must use exactly this account's JSONB query ordinals.
INSERT INTO accounts VALUES (92000,'user',true,'not used','Override','all',true),
  (92001,'user',false,'Neighbor','Neighbor','all',true);
INSERT INTO vpn_clients VALUES
  (92000,92000,'00000000-0000-4000-8000-000000000001',true),
  (92001,92001,'00000000-0000-4000-8000-000000000002',true);
INSERT INTO subscription_tokens(token,client_id,enabled) VALUES
  ('fixture-plain-native-ok',92000,true), ('fixture-plain-native-denied',92000,false),
  ('fixture-plain-native-empty',92001,true);
INSERT INTO endpoints VALUES
  ('fi-ordered-hy','Hy fixture','hysteria2','hy.fixture.invalid',443,'hy',true,1,
   '{"obfs":"fixture mask","obfs_password":"synthetic & test","query":{"sni":"hy-sni.invalid"}}'),
  ('de-ordered-reality','Reality ё','vless-reality','reality.fixture.invalid',443,'reality',true,2,
   '{"public_key":"fixture-stored-public","short_id":"abcd","query":{"security":"old","10":"ten","2":"two","target":"path & value","z":"legacy-z","noises":"dropped"}}'),
  ('us-ordered-ws','WS / fixture','vless-ws','ws.fixture.invalid',443,'ws',true,3,
   '{"query":{"type":"ws","host":"host.fixture.invalid","path":"/ws?x=1 & y","z":"last","a":"one","10":"ten","1":"one index","f":12,"encryption":""}}'),
  ('fixture-plain-invalid','No key','vless-reality','none.fixture.invalid',443,'none',true,4,
   '{"query":{"pbk":"not-a-top-level-key","sid":"aa"}}');
INSERT INTO client_profiles VALUES (92000,'fi-ordered-hy'),(92000,'de-ordered-reality'),(92000,'us-ordered-ws'),
  (92000,'fixture-plain-invalid'),(92001,'fixture-plain-invalid');
INSERT INTO happ_installs VALUES (92000,'fixture-plain-install',1);

-- Separate disposable SmartDNS writer scope; never a production grant.
INSERT INTO accounts VALUES
 (93001,'user',false,'DNS Fixture','dns-fixture','all',false),
 (93002,'user',false,'DNS Missing','dns-missing','all',true),
 (93003,'admin',false,'DNS Admin','dns-admin','all',true),
 (93004,'user',false,'DNS No Client','dns-no-client','all',true);
INSERT INTO vpn_clients VALUES
 (93001,93001,'00000000-0000-4000-8000-000000000001',false),
 (93002,93002,'00000000-0000-4000-8000-000000000002',true),
 (93003,93003,'00000000-0000-4000-8000-000000000003',true);
INSERT INTO smart_dns_clients(account_id,client_id,enabled,created_at,updated_at) VALUES
 (93001,'fixture-dns-old',true,'2000-01-01 UTC','2000-01-01 UTC');
CREATE ROLE rank_fixture_dns_writer LOGIN;
GRANT SELECT(id,role) ON accounts TO rank_fixture_dns_writer;
GRANT SELECT(account_id) ON vpn_clients TO rank_fixture_dns_writer;
GRANT SELECT(account_id) ON smart_dns_clients TO rank_fixture_dns_writer;
GRANT INSERT(account_id,client_id,enabled,updated_at) ON smart_dns_clients TO rank_fixture_dns_writer;
GRANT UPDATE(client_id,enabled,updated_at) ON smart_dns_clients TO rank_fixture_dns_writer;

-- Legacy getUser oracle also orders the subscription token by creation.
ALTER TABLE subscription_tokens ADD COLUMN created_at timestamptz NOT NULL DEFAULT now();

ALTER TABLE happ_installs ADD COLUMN status integer DEFAULT 1;
