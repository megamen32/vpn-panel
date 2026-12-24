DROP TABLE IF EXISTS subscription_tokens, vpn_clients, accounts, fixture_scope CASCADE;
CREATE TABLE accounts(id int PRIMARY KEY, display_name text, login text, endpoint_scope text, enabled bool);
CREATE TABLE vpn_clients(id int PRIMARY KEY, account_id int REFERENCES accounts(id), xray_uuid uuid, enabled bool);
CREATE TABLE subscription_tokens(token text PRIMARY KEY, client_id int REFERENCES vpn_clients(id), enabled bool, last_used_at timestamptz NOT NULL DEFAULT '2000-01-01 UTC');
CREATE TABLE fixture_scope(client_id int, endpoint_scope text);
INSERT INTO accounts VALUES (1,'Fixture','fixture','working',true),(2,'Disabled','disabled','all',false);
INSERT INTO vpn_clients VALUES
  (10,1,'00000000-0000-4000-8000-000000000001',true),
  (11,1,'00000000-0000-4000-8000-000000000001',false),
  (12,2,'00000000-0000-4000-8000-000000000001',true),
  (13,1,'00000000-0000-4000-8000-000000000001',true);
INSERT INTO subscription_tokens(token,client_id,enabled) VALUES
  ('fixture-known',10,true),
  ('fixture-disabled-token',10,false),
  ('fixture-disabled-client',11,true),
  ('fixture-disabled-account',12,true),
  ('fixture-touch-fails',10,true),
  ('fixture-scope-fails',13,true),
  ('fixture-lookup-fails',10,true);
INSERT INTO fixture_scope VALUES (10,'working');
CREATE OR REPLACE FUNCTION fixture_reject_touch() RETURNS trigger LANGUAGE plpgsql
AS $$ BEGIN IF OLD.token = 'fixture-touch-fails' THEN RAISE EXCEPTION 'fixture touch failure'; END IF; RETURN NEW; END $$;
CREATE TRIGGER fixture_update BEFORE UPDATE ON subscription_tokens FOR EACH ROW EXECUTE FUNCTION fixture_reject_touch();
DO $$ BEGIN CREATE ROLE fixture_no_select; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
