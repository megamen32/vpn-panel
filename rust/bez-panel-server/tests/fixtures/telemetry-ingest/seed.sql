-- Dedicated disposable Unix-socket cluster only. Exact event/run DDL
-- from Node migration, plus synthetic run rejection to exercise rollback.
CREATE TABLE vpn_test_events (
 event_id text PRIMARY KEY, run_id text NOT NULL, sequence integer NOT NULL,
 event_timestamp timestamptz NOT NULL, event_type text NOT NULL, profile text NOT NULL,
 target_id text NOT NULL, client text NOT NULL DEFAULT 'xray',
 access_method text NOT NULL DEFAULT 'socks-proxy', wire_method text NOT NULL DEFAULT 'wire-internal',
 host_role text NOT NULL DEFAULT 'server-100', network_class text NOT NULL,
 endpoint_id text, stage text, payload jsonb NOT NULL DEFAULT '{}',
 received_at timestamptz NOT NULL DEFAULT now(), UNIQUE(run_id,sequence)
);
CREATE TABLE vpn_test_runs (
 run_id text PRIMARY KEY CHECK(run_id <> 'fixture-reject'), profile text NOT NULL,
 target_id text NOT NULL, client text NOT NULL DEFAULT 'xray',
 access_method text NOT NULL DEFAULT 'socks-proxy', wire_method text NOT NULL DEFAULT 'wire-internal',
 host_role text NOT NULL DEFAULT 'server-100', network_class text NOT NULL,
 engine text, status text NOT NULL DEFAULT 'running', summary jsonb NOT NULL DEFAULT '{}',
 artifact_url text, started_at timestamptz NOT NULL, finished_at timestamptz,
 last_event_at timestamptz NOT NULL, received_at timestamptz NOT NULL DEFAULT now()
);
CREATE ROLE telemetry_fixture_writer LOGIN NOINHERIT;
CREATE ROLE telemetry_fixture_reader LOGIN NOINHERIT;
GRANT SELECT ON vpn_test_events,vpn_test_runs TO telemetry_fixture_reader,telemetry_fixture_writer;
GRANT INSERT(event_id,run_id,sequence,event_timestamp,event_type,profile,target_id,client,access_method,wire_method,host_role,network_class,endpoint_id,stage,payload) ON vpn_test_events TO telemetry_fixture_writer;
GRANT INSERT(run_id,profile,target_id,client,access_method,wire_method,host_role,network_class,engine,status,summary,artifact_url,started_at,finished_at,last_event_at) ON vpn_test_runs TO telemetry_fixture_writer;
GRANT UPDATE(client,access_method,wire_method,host_role,engine,status,summary,artifact_url,finished_at,last_event_at) ON vpn_test_runs TO telemetry_fixture_writer;
