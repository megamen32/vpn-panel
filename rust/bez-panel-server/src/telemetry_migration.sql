create table if not exists vpn_test_events (
      event_id text primary key,
      run_id text not null,
      sequence integer not null,
      event_timestamp timestamptz not null,
      event_type text not null,
      profile text not null,
      target_id text not null,
      client text not null default 'xray',
      access_method text not null default 'socks-proxy',
      wire_method text not null default 'wire-internal',
      host_role text not null default 'server-100',
      network_class text not null,
      endpoint_id text,
      stage text,
      payload jsonb not null default '{}',
      received_at timestamptz not null default now(),
      unique(run_id, sequence)
    );
create table if not exists vpn_test_runs (
      run_id text primary key,
      profile text not null,
      target_id text not null,
      client text not null default 'xray',
      access_method text not null default 'socks-proxy',
      wire_method text not null default 'wire-internal',
      host_role text not null default 'server-100',
      network_class text not null,
      engine text,
      status text not null default 'running',
      summary jsonb not null default '{}',
      artifact_url text,
      started_at timestamptz not null,
      finished_at timestamptz,
      last_event_at timestamptz not null,
      received_at timestamptz not null default now()
    );
create index if not exists vpn_test_events_run_sequence_idx on vpn_test_events(run_id, sequence);
create index if not exists vpn_test_events_received_idx on vpn_test_events(received_at desc);
create index if not exists vpn_test_runs_started_idx on vpn_test_runs(started_at desc);
create index if not exists vpn_test_runs_filter_idx on vpn_test_runs(network_class, target_id, profile, status, started_at desc);
alter table vpn_test_events add column if not exists client text not null default 'xray';
alter table vpn_test_events add column if not exists access_method text not null default 'socks-proxy';
alter table vpn_test_events add column if not exists wire_method text not null default 'wire-internal';
alter table vpn_test_events add column if not exists host_role text not null default 'server-100';
alter table vpn_test_runs add column if not exists client text not null default 'xray';
alter table vpn_test_runs add column if not exists access_method text not null default 'socks-proxy';
alter table vpn_test_runs add column if not exists wire_method text not null default 'wire-internal';
alter table vpn_test_runs add column if not exists host_role text not null default 'server-100';
create index if not exists vpn_test_events_matrix_idx on vpn_test_events(client, access_method, wire_method, endpoint_id, event_timestamp desc);
create index if not exists vpn_test_runs_matrix_idx on vpn_test_runs(client, access_method, wire_method, host_role, started_at desc);
