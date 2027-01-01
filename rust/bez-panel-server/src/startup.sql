create table if not exists schema_migrations (
  id integer primary key,
  applied_at timestamptz not null default now()
);

create table if not exists accounts (
  id bigserial primary key,
  login text not null unique,
  display_name text not null,
  password_hash text not null,
  role text not null check (role in ('admin', 'user')),
  enabled boolean not null default true,
  routing_enabled boolean not null default false,
  endpoint_scope text not null default 'all' check (endpoint_scope in ('all', 'working')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists vpn_clients (
  id bigserial primary key,
  account_id bigint not null unique references accounts(id) on delete cascade,
  xray_uuid uuid not null unique,
  enabled boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- Keep ownership of removed UUIDs, including cascaded account deletions, so
-- the reconciler can revoke legacy users without touching service credentials.
create table if not exists xray_deleted_clients (
  xray_uuid uuid primary key
);
create or replace function xray_remember_deleted_client() returns trigger
language plpgsql as $$
begin
  insert into xray_deleted_clients(xray_uuid) values (old.xray_uuid) on conflict do nothing;
  return old;
end;
$$;
create or replace trigger xray_remember_deleted_client
after delete or update of xray_uuid on vpn_clients
for each row execute function xray_remember_deleted_client();

create table if not exists subscription_tokens (
  id bigserial primary key,
  client_id bigint not null references vpn_clients(id) on delete cascade,
  token text not null unique,
  enabled boolean not null default true,
  created_at timestamptz not null default now(),
  last_used_at timestamptz
);

create table if not exists servers (
  id text primary key,
  label text not null,
  roles text[] not null default '{}',
  enabled boolean not null default true,
  config jsonb not null default '{}',
  updated_at timestamptz not null default now()
);

create table if not exists endpoints (
  id text primary key,
  label text not null,
  kind text not null,
  server_id text references servers(id) on delete set null,
  address text not null,
  port integer not null,
  profile_id text not null,
  enabled boolean not null default true,
  sort_order integer not null default 100,
  config jsonb not null default '{}',
  updated_at timestamptz not null default now()
);

create table if not exists client_profiles (
  client_id bigint not null references vpn_clients(id) on delete cascade,
  endpoint_id text not null references endpoints(id) on delete cascade,
  primary key (client_id, endpoint_id)
);

create table if not exists sessions (
  id text primary key,
  account_id bigint not null references accounts(id) on delete cascade,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);

create table if not exists smart_dns_clients (
  account_id bigint primary key references accounts(id) on delete cascade,
  client_id text not null unique,
  enabled boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists bez_endpoint_reports (
  account_id bigint not null references accounts(id) on delete cascade,
  installation uuid not null,
  checked_at timestamptz not null,
  strategy text not null check (strategy in ('leastping', 'maxspeed')),
  samples jsonb not null,
  primary key (account_id, installation)
);

-- Nobody's: a sum over all who took part that day, without an account or a device.
create table if not exists bez_network_hints (
  day date not null,
  kind text not null check (kind in ('wifi', 'cellular', 'ethernet')),
  endpoint_id text not null references endpoints(id) on delete cascade,
  voices integer not null,
  log_wait double precision not null,
  primary key (day, kind, endpoint_id)
);

create table if not exists bez_device_status (
  account_id bigint not null references accounts(id) on delete cascade,
  installation uuid not null,
  state jsonb not null,
  last_seen timestamptz not null default now(),
  primary key (account_id, installation)
);

create table if not exists bez_support_devices (
  account_id bigint not null references accounts(id) on delete cascade,
  device_id text not null check (device_id ~ '^[a-f0-9]{64}$'),
  installation uuid not null,
  device_state jsonb not null,
  consent_until timestamptz not null,
  lease_until timestamptz not null,
  last_seen timestamptz not null default now(),
  primary key (account_id,device_id)
);
create table if not exists bez_support_requests (
  id uuid primary key,
  account_id bigint not null,
  device_id text not null,
  admin_id bigint references accounts(id) on delete set null,
  action text not null check (action in ('check','repair','update','connection-http','connection-socks','connection-smart-dns','connection-vpn','profile-smart','profile-full','auto-speed','auto-ping','auto-balanced')),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  claimed_at timestamptz,
  finished_at timestamptz,
  result text check (result in ('applied','accepted','failed','declined')),
  foreign key(account_id,device_id) references bez_support_devices(account_id,device_id) on delete cascade
);
create index if not exists bez_support_request_device_idx on bez_support_requests(account_id,device_id,created_at desc);

create table if not exists usage_events (
  id bigserial primary key,
  account_id bigint references accounts(id) on delete set null,
  client_id bigint references vpn_clients(id) on delete set null,
  event_type text not null,
  metadata jsonb not null default '{}',
  created_at timestamptz not null default now()
);

create table if not exists endpoint_health (
  endpoint_id text primary key references endpoints(id) on delete cascade,
  latency_ms integer,
  speed_mbps numeric(6,1),
  exit_ip text,
  pass_count integer not null default 0,
  fail_count integer not null default 0,
  sites jsonb not null default '[]',
  checked_at timestamptz not null default now()
);

alter table endpoint_health add column if not exists last_ok boolean;

create table if not exists happ_installs (
  account_id bigint primary key references accounts(id) on delete cascade,
  install_code text not null unique,
  install_id integer,
  install_limit integer not null default 10,
  status integer not null default 10,
  note text,
  happ_settings jsonb not null default '{}',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists happ_hwids (
  id bigserial primary key,
  account_id bigint references accounts(id) on delete cascade,
  install_code text not null,
  hwid text not null,
  device_name text,
  device_model text,
  os_version text,
  app_version text,
  recorded_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  unique(install_code, hwid)
);

create index if not exists smart_dns_clients_client_id_idx on smart_dns_clients(client_id);
create index if not exists subscription_tokens_token_idx on subscription_tokens(token);
create index if not exists sessions_expires_at_idx on sessions(expires_at);
create index if not exists usage_events_account_created_idx on usage_events(account_id, created_at desc);
create index if not exists happ_hwids_account_idx on happ_hwids(account_id);

alter table bez_support_requests
  drop constraint if exists bez_support_requests_action_check,
  add constraint bez_support_requests_action_check check (action in ('check','repair','update','connection-http','connection-socks','connection-smart-dns','connection-vpn','profile-smart','profile-full','auto-speed','auto-ping','auto-balanced'));

-- Upgrade existing installations.

alter table happ_hwids add column if not exists last_seen_at timestamptz not null default now();

alter table happ_hwids add column if not exists device_model text;

alter table happ_hwids add column if not exists os_version text;

alter table happ_hwids add column if not exists app_version text;

alter table accounts add column if not exists routing_enabled boolean not null default false;

-- Private presentation data; never part of the account API or route catalog.
alter table accounts add column if not exists subscription_gift jsonb;

alter table accounts add column if not exists endpoint_scope text not null default 'all' check (endpoint_scope in ('all', 'working'));

create table if not exists bez_invites (
  code_hash text primary key check (code_hash ~ '^[a-f0-9]{64}$'),
  account_id bigint not null references accounts(id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  used_at timestamptz,
  device_hash text,
  settings jsonb
);
alter table bez_invites add column if not exists settings jsonb;
create index if not exists bez_invites_account_idx on bez_invites(account_id, created_at desc);

-- Site rules that a person shares with those who follow their ID.
create table if not exists shared_policies (
  account_id bigint primary key references accounts(id) on delete cascade,
  id text not null unique check (id ~ '^[0-9A-HJKMNP-TV-Z]{12}$'),
  name text,
  policy jsonb,
  revision bigint not null default 0,
  updated_at timestamptz not null default now()
);
