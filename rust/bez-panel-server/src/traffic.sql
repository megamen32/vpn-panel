create table if not exists bez_traffic_sources (
  source text primary key,
  generation text,
  baseline jsonb not null default '[]',
  first_success timestamptz,
  last_success timestamptz,
  failed boolean not null default true
);
create table if not exists bez_traffic_daily (
  account_id bigint not null references accounts(id) on delete cascade,
  source text not null,
  day date not null,
  up bigint not null,
  down bigint not null,
  primary key (account_id, source, day)
);
create table if not exists bez_traffic_gaps (
  source text not null,
  day date not null,
  primary key (source, day)
);
