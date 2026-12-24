/**
 * Every change of accounts.endpoint_scope, whoever makes it (this panel, the
 * Rust panel, psql or a script), leaves one row per statement: when, which
 * database role and application, from which address, how many accounts and
 * which. On 23 Dec 2026 one statement reset every user to "all" outside the
 * site and nothing recorded who did it.
 *
 * An application may name the acting admin for the current transaction with
 * set_config('bez.scope_actor', ..., true); see withScopeActor.
 */
export const ENDPOINT_SCOPE_AUDIT_SQL = `
create table if not exists endpoint_scope_events (
  id bigserial primary key,
  changed_at timestamptz not null default now(),
  db_user text not null,
  application text not null,
  client_addr text,
  backend_pid int not null,
  actor text,
  accounts int not null,
  account_ids bigint[] not null,
  from_scopes text[] not null,
  to_scopes text[] not null
);
create index if not exists endpoint_scope_events_changed_idx on endpoint_scope_events(changed_at desc);
create or replace function bez_log_endpoint_scope_change() returns trigger
language plpgsql as $bez_audit$
declare
  changed int;
  ids bigint[];
  froms text[];
  tos text[];
begin
  select count(*), array_agg(n.id order by n.id), array_agg(distinct o.endpoint_scope), array_agg(distinct n.endpoint_scope)
    into changed, ids, froms, tos
    from bez_scope_new n join bez_scope_old o on o.id = n.id
   where o.endpoint_scope is distinct from n.endpoint_scope;
  if changed > 0 then
    insert into endpoint_scope_events(db_user, application, client_addr, backend_pid, actor, accounts, account_ids, from_scopes, to_scopes)
    values (session_user, coalesce(nullif(current_setting('application_name', true), ''), 'unknown'),
            inet_client_addr()::text, pg_backend_pid(), nullif(current_setting('bez.scope_actor', true), ''),
            changed, ids, froms, tos);
  end if;
  return null;
end
$bez_audit$;
drop trigger if exists accounts_endpoint_scope_audit on accounts;
create trigger accounts_endpoint_scope_audit
  after update on accounts
  referencing old table as bez_scope_old new table as bez_scope_new
  for each statement execute function bez_log_endpoint_scope_change();
`;

type Queryable = { query: (text: string, values?: unknown[]) => Promise<unknown> };

/** Name the admin behind the scope change in this transaction's audit row. */
export async function withScopeActor(client: Queryable, actor: string | undefined): Promise<void> {
  if (!actor) return;
  await client.query("select set_config('bez.scope_actor', $1, true)", [actor.slice(0, 200)]);
}

/** A short, non-secret description of who asked: admin login, address and client. */
export function scopeActor(login: string, ip: string, userAgent: string | undefined): string {
  return `admin:${login} ip:${ip} ua:${(userAgent ?? "-").slice(0, 80)}`;
}
