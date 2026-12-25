//! Local Happ settings writer with explicit, independently scoped SQL role.
//! No provider code, credential, token, external transport or grant.
use crate::{
    admin_users_http::{admit_admin, AdminUsersService},
    admin_write_request::{form_encoding, parse_form, public_origin, same_origin},
    happ_admin_settings::{plan_settings, BoundSettings, SettingsError},
};
use axum::{
    body::{to_bytes, Body},
    extract::{Path, Request, State},
    http::{header, StatusCode},
    response::Response,
    routing::post,
    Router,
};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use std::io;

// Only two exact application tables/columns may be read, and just the
// settings+revision columns of one table updated. No role grants are added.
const SCOPE: &str = r#"
select exists(select 1 from pg_catalog.pg_roles where rolname=current_user
 and not rolsuper and not rolcreaterole and not rolcreatedb and not rolbypassrls and not rolreplication)
and not exists(select 1 from pg_catalog.pg_auth_members where member=(select oid from pg_catalog.pg_roles where rolname=current_user))
and has_schema_privilege('public','USAGE') and not exists(select 1 from pg_catalog.pg_namespace n where left(n.nspname,3)<>'pg_' and n.nspname<>'information_schema' and has_schema_privilege(n.oid,'CREATE'))
and has_column_privilege('public.accounts','id','SELECT')
and has_column_privilege('public.accounts','role','SELECT')
and has_column_privilege('public.happ_installs','account_id','SELECT')
and has_column_privilege('public.happ_installs','happ_settings','UPDATE')
and has_column_privilege('public.happ_installs','updated_at','UPDATE')
and has_column_privilege('public.happ_installs','happ_settings','SELECT')
and has_column_privilege('public.happ_installs','updated_at','SELECT')
and not exists(
 select 1 from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid=c.relnamespace
 join pg_catalog.pg_attribute a on a.attrelid=c.oid and a.attnum>0 and not a.attisdropped
 where c.relkind in ('r','p','v','m','f') and left(n.nspname,3)<>'pg_' and n.nspname<>'information_schema'
 and (
  has_column_privilege(c.oid,a.attnum,'INSERT')
  or (has_column_privilege(c.oid,a.attnum,'SELECT') and not(n.nspname='public' and (
      (c.relname='accounts' and a.attname in ('id','role')) or
      (c.relname='happ_installs' and a.attname in ('account_id','happ_settings','updated_at')))))
  or (has_column_privilege(c.oid,a.attnum,'UPDATE') and not(n.nspname='public' and c.relname='happ_installs' and a.attname in ('happ_settings','updated_at')))
 ))
and not exists(
 select 1 from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid=c.relnamespace
 where c.relkind in ('r','p','v','m','f') and left(n.nspname,3)<>'pg_' and n.nspname<>'information_schema'
 and has_table_privilege(c.oid,'DELETE,TRUNCATE,TRIGGER'))
"#;
const READ: &str = r#"
select hi.account_id::text as account_id,hi.happ_settings::text as settings,hi.updated_at::text as revision
from public.happ_installs hi join public.accounts a on a.id=hi.account_id and a.role='user'
where hi.account_id=($1::text)::bigint
"#;
const WRITE: &str = r#"
update public.happ_installs hi set happ_settings=($4::text)::jsonb,updated_at=now()
where hi.account_id=($1::text)::bigint and hi.updated_at=($2::text)::timestamptz and hi.happ_settings=($3::text)::jsonb
and exists(select 1 from public.accounts a where a.id=hi.account_id and a.role='user')
returning hi.account_id::text
"#;

#[derive(Clone)]
struct SettingsState<A> {
    admin: A,
    pool: PgPool,
    origin: String,
}
pub async fn mount_explicit<A: AdminUsersService>(
    base: Router,
    admin: A,
    writer: PgPool,
    public_base: &str,
) -> io::Result<Router> {
    if !sqlx::query_scalar::<_, bool>(SCOPE)
        .fetch_one(&writer)
        .await
        .unwrap_or(false)
    {
        return Err(io::Error::other(
            "native Happ settings requires an independent minimal settings writer role",
        ));
    }
    let origin = public_origin(public_base)
        .ok_or_else(|| io::Error::other("invalid Happ settings origin"))?;
    Ok(base.merge(
        Router::new()
            .route("/api/admin/users/:id/happ/settings", post(update::<A>))
            .with_state(SettingsState {
                admin,
                pool: writer,
                origin,
            }),
    ))
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WriteResult {
    Changed,
    NotFound,
    Stale,
    Invalid,
    Unavailable,
    Uncertain,
}
async fn apply(pool: &PgPool, target: &str, body: &Value) -> WriteResult {
    let Ok(mut tx) = pool.begin().await else {
        return WriteResult::Unavailable;
    };
    let row = match sqlx::query(READ)
        .bind(target)
        .fetch_optional(&mut *tx)
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return WriteResult::NotFound,
        Err(_) => return WriteResult::Unavailable,
    };
    let Ok(id) = row.try_get::<String, _>("account_id") else {
        return WriteResult::Unavailable;
    };
    let Ok(revision) = row.try_get::<String, _>("revision") else {
        return WriteResult::Unavailable;
    };
    let Ok(raw) = row.try_get::<String, _>("settings") else {
        return WriteResult::Unavailable;
    };
    let Ok(old) = serde_json::from_str::<Value>(&raw) else {
        return WriteResult::Unavailable;
    };
    let plan = match plan_settings(
        target,
        BoundSettings {
            account_id: &id,
            updated_at: &revision,
            settings: &old,
        },
        body,
    ) {
        Ok(plan) => plan,
        Err(SettingsError::InvalidBody | SettingsError::InvalidKey) => return WriteResult::Invalid,
        Err(_) => return WriteResult::Unavailable,
    };
    let Ok(next) = serde_json::to_string(&plan.next) else {
        return WriteResult::Unavailable;
    };
    let changed = match sqlx::query_scalar::<_, String>(WRITE)
        .bind(plan.target_id)
        .bind(plan.observed_updated_at)
        .bind(raw)
        .bind(next)
        .fetch_optional(&mut *tx)
        .await
    {
        Ok(Some(value)) if value == target => true,
        Ok(None) => false,
        _ => return WriteResult::Unavailable,
    };
    if !changed {
        return WriteResult::Stale;
    }
    match tx.commit().await {
        Ok(()) => WriteResult::Changed,
        Err(_) => WriteResult::Uncertain,
    }
}
fn error(status: StatusCode, message: &str) -> Response {
    Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(json!({"error":message}).to_string()))
        .expect("fixed response")
}
async fn update<A: AdminUsersService>(
    State(state): State<SettingsState<A>>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    if let Err(denial) = admit_admin(&state.admin, request.headers()).await {
        return denial;
    }
    if !same_origin(request.headers(), &state.origin) {
        return error(StatusCode::FORBIDDEN, "invalid request origin");
    }
    let Some(id) = id
        .trim_matches(|c: char| c.is_ascii_whitespace())
        .parse::<i64>()
        .ok()
        .filter(|v| *v > 0)
        .map(|v| v.to_string())
    else {
        return error(StatusCode::BAD_REQUEST, "invalid account id");
    };
    let Some(encoding) = form_encoding(request.headers()) else {
        return error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "Unsupported Media Type");
    };
    let Ok(bytes) = to_bytes(request.into_body(), 1024 * 1024).await else {
        return error(StatusCode::PAYLOAD_TOO_LARGE, "Request body is unavailable");
    };
    let Some(body) = parse_form(&bytes, encoding) else {
        return error(StatusCode::BAD_REQUEST, "invalid Happ settings");
    };
    // Reject invalid prototype key before a database lookup, even for an
    // absent target. No provider operation exists in this module.
    if body.get("happ___proto__").is_some() {
        return error(StatusCode::BAD_REQUEST, "invalid Happ settings");
    }
    match apply(&state.pool, &id, &body).await {
        WriteResult::Changed => Response::builder()
            .status(StatusCode::FOUND)
            .header(header::LOCATION, format!("/admin/users/{id}"))
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::empty())
            .expect("fixed redirect"),
        WriteResult::NotFound => error(StatusCode::NOT_FOUND, "no happ install"),
        WriteResult::Stale => error(
            StatusCode::CONFLICT,
            "Happ settings changed; refresh before retry",
        ),
        WriteResult::Invalid => error(StatusCode::BAD_REQUEST, "invalid Happ settings"),
        WriteResult::Unavailable => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Happ settings unavailable",
        ),
        WriteResult::Uncertain => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Happ settings commit outcome unknown; refresh before retry",
        ),
    }
}
