//! Explicit mounted admin detail. No implicit role, provider or snapshot authority.
use crate::{
    account_composed_source::ApprovedAccountSettings,
    admin_detail_snapshot::load_detail,
    admin_user_detail_display::DetailClock,
    admin_users_http::{admit_admin, AdminUsersService},
    service_catalog_plan_http::read_startup_manifest,
};
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use sqlx::PgPool;
use std::{cmp::Ordering, io, path::Path as FsPath, sync::Arc};
const ALLOWED: &[(&str, &[&str])] = &[
    (
        "accounts",
        &[
            "id",
            "role",
            "login",
            "display_name",
            "enabled",
            "routing_enabled",
            "endpoint_scope",
        ],
    ),
    ("vpn_clients", &["id", "account_id", "xray_uuid", "enabled"]),
    (
        "subscription_tokens",
        &["client_id", "token", "enabled", "created_at"],
    ),
    ("client_profiles", &["client_id", "endpoint_id"]),
    (
        "endpoints",
        &[
            "id",
            "label",
            "kind",
            "enabled",
            "sort_order",
            "address",
            "port",
            "profile_id",
            "config",
        ],
    ),
    (
        "endpoint_health",
        &[
            "endpoint_id",
            "latency_ms",
            "pass_count",
            "fail_count",
            "sites",
            "checked_at",
        ],
    ),
    (
        "vpn_test_events",
        &[
            "endpoint_id",
            "event_type",
            "event_timestamp",
            "stage",
            "payload",
        ],
    ),
    (
        "happ_installs",
        &[
            "account_id",
            "install_code",
            "status",
            "install_limit",
            "happ_settings",
        ],
    ),
    (
        "happ_hwids",
        &[
            "account_id",
            "id",
            "hwid",
            "device_name",
            "device_model",
            "os_version",
            "app_version",
            "last_seen_at",
        ],
    ),
    ("smart_dns_clients", &["account_id", "client_id", "enabled"]),
    (
        "bez_endpoint_reports",
        &[
            "account_id",
            "installation",
            "checked_at",
            "strategy",
            "samples",
        ],
    ),
    (
        "bez_device_status",
        &["account_id", "installation", "state", "last_seen"],
    ),
    (
        "bez_support_devices",
        &[
            "account_id",
            "device_id",
            "installation",
            "device_state",
            "last_seen",
            "consent_until",
            "lease_until",
        ],
    ),
    (
        "bez_support_requests",
        &[
            "account_id",
            "device_id",
            "action",
            "result",
            "claimed_at",
            "expires_at",
            "created_at",
        ],
    ),
];
fn scope_sql() -> String {
    let pairs = ALLOWED
        .iter()
        .flat_map(|(table, columns)| {
            columns
                .iter()
                .map(move |col| format!("('{table}','{col}')"))
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"with allowed(tbl,col) as (values {pairs})
select exists(select 1 from pg_catalog.pg_roles where rolname=current_user
 and not rolsuper and not rolcreaterole and not rolcreatedb and not rolbypassrls and not rolreplication)
and not exists(select 1 from pg_catalog.pg_auth_members where member=(select oid from pg_catalog.pg_roles where rolname=current_user))
and has_schema_privilege('public','USAGE') and not exists(select 1 from pg_catalog.pg_namespace n where left(n.nspname,3)<>'pg_' and n.nspname<>'information_schema' and has_schema_privilege(n.oid,'CREATE'))
and not exists(select 1 from allowed a where not has_column_privilege('public.'||a.tbl,a.col,'SELECT'))
and not exists(
 select 1 from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid=c.relnamespace
 join pg_catalog.pg_attribute a on a.attrelid=c.oid and a.attnum>0 and not a.attisdropped
 where c.relkind in ('r','p','v','m','f') and left(n.nspname,3)<>'pg_' and n.nspname<>'information_schema'
 and (has_column_privilege(c.oid,a.attnum,'INSERT,UPDATE')
  or (has_column_privilege(c.oid,a.attnum,'SELECT') and not(n.nspname='public' and exists(select 1 from allowed x where x.tbl=c.relname and x.col=a.attname)))))
and not exists(
 select 1 from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid=c.relnamespace
 where c.relkind in ('r','p','v','m','f') and left(n.nspname,3)<>'pg_' and n.nspname<>'information_schema'
 and has_table_privilege(c.oid,'DELETE,TRUNCATE,TRIGGER'))"#
    )
}
pub struct DetailManifest {
    pub read_pg_env: String,
    provider_code: String,
}
pub fn load_manifest(path: &FsPath) -> io::Result<DetailManifest> {
    let invalid = || io::Error::other("invalid admin detail manifest");
    let v = read_startup_manifest(path).map_err(|_| invalid())?;
    if v.as_object().map(|o| o.len()) != Some(3) || v["schemaVersion"].as_u64() != Some(1) {
        return Err(invalid());
    }
    let name = v["readPgEnv"]
        .as_str()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        })
        .ok_or_else(invalid)?;
    let code = v["providerCode"]
        .as_str()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        })
        .ok_or_else(invalid)?;
    Ok(DetailManifest {
        read_pg_env: name.into(),
        provider_code: code.into(),
    })
}
struct DetailConfig {
    settings: ApprovedAccountSettings<fn(&str, &str) -> Ordering>,
    provider_code: String,
}
#[derive(Clone)]
struct DetailState<A> {
    admin: A,
    pool: PgPool,
    config: Arc<DetailConfig>,
}
pub async fn mount_explicit<A: AdminUsersService>(
    base: Router,
    admin: A,
    reader: PgPool,
    settings: ApprovedAccountSettings<fn(&str, &str) -> Ordering>,
    detail: DetailManifest,
) -> io::Result<Router> {
    if !sqlx::query_scalar::<_, bool>(&scope_sql())
        .fetch_one(&reader)
        .await
        .unwrap_or(false)
    {
        return Err(io::Error::other(
            "native admin detail requires an independent exact read-only database role",
        ));
    }
    let config = Arc::new(DetailConfig {
        settings,
        provider_code: detail.provider_code,
    });
    Ok(base.merge(
        Router::new()
            .route("/admin/users/:id", get(show::<A>))
            .with_state(DetailState {
                admin,
                pool: reader,
                config,
            }),
    ))
}
fn response(status: StatusCode, body: impl IntoResponse) -> Response {
    let mut response = (status, body).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("private, no-store"),
    );
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    response
}
fn unavailable() -> Response {
    response(
        StatusCode::INTERNAL_SERVER_ERROR,
        (
            [(header::CONTENT_TYPE, "application/json")],
            r#"{"error":"admin detail unavailable"}"#,
        ),
    )
}
async fn show<A: AdminUsersService>(
    State(state): State<DetailState<A>>,
    headers: HeaderMap,
    Path(target): Path<String>,
) -> Response {
    if let Err(denial) = admit_admin(&state.admin, &headers).await {
        return denial;
    }
    let snapshot = match load_detail(&state.pool, &target).await {
        Ok(Some(v)) => v,
        Ok(None) => return response(StatusCode::NOT_FOUND, "not found"),
        Err(_) => return unavailable(),
    };
    let mut nonce = [0u8; 48];
    if getrandom::getrandom(&mut nonce).is_err() {
        return unavailable();
    }
    let Ok(now) = u64::try_from(snapshot.now_ms().div_euclid(1000)) else {
        return unavailable();
    };
    let clock = DetailClock {
        now,
        legacy_mac_nonce: nonce[0..16].try_into().unwrap(),
        desktop_mac_nonce: nonce[16..32].try_into().unwrap(),
        desktop_win_nonce: nonce[32..48].try_into().unwrap(),
    };
    match snapshot.render(&state.config.settings, &state.config.provider_code, &clock) {
        Some(html) => response(StatusCode::OK, axum::response::Html(html)),
        None => unavailable(),
    }
}
