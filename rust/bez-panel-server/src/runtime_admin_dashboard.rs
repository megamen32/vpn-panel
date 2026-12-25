//! Opt-in admin dashboard; canonical admin reader, same GeoAuto provider and read-only router cache.
use crate::{
    admin_users_http::{session_cookie, AdminUsersService},
    admin_users_sqlx::SqlxAdminUsers,
    presentation::{admin_dashboard_html, login_page, LoginKind},
    runtime_geo_auto_status::GeoAutoProvider,
    service_catalog_plan_http::{read_owned_json, read_startup_manifest},
    session_admission::Role,
};
use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::Response,
    routing::get,
    Router,
};
use serde_json::{json, Value};
use std::{
    io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
#[derive(Clone)]
struct DashboardState {
    admin: SqlxAdminUsers,
    geo: GeoAutoProvider,
    cache: PathBuf,
    products: Vec<String>,
    base: String,
}
fn invalid() -> io::Error {
    io::Error::other("invalid native admin dashboard authority")
}
fn cache_manifest(path: &Path) -> io::Result<PathBuf> {
    if !path.is_absolute() {
        return Err(invalid());
    }
    let v = read_startup_manifest(path).map_err(|_| invalid())?;
    if v.as_object().map(|o| o.len()) != Some(2) || v["schemaVersion"] != 1 {
        return Err(invalid());
    }
    let cache = PathBuf::from(v["desyncCacheFile"].as_str().ok_or_else(invalid)?);
    let parent = cache.parent().ok_or_else(invalid)?;
    if !cache.is_absolute()
        || cache.file_name().and_then(|s| s.to_str()).is_none()
        || parent.canonicalize().map_err(|_| invalid())? != parent
    {
        return Err(invalid());
    }
    if cache.exists() && cache.canonicalize().map_err(|_| invalid())? != cache {
        return Err(invalid());
    }
    Ok(cache)
}
fn cache_projection(v: Value) -> Value {
    if !v.is_object() {
        return Value::Null;
    }
    let domains = v["scopeConfig"]["domains"]
        .as_array()
        .map(Vec::len)
        .unwrap_or(0);
    // No router addresses, domain strings, raw process config or authentication material are returned.
    let checked = v["checkedAt"]
        .as_str()
        .filter(|x| !x.is_empty())
        .map(|x| x.chars().take(16).collect::<String>());
    json!({"serviceRunning":v["serviceRunning"]==true,"scopeConfig":{"domains":vec![();domains]},"checkedAt":checked})
}
fn read_cache(path: &Path) -> Value {
    read_owned_json(path, 1024 * 1024)
        .map(cache_projection)
        .unwrap_or(Value::Null)
}
pub fn mount(
    base: Router,
    admin: SqlxAdminUsers,
    geo: GeoAutoProvider,
    manifest: &Path,
    account: &Path,
    origin: &str,
) -> io::Result<Router> {
    let cache = cache_manifest(manifest)?;
    let settings = crate::runtime_account::load_manifest(account, origin)?.detail_settings();
    let state = DashboardState {
        admin,
        geo,
        cache,
        products: settings.built_in_order,
        base: settings.base_url,
    };
    Ok(base.merge(
        Router::new()
            .route("/admin", get(dashboard))
            .with_state(state),
    ))
}
fn html(body: String) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(body))
        .expect("static response")
}
fn unavailable() -> Response {
    Response::builder()
        .status(StatusCode::INTERNAL_SERVER_ERROR)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(r#"{"error":"Internal Server Error"}"#))
        .expect("static response")
}
async fn dashboard(State(state): State<DashboardState>, headers: HeaderMap) -> Response {
    let principal = match session_cookie(&headers) {
        None => None,
        Some(cookie) => match state.admin.eligible_session(&cookie).await {
            Ok(v) => v,
            Err(()) => return unavailable(),
        },
    };
    if !principal.is_some_and(|p| p.role == Role::Admin) {
        return html(login_page(LoginKind::Admin, None));
    }
    // Legacy fetch order; provider not contacted for denied sessions.
    let geo = state.geo.read_display().await;
    let mut rows = match state.admin.dashboard_rows().await {
        Ok(v) => v,
        Err(()) => return unavailable(),
    };
    rows["baseUrl"] = json!(state.base);
    rows["geoAuto"] = geo;
    rows["desync"] = match tokio::task::spawn_blocking(move || read_cache(&state.cache)).await {
        Ok(v) => v,
        Err(_) => Value::Null,
    };
    let now = match SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|t| i64::try_from(t.as_millis()).ok())
    {
        Some(v) => v,
        None => return unavailable(),
    };
    let Some(users) = rows["users"].as_array() else {
        return unavailable();
    };
    let mut nonces = Vec::new();
    for u in users {
        if u["token"].as_str().is_some_and(|t| !t.is_empty()) {
            let mut nonce = [0u8; 16];
            if getrandom::getrandom(&mut nonce).is_err() {
                return unavailable();
            }
            nonces.push(nonce)
        }
    }
    match admin_dashboard_html(&rows, &state.products, now, &nonces) {
        Some(body) => html(body),
        None => unavailable(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cache_redacted_only() {
        let v = cache_projection(
            json!({"serviceRunning":true,"scopeConfig":{"domains":["private.example","secret.example"]},"checkedAt":"2026-01-02T03:04:05Z","sshKey":"NEVER"}),
        );
        assert_eq!(
            v,
            json!({"serviceRunning":true,"scopeConfig":{"domains":[null,null]},"checkedAt":"2026-01-02T03:04"})
        );
        assert_eq!(cache_projection(json!(null)), Value::Null);
    }
}
