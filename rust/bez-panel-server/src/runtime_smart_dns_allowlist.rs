//! Explicit native SmartDNS allow-list routes. Existing Go owner remains sole writer.
use crate::{
    admin_users_http::{admit_admin, admit_admin_principal},
    admin_users_sqlx::SqlxAdminUsers,
    admin_write_request::{form_encoding, parse_form, public_origin, same_origin},
    geo_auto_moscow::{format_utc_minute, load_system_moscow, MoscowZone},
    geo_auto_status::Failure,
    presentation_smart_dns_allowlist::{allowlist_html, detected_ip, Input, Status},
    service_catalog_plan_http::read_startup_manifest,
    smart_dns_allowlist_contract::{
        confirm_mutation, parse_snapshot, plan_add, plan_remove, Command,
    },
    smart_dns_allowlist_transport::{AllowlistOwner, OWNER_BASE},
};
use axum::{
    body::{to_bytes, Body},
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderMap, StatusCode},
    response::Response,
    routing::{get, post},
    Router,
};
use serde_json::{json, Value};
use std::{
    io,
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

const PAGE: &str = "/admin/smart-dns/allowlist";
const MISSING: &str = "SMART_DNS_TOKEN is empty on the panel";
enum Zone {
    Utc,
    Moscow(MoscowZone),
}
impl Zone {
    fn format(&self, ms: i64) -> String {
        match self {
            Self::Utc => format_utc_minute(ms),
            Self::Moscow(z) => z.format_local_minute(ms),
        }
    }
}
#[derive(Clone)]
struct AllowState {
    admin: SqlxAdminUsers,
    owner: AllowlistOwner,
    zone: Arc<Zone>,
    origin: String,
    trust_overwrite_loopback: bool,
}
fn invalid() -> io::Error {
    io::Error::other("invalid SmartDNS allow-list authority")
}
pub fn mount(
    base: Router,
    admin: SqlxAdminUsers,
    manifest: &Path,
    public_base: &str,
) -> io::Result<Router> {
    if !manifest.is_absolute() {
        return Err(invalid());
    }
    let v = read_startup_manifest(manifest).map_err(|_| invalid())?;
    if v.as_object().map(|o| o.len()) != Some(4) || v["schemaVersion"] != 1 {
        return Err(invalid());
    }
    let writes = v["writeEnabled"].as_bool().ok_or_else(invalid)?;
    let trust_overwrite_loopback = match v["trustedIngress"].as_str() {
        Some("none") => false,
        Some("loopback-overwrite-v1") => true,
        _ => return Err(invalid()),
    };
    let zone = match v["timezone"].as_str() {
        Some("UTC") => Zone::Utc,
        Some("Europe/Moscow") => Zone::Moscow(load_system_moscow()?),
        _ => return Err(invalid()),
    };
    let state = AllowState {
        admin,
        owner: AllowlistOwner::from_environment()?,
        zone: Arc::new(zone),
        origin: public_origin(public_base).ok_or_else(invalid)?,
        trust_overwrite_loopback,
    };
    let routes = Router::new().route(PAGE, get(list));
    let routes = if writes {
        routes
            .route("/api/admin/smart-dns/allowlist/add", post(add))
            .route("/api/admin/smart-dns/allowlist/remove", post(remove))
    } else {
        routes
    };
    Ok(base.merge(routes.with_state(state)))
}
fn response(status: StatusCode, body: Body, content_type: &str) -> Response {
    Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, content_type)
        .body(body)
        .expect("static response")
}
fn json_error(status: StatusCode, msg: &str) -> Response {
    response(
        status,
        Body::from(json!({"error":msg}).to_string()),
        "application/json; charset=utf-8",
    )
}
fn redirect() -> Response {
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::LOCATION, PAGE)
        .body(Body::empty())
        .expect("static response")
}
fn now_ms() -> Option<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
}
fn verified_forwarded<'a>(h: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, ()> {
    let mut a = h.get_all(name).iter();
    let Some(v) = a.next() else { return Ok(None) };
    let v = v.to_str().map_err(|_| ())?;
    if a.next().is_some() || v.contains(',') {
        return Err(());
    }
    if !v.trim().is_empty()
        && crate::presentation_smart_dns_allowlist::normalize_display_ip(v)
            .parse::<std::net::IpAddr>()
            .is_err()
    {
        return Err(());
    }
    Ok(Some(v))
}
fn observed_ip(peer: SocketAddr, headers: &HeaderMap, trust: bool) -> String {
    let actual = peer.ip().to_string();
    if trust && peer.ip().is_loopback() {
        if let (Ok(xff), Ok(xri)) = (
            verified_forwarded(headers, "x-forwarded-for"),
            verified_forwarded(headers, "x-real-ip"),
        ) {
            return detected_ip(&actual, xff, xri, true);
        }
    }
    detected_ip(&actual, None, None, false)
}
fn owner_error(e: Failure) -> String {
    match e {
        Failure::Timeout => "smartdns unreachable: timed out".into(),
        Failure::Unreachable => "smartdns unreachable: connection unavailable".into(),
        Failure::Http(Some(status)) => format!("smartdns unreachable: HTTP {status}"),
        Failure::Http(None) => "smartdns unreachable: HTTP error".into(),
        Failure::InvalidResponse => "smartdns unreachable: invalid owner response".into(),
    }
}
async fn list(
    State(state): State<AllowState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = admit_admin(&state.admin, &headers).await {
        return r;
    }
    let detected = observed_ip(peer, &headers, state.trust_overwrite_loopback);
    let missing = format!("{MISSING} — fill it in /etc/vpn-panel/.env");
    let result = if state.owner.is_configured() {
        state
            .owner
            .request(Command::List)
            .await
            .map(|(_, v)| v)
            .and_then(|v| parse_snapshot(&v, 8192).map_err(|_| Failure::InvalidResponse))
    } else {
        Err(Failure::Unreachable)
    };
    let body = match result {
        Ok(s) => allowlist_html(
            Input {
                status: Status::None,
                detected_ip: &detected,
                entries: &s.allowed,
                ttl_ms: s.ttl_ms,
                server_now: s.now,
                owner_base: OWNER_BASE,
            },
            |ms| state.zone.format(ms),
        ),
        Err(e) => {
            let message = if !state.owner.is_configured() {
                missing
            } else {
                owner_error(e)
            };
            let Some(now) = now_ms() else {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error");
            };
            allowlist_html(
                Input {
                    status: Status::Error(&message),
                    detected_ip: &detected,
                    entries: &[],
                    ttl_ms: 0,
                    server_now: now,
                    owner_base: OWNER_BASE,
                },
                |ms| state.zone.format(ms),
            )
        }
    };
    response(StatusCode::OK, Body::from(body), "text/html; charset=utf-8")
}
async fn add(State(state): State<AllowState>, request: Request) -> Response {
    mutation(state, request, true).await
}
async fn remove(State(state): State<AllowState>, request: Request) -> Response {
    mutation(state, request, false).await
}
async fn mutation(state: AllowState, request: Request, add: bool) -> Response {
    let principal = match admit_admin_principal(&state.admin, request.headers()).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if !same_origin(request.headers(), &state.origin) {
        return json_error(StatusCode::FORBIDDEN, "forbidden");
    }
    if !state.owner.is_configured() {
        return json_error(StatusCode::SERVICE_UNAVAILABLE, MISSING);
    }
    let Some(encoding) = form_encoding(request.headers()) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid allow-list request");
    };
    let body: Value = match to_bytes(request.into_body(), 16 * 1024)
        .await
        .ok()
        .and_then(|v| parse_form(&v, encoding))
    {
        Some(v) => v,
        None => return json_error(StatusCode::BAD_REQUEST, "invalid allow-list request"),
    };
    let initial = if add {
        plan_add(&body, "")
    } else {
        plan_remove(&body)
    };
    let cmd = match initial {
        Ok(v) => v,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "invalid allow-list request"),
    };
    let cmd = if add && !body["source"].as_str().is_some_and(|s| !s.is_empty()) {
        let login = match state
            .admin
            .allowlist_admin_login(&principal.account_id)
            .await
        {
            Ok(Some(v)) => v,
            Ok(None) => return json_error(StatusCode::FORBIDDEN, "forbidden"),
            Err(()) => {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
            }
        };
        match plan_add(&body, &login) {
            Ok(v) => v,
            Err(_) => return json_error(StatusCode::BAD_REQUEST, "invalid allow-list request"),
        }
    } else {
        cmd
    };
    let result = state.owner.request(cmd).await;
    if result
        .as_ref()
        .is_ok_and(|(cmd, value)| confirm_mutation(cmd, value).is_ok())
    {
        return redirect();
    }
    // The owner may have applied the mutation before a lost/malformed response.
    // Never retry or claim success until the operator reconciles by GET.
    response(
        StatusCode::BAD_GATEWAY,
        Body::from(if add {
            "smartdns add failed: owner result unconfirmed"
        } else {
            "smartdns remove failed: owner result unconfirmed"
        }),
        "text/plain; charset=utf-8",
    )
}
