//! Explicit synthetic health ingestion HTTP, existing canonical bearer/session
//! admission and one atomic local transaction. No outbound network/tool calls.
use crate::{
    admin_users_http::{session_cookie, AdminUsersService},
    admin_write_request::{form_encoding, public_origin, same_origin, FormEncoding},
    api_key_admission::{check_bearer_key, AuthorizationHeader, TimingSafeKeyVerifier},
    endpoint_health_fixture::{HealthCommit, HealthFixtureOwner},
    endpoint_health_ingest::plan_health,
    session_admission::Role,
};
use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{header, StatusCode},
    response::Response,
    routing::post,
    Router,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{io, sync::Arc};
use subtle::ConstantTimeEq;
struct Verifier;
impl TimingSafeKeyVerifier for Verifier {
    fn verify_same_length(&self, presented: &[u8], configured: &[u8]) -> bool {
        bool::from(presented.ct_eq(configured))
    }
}
#[derive(Clone)]
struct HealthState<A> {
    admin: A,
    owner: Arc<HealthFixtureOwner>,
    key: Arc<String>,
    origin: String,
}
pub async fn mount<A: AdminUsersService>(
    base: Router,
    admin: A,
    writer: PgPool,
    public_base: &str,
) -> io::Result<Router> {
    let owner = Arc::new(HealthFixtureOwner::admit(writer).await?);
    let key = match std::env::var("VPN_PANEL_HEALTH_API_KEY") {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => String::new(),
        Err(_) => return Err(io::Error::other("invalid endpoint health API key")),
    };
    let origin = public_origin(public_base)
        .ok_or_else(|| io::Error::other("invalid health ingest origin"))?;
    Ok(base.merge(
        Router::new()
            .route("/api/admin/endpoint-health", post(ingest::<A>))
            .with_state(HealthState {
                admin,
                owner,
                key: Arc::new(key),
                origin,
            }),
    ))
}
fn reply(status: StatusCode, v: Value) -> Response {
    Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(v.to_string()))
        .expect("static response")
}
fn error(status: StatusCode, msg: &str) -> Response {
    reply(status, json!({"error":msg}))
}
async fn ingest<A: AdminUsersService>(
    State(s): State<HealthState<A>>,
    request: Request,
) -> Response {
    let principal = match session_cookie(request.headers()) {
        Some(cookie) => match s.admin.eligible_session(&cookie).await {
            Ok(v) => v,
            Err(_) => {
                return error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "health authorization unavailable",
                )
            }
        },
        None => None,
    };
    let bearer = request
        .headers()
        .get_all(header::AUTHORIZATION)
        .iter()
        .next()
        .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
        .map(AuthorizationHeader::Single)
        .unwrap_or(AuthorizationHeader::Missing);
    let has_key = check_bearer_key(bearer, &s.key, &Verifier);
    if !has_key {
        match principal.as_ref().map(|p| p.role) {
            None => return error(StatusCode::UNAUTHORIZED, "unauthorized"),
            Some(Role::Admin) => {
                if !same_origin(request.headers(), &s.origin) {
                    return error(StatusCode::FORBIDDEN, "forbidden");
                }
            }
            _ => return error(StatusCode::FORBIDDEN, "forbidden"),
        }
    }
    if form_encoding(request.headers()) != Some(FormEncoding::Json) {
        return error(StatusCode::BAD_REQUEST, "invalid endpoint health");
    }
    let Some(body) = to_bytes(request.into_body(), 1024 * 1024)
        .await
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
    else {
        return error(StatusCode::BAD_REQUEST, "invalid endpoint health");
    };
    let Ok(batch) = plan_health(&body) else {
        return error(StatusCode::BAD_REQUEST, "invalid endpoint health");
    };
    match s.owner.store(batch).await {
        HealthCommit::Committed(count) => reply(StatusCode::OK, json!({"ok":true,"updated":count})),
        HealthCommit::RolledBack => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "endpoint health batch rolled back",
        ),
        HealthCommit::Unconfirmed => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "endpoint health batch unconfirmed; verify state before retry",
        ),
    }
}
