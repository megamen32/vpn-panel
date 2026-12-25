//! Candidate HTTP port for the existing read-only admin user and endpoint-health listings.
use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::Response,
    routing::get,
    Router,
};
use serde_json::{json, Value};
use std::borrow::Cow;
use std::future::Future;

use crate::session_admission::{require_role, Admission, Role, SessionPrincipal, COOKIE_NAME};

/// The composition root supplies a trusted eligible-session store, not a role from request data.
pub trait AdminUsersService: Clone + Send + Sync + 'static {
    fn eligible_session(
        &self,
        cookie: &str,
    ) -> impl Future<Output = Result<Option<SessionPrincipal>, ()>> + Send;
    fn list_users(&self) -> impl Future<Output = Result<Vec<Value>, ()>> + Send;
}

pub trait AdminHealthService: AdminUsersService {
    fn endpoint_health(&self) -> impl Future<Output = Result<Vec<Value>, ()>> + Send;
}

pub fn mount_admin_reads<S: AdminHealthService>(base: Router, service: S) -> Router {
    mount_admin_users(base, service.clone()).merge(
        Router::new()
            .route("/api/admin/endpoint-health", get(health::<S>))
            .with_state(service),
    )
}

/// Deliberately explicit: the default public router does not gain access to this API.
pub fn mount_admin_users<S: AdminUsersService>(base: Router, service: S) -> Router {
    base.merge(
        Router::new()
            .route("/api/admin/users", get(users::<S>))
            .with_state(service),
    )
}

fn decode_cookie(value: &str) -> Cow<'_, str> {
    if !value.contains('%') {
        return Cow::Borrowed(value);
    }
    fn decode(value: &str) -> Option<String> {
        let mut input = value.bytes();
        let mut decoded = Vec::with_capacity(value.len());
        while let Some(byte) = input.next() {
            if byte == b'%' {
                let high = char::from(input.next()?).to_digit(16)? as u8;
                let low = char::from(input.next()?).to_digit(16)? as u8;
                decoded.push(high * 16 + low);
            } else {
                decoded.push(byte);
            }
        }
        String::from_utf8(decoded).ok()
    }
    decode(value).map_or(Cow::Borrowed(value), Cow::Owned)
}

pub(crate) fn session_cookie(headers: &HeaderMap) -> Option<Cow<'_, str>> {
    let ows = |character| character == ' ' || character == '\t';
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|header| header.to_str().ok())
        .flat_map(|header| header.split(';'))
        .filter_map(|pair| pair.split_once('='))
        .find(|(name, _)| name.trim_matches(ows) == COOKIE_NAME)
        .map(|(_, value)| decode_cookie(value.trim_matches(ows)))
        .filter(|value| !value.is_empty())
}

fn json_response(status: StatusCode, payload: &Value) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(payload.to_string()))
        .expect("static response metadata")
}

fn unavailable() -> Response {
    json_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        &json!({"statusCode": 500, "error": "Internal Server Error", "message": "Internal Server Error"}),
    )
}

pub(crate) async fn admit_admin<S: AdminUsersService>(
    service: &S,
    headers: &HeaderMap,
) -> Result<(), Response> {
    admit_admin_principal(service,headers).await.map(|_|())
}

pub(crate) async fn admit_admin_principal<S:AdminUsersService>(
    service:&S,headers:&HeaderMap,
)->Result<SessionPrincipal,Response>{
    let principal=match session_cookie(headers){
        Some(cookie)=>service.eligible_session(&cookie).await.map_err(|_|unavailable())?,
        None=>None,
    };
    admission_response(principal.as_ref().map(|value|value.role),headers)?;
    principal.ok_or_else(unavailable)
}

fn admission_response(role: Option<Role>, headers: &HeaderMap) -> Result<(), Response> {
    let accept = headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>()
        .join(", ");
    match require_role(role, Role::Admin, Some(&accept)) {
        Admission::Allow => Ok(()),
        Admission::Reject {
            status,
            location,
            content_type,
            body,
        } => {
            let response = Response::builder().status(status);
            let response = match location {
                Some(location) => response.header(header::LOCATION, location),
                None => response,
            };
            let response = match content_type {
                Some(content_type) => response.header(header::CONTENT_TYPE, content_type),
                None => response,
            };
            Err(response
                .body(Body::from(body))
                .expect("static response metadata"))
        }
    }
}

async fn users<S: AdminUsersService>(State(service): State<S>, headers: HeaderMap) -> Response {
    if let Err(response) = admit_admin(&service, &headers).await {
        return response;
    }
    match service.list_users().await {
        Ok(rows) => json_response(StatusCode::OK, &json!({"users": rows})),
        Err(()) => unavailable(),
    }
}

async fn health<S: AdminHealthService>(State(service): State<S>, headers: HeaderMap) -> Response {
    if let Err(response) = admit_admin(&service, &headers).await {
        return response;
    }
    match service.endpoint_health().await {
        Ok(rows) => json_response(StatusCode::OK, &json!({"health": rows})),
        Err(()) => unavailable(),
    }
}

#[cfg(feature = "subscription-pg-sqlx")]
mod overview {
    use super::*;
    use axum::extract::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::admin_user_context_sqlx::{
        AdminAssignedEndpoint, AdminContextScope, AdminUserContext, AdminUserContextOutcome,
        SqlxAdminUserContext,
    };
    use crate::presentation::{
        admin_user_readonly_html, AdminUserEndpoint, AdminUserEndpointScope,
        AdminUserEndpointState, AdminUserHapp, AdminUserReadOnlyView, AdminUserSmartDns,
    };

    pub fn mount_admin_user_overview(base: Router, context: SqlxAdminUserContext) -> Router {
        base.merge(
            Router::new()
                .route("/candidate/admin/users/:id/overview", get(user_overview))
                .with_state(context),
        )
    }

    fn endpoint_state(endpoint: &AdminAssignedEndpoint, now_ms: i64) -> AdminUserEndpointState {
        use AdminUserEndpointState::{Disabled, Failed, NoResult, Ready};

        if !endpoint.enabled {
            return Disabled;
        }
        let Some(facts) = &endpoint.health else {
            return NoResult;
        };
        let Some(age_ms) = facts
            .checked_at_ms
            .and_then(|checked| now_ms.checked_sub(checked))
        else {
            return NoResult;
        };
        if !(0..=75 * 60 * 1000).contains(&age_ms) {
            return NoResult;
        }
        let passed = i64::from(facts.passed);
        let total = passed + i64::from(facts.failed);
        if total >= 3 && passed >= 2 && 10 * passed >= 7 * total {
            Ready
        } else {
            Failed
        }
    }

    fn render(context: &AdminUserContext, now_ms: i64) -> Option<String> {
        let assigned_endpoints = context
            .assigned_endpoints
            .iter()
            .map(|endpoint| AdminUserEndpoint {
                label: &endpoint.label,
                kind: &endpoint.kind,
                state: endpoint_state(endpoint, now_ms),
            })
            .collect::<Vec<_>>();
        let happ = match &context.happ {
            None => AdminUserHapp::NotLinked,
            Some(link) => AdminUserHapp::Linked {
                active: link.status == 10,
                registered: link.registered,
                limit: u32::try_from(link.limit).ok()?,
            },
        };
        Some(admin_user_readonly_html(AdminUserReadOnlyView {
            display_name: &context.display_name,
            login: &context.login,
            account_enabled: context.account_enabled,
            client_enabled: context.client_enabled,
            scope: match context.scope {
                AdminContextScope::All => AdminUserEndpointScope::All,
                AdminContextScope::Working => AdminUserEndpointScope::Working,
            },
            smart_dns: match context.smart_dns_enabled {
                None => AdminUserSmartDns::Absent,
                Some(true) => AdminUserSmartDns::Enabled,
                Some(false) => AdminUserSmartDns::Disabled,
            },
            happ_routing_enabled: context.happ_routing_enabled,
            happ,
            devices: None,
            assigned_endpoints: &assigned_endpoints,
        }))
    }

    async fn user_overview(
        State(context): State<SqlxAdminUserContext>,
        Path(target): Path<String>,
        headers: HeaderMap,
    ) -> Response {
        let cookie = session_cookie(&headers);
        let mut response = match context.load(cookie.as_deref(), &target).await {
            Err(_) => unavailable(),
            Ok(AdminUserContextOutcome::Forbidden) => admission_response(None, &headers)
                .err()
                .expect("missing admin principal is denied"),
            Ok(AdminUserContextOutcome::NotFound) => Response::builder()
                .status(StatusCode::NOT_FOUND)
                .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(Body::from("not found"))
                .expect("static response metadata"),
            Ok(AdminUserContextOutcome::Available(context)) => {
                let html = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .ok()
                    .and_then(|now| i64::try_from(now.as_millis()).ok())
                    .and_then(|now_ms| render(&context, now_ms));
                match html {
                    None => unavailable(),
                    Some(html) => Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                        .body(Body::from(html))
                        .expect("static response metadata"),
                }
            }
        };
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
        response
    }
}

#[cfg(feature = "subscription-pg-sqlx")]
pub use overview::mount_admin_user_overview;
