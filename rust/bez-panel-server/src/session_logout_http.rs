//! Explicit HTTP adapter for the established session-revocation boundary.
use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::Response,
    routing::post,
    Router,
};
use serde_json::json;
use std::future::Future;

use crate::{admin_users_http::session_cookie, session_admission::{Logout, COOKIE_NAME}};

const CLEAR_COOKIE: &str =
    "vpn_panel_sid=; Max-Age=0; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; SameSite=Lax";

pub trait SessionLogoutService: Clone + Send + Sync + 'static {
    fn logout(&self, cookie: Option<&str>) -> impl Future<Output = Result<Logout, ()>> + Send;
}

#[cfg(feature = "subscription-pg-sqlx")]
impl SessionLogoutService for crate::session_sqlx::SqlxSessionStore {
    async fn logout(&self, cookie: Option<&str>) -> Result<Logout, ()> {
        crate::session_admission::end_session(self, cookie).await.map_err(|_| ())
    }
}

/// Opt-in composition for a caller with dedicated session-revocation authority.
pub fn mount_session_logout<S: SessionLogoutService>(base: Router, service: S) -> Router {
    base.merge(
        Router::new()
            .route("/api/logout", post(logout::<S>).fallback(not_found))
            .with_state(service),
    )
}

/// The startup candidate only admits browser form submissions and empty
/// requests. JSON and other payloads are not qualified for a native cutover.
fn is_browser_form(headers: &HeaderMap) -> Result<bool, ()> {
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(media) = types.next() else {
        return Ok(false);
    };
    if types.next().is_some() {
        return Err(());
    }
    let media = media.to_str().map_err(|_| ())?;
    if media.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("application/x-www-form-urlencoded") {
        Ok(true)
    } else {
        Err(())
    }
}

async fn logout<S: SessionLogoutService>(State(service): State<S>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let unsupported = || json_response(StatusCode::UNSUPPORTED_MEDIA_TYPE, json!({"error":"Unsupported Media Type"}));
    let Ok(form) = is_browser_form(&parts.headers) else { return unsupported(); };
    let body = match to_bytes(body, 1024 * 1024).await {
        Ok(bytes) => bytes,
        Err(_) => return json_response(StatusCode::PAYLOAD_TOO_LARGE, json!({"error":"Request body is unavailable"})),
    };
    if !form && !body.is_empty() {
        return unsupported();
    }
    let cookie = session_cookie(&parts.headers);
    match service.logout(cookie.as_deref()).await {
        Ok(Logout::ClearCookie { name: COOKIE_NAME, path: "/" }) => Response::builder()
            .status(StatusCode::FOUND)
            .header(header::LOCATION, "/login")
            .header(header::SET_COOKIE, CLEAR_COOKIE)
            .header(header::CONTENT_LENGTH, "0")
            .body(Body::empty())
            .expect("static logout response"),
        // Never leak session identifiers or underlying store diagnostics.
        _ => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({"error":"Internal Server Error"})),
    }
}

async fn not_found(method: Method) -> Response {
    json_response(StatusCode::NOT_FOUND, json!({
        "message": format!("Route {method}:/api/logout not found"),
        "error": "Not Found",
        "statusCode": 404,
    }))
}

fn json_response(status: StatusCode, body: serde_json::Value) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(body.to_string()))
        .expect("static logout content type")
}
