//! Explicit native form login composition. It supplies neither a password
//! verifier nor a session token source, and is not mounted by default.
use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{header, HeaderValue, StatusCode},
    response::Response,
    routing::post,
    Router,
};
use serde_json::json;
use std::future::Future;
use url::form_urlencoded;

use crate::{
    presentation::{login_page, LoginKind},
    session_admission::{Role, SessionIssue, SESSION_COOKIE},
};

pub trait SessionLoginService: Clone + Send + Sync + 'static {
    fn issue(
        &self,
        role: Role,
        login: &str,
        password: &str,
    ) -> impl Future<Output = Result<SessionIssue, ()>> + Send;
}

pub fn mount_session_logins<S: SessionLoginService>(base: Router, service: S) -> Router {
    base.merge(
        Router::new()
            .route("/api/admin/login", post(admin::<S>).fallback(not_found))
            .route("/api/user/login", post(user::<S>).fallback(not_found))
            .with_state(service),
    )
}

// Keep submitted values out of Debug, errors and logs.
struct Credentials {
    login: String,
    password: String,
}

fn form_credentials(body: &[u8]) -> Option<Credentials> {
    let (mut login, mut password) = (None, None);
    for (name, value) in form_urlencoded::parse(body) {
        let slot = match name.as_ref() {
            "login" => &mut login,
            "password" => &mut password,
            _ => continue,
        };
        if slot.replace(value.into_owned()).is_some() {
            return None;
        }
    }
    Some(Credentials { login: login?, password: password? })
}

async fn admin<S: SessionLoginService>(State(service): State<S>, req: Request) -> Response {
    handle(&service, req, Role::Admin, LoginKind::Admin, "/admin").await
}

async fn user<S: SessionLoginService>(State(service): State<S>, req: Request) -> Response {
    handle(&service, req, Role::User, LoginKind::User, "/account").await
}

async fn handle<S: SessionLoginService>(
    service: &S,
    req: Request,
    role: Role,
    kind: LoginKind,
    expected_destination: &'static str,
) -> Response {
    let (parts, body) = req.into_parts();
    let mut media = parts.headers.get_all(header::CONTENT_TYPE).iter();
    let is_form = media.next().and_then(|value| value.to_str().ok()).is_some_and(|value| {
        value.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("application/x-www-form-urlencoded")
    });
    if !is_form || media.next().is_some() {
        return error_response(StatusCode::UNSUPPORTED_MEDIA_TYPE, "Unsupported Media Type");
    }
    let body = match to_bytes(body, 1024 * 1024).await {
        Ok(bytes) => bytes,
        Err(_) => return error_response(StatusCode::PAYLOAD_TOO_LARGE, "Request body is unavailable"),
    };
    let Some(credentials) = form_credentials(&body) else {
        return error_response(StatusCode::BAD_REQUEST, "Invalid form");
    };
    match service.issue(role, &credentials.login, &credentials.password).await {
        Ok(SessionIssue::Denied) => Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(header::CONTENT_TYPE, "text/html")
            .body(Body::from(login_page(kind, Some("bad credentials"))))
            .expect("static denial headers"),
        Ok(SessionIssue::Issued { session, cookie, destination })
            if cookie == SESSION_COOKIE && destination == expected_destination =>
        {
            let session_id = session.as_cookie_value();
            // The deployed issuer's 36 random bytes produce 48 unpadded
            // base64url characters; never serialize a nonconforming token.
            if session_id.len() != 48 || !session_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
                return unavailable();
            }
            let value = format!(
                "{}={}; Max-Age={}; Path={}; HttpOnly; Secure; SameSite=Strict",
                cookie.name, session_id, cookie.max_age_seconds, cookie.path
            );
            let Ok(mut cookie_header) = HeaderValue::from_str(&value) else { return unavailable(); };
            cookie_header.set_sensitive(true);
            Response::builder()
                .status(StatusCode::FOUND)
                .header(header::LOCATION, expected_destination)
                .header(header::SET_COOKIE, cookie_header)
                .header(header::CONTENT_LENGTH, "0")
                .body(Body::empty())
                .expect("static session HTTP metadata")
        }
        _ => unavailable(),
    }
}

async fn not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, "Not Found")
}

fn unavailable() -> Response {
    error_response(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
}

fn error_response(status: StatusCode, error: &'static str) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(json!({ "error": error }).to_string()))
        .expect("static error HTTP metadata")
}
