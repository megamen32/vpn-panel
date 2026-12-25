#![cfg(feature = "subscription-pg-sqlx")]

use axum::{
    body::{to_bytes, Body},
    http::{header, HeaderMap, Request, StatusCode},
    Router,
};
use bez_panel_server::{
    presentation::{login_page, LoginKind},
    session_admission::{issue_session, Role, SessionId, SessionIssue, SessionIssuer, SessionPrincipal},
    session_login_http::{mount_session_logins, SessionLoginService},
};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const SID: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";
const FORM: &str = "application/x-www-form-urlencoded; charset=UTF-8";

#[derive(Clone, Default)]
struct Fixture(Arc<Mutex<Vec<&'static str>>>);
impl SessionIssuer for Fixture {
    type Error = ();
    async fn verify_for_role(&self, login: &str, password: &str, required: Role) -> Result<Option<SessionPrincipal>, ()> {
        self.0.lock().unwrap().push(if required == Role::User { "verify-user" } else { "verify-admin" });
        let (id, role) = match (login, password) {
            ("customer", "fixture+form") => ("1", Role::User),
            ("operator", "fixture pass") => ("2", Role::Admin),
            ("fixture-store-error", "fixture pass") => ("3", required),
            _ => return Ok(None),
        };
        Ok(Some(SessionPrincipal { account_id: id.into(), role }))
    }
    fn new_session_token(&self, bytes: usize) -> Result<String, ()> {
        assert_eq!(bytes, 36);
        self.0.lock().unwrap().push("token");
        Ok(SID.into())
    }
    async fn insert_session(&self, id: SessionId<'_>, account_id: &str, ttl: u32) -> Result<(), ()> {
        assert_eq!(id.as_parameter(), SID);
        assert_eq!(ttl, 2_592_000);
        self.0.lock().unwrap().push("insert");
        if account_id == "3" { Err(()) } else { Ok(()) }
    }
}
impl SessionLoginService for Fixture {
    async fn issue(&self, role: Role, login: &str, password: &str) -> Result<SessionIssue, ()> {
        issue_session(self, role, login, password).await
    }
}

async fn send(app: &Router, path: &str, media: Option<&str>, body: &'static str) -> (StatusCode, HeaderMap, String) {
    let mut request = Request::post(path);
    if let Some(media) = media { request = request.header(header::CONTENT_TYPE, media); }
    let response = app.clone().oneshot(request.body(Body::from(body)).unwrap()).await.unwrap();
    let (parts, body) = response.into_parts();
    let body = String::from_utf8(to_bytes(body, 64 * 1024).await.unwrap().to_vec()).unwrap();
    (parts.status, parts.headers, body)
}

#[tokio::test]
async fn successful_login_uses_path_role_and_sets_the_legacy_cookie_after_insert() {
    let issuer = Fixture::default();
    let app = mount_session_logins(Router::new(), issuer.clone());
    for (path, form, destination, verify) in [
        ("/api/user/login", "login=customer&password=DEMO-abcdefgh=admin", "/account", "verify-user"),
        ("/api/admin/login", "login=operator&password=fixture+pass&role=user", "/admin", "verify-admin"),
    ] {
        let (status, headers, body) = send(&app, path, Some(FORM), form).await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(headers[header::LOCATION], destination);
        assert_eq!(headers[header::SET_COOKIE], format!("vpn_panel_sid={SID}; Max-Age=2592000; Path=/; HttpOnly; Secure; SameSite=Strict"));
        assert_eq!(headers[header::CONTENT_LENGTH], "0");
        assert!(!headers.contains_key(header::CONTENT_TYPE));
        assert!(body.is_empty());
        assert_eq!(issuer.0.lock().unwrap().drain(..).collect::<Vec<_>>(), [verify, "token", "insert"]);
    }
}

#[tokio::test]
async fn denial_storage_error_and_malformed_transport_never_create_a_browser_session() {
    let issuer = Fixture::default();
    let base = bez_panel_server::router(std::env::temp_dir(), "https://panel.example.test").unwrap();
    assert_eq!(send(&base, "/api/user/login", Some(FORM), "login=customer&password=DEMO-abcdefgh").await.0, StatusCode::NOT_FOUND);
    let app = mount_session_logins(base, issuer.clone());
    for (path, kind, expected) in [
        ("/api/admin/login", LoginKind::Admin, "verify-admin"),
        ("/api/user/login", LoginKind::User, "verify-user"),
    ] {
        let (status, headers, body) = send(&app, path, Some(FORM), "login=unknown&password=fixture+pass").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(headers[header::CONTENT_TYPE], "text/html");
        assert!(!headers.contains_key(header::SET_COOKIE));
        assert!(!headers.contains_key(header::LOCATION));
        assert_eq!(body, login_page(kind, Some("bad credentials")));
        assert_eq!(issuer.0.lock().unwrap().drain(..).collect::<Vec<_>>(), [expected]);
    }
    let (role_denied, headers, _) = send(&app, "/api/admin/login", Some(FORM), "login=customer&password=DEMO-abcdefgh").await;
    assert_eq!(role_denied, StatusCode::UNAUTHORIZED);
    assert!(!headers.contains_key(header::SET_COOKIE));
    assert_eq!(issuer.0.lock().unwrap().drain(..).collect::<Vec<_>>(), ["verify-admin"]);

    for (media, form, expected) in [
        (None, "login=customer&password=x", StatusCode::UNSUPPORTED_MEDIA_TYPE),
        (Some("application/json"), "{}", StatusCode::UNSUPPORTED_MEDIA_TYPE),
        (Some(FORM), "login=customer", StatusCode::BAD_REQUEST),
        (Some(FORM), "login=customer&login=operator&password=x", StatusCode::BAD_REQUEST),
    ] {
        let (status, headers, _) = send(&app, "/api/user/login", media, form).await;
        assert_eq!(status, expected);
        assert!(!headers.contains_key(header::SET_COOKIE));
        assert!(issuer.0.lock().unwrap().is_empty());
    }
    let (status, headers, body) = send(&app, "/api/user/login", Some(FORM), "login=fixture-store-error&password=fixture+pass").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!headers.contains_key(header::SET_COOKIE));
    assert!(!headers.contains_key(header::LOCATION));
    assert_eq!(body, r#"{"error":"Internal Server Error"}"#);
    assert_eq!(*issuer.0.lock().unwrap(), ["verify-user", "token", "insert"]);
}
