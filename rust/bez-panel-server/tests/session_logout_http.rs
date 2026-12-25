use axum::{body::{to_bytes, Body}, http::{header, Request, StatusCode}, Router};
use bez_panel_server::{
    session_admission::{end_session, Logout, SessionId, SessionPrincipal, SessionStore},
    session_logout_http::{mount_session_logout, SessionLogoutService},
};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

#[derive(Clone, Default)]
struct FixtureStore(Arc<Mutex<Vec<String>>>);
impl SessionStore for FixtureStore {
    type Error = ();
    async fn find_eligible(&self, _: SessionId<'_>) -> Result<Option<SessionPrincipal>, ()> {
        panic!("logout must not resolve a role")
    }
    async fn revoke(&self, id: SessionId<'_>) -> Result<(), ()> {
        self.0.lock().unwrap().push(id.as_parameter().into());
        if id.as_parameter() == "fixture-retained" { Err(()) } else { Ok(()) }
    }
}
impl SessionLogoutService for FixtureStore {
    async fn logout(&self, cookie: Option<&str>) -> Result<Logout, ()> {
        end_session(self, cookie).await
    }
}

async fn send(app: &Router, method: &str, cookie: Option<&str>) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut request = Request::builder().method(method).uri("/api/logout");
    if let Some(cookie) = cookie { request = request.header(header::COOKIE, cookie); }
    let response = app.clone().oneshot(request.body(Body::empty()).unwrap()).await.unwrap();
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, 1024).await.unwrap();
    (parts.status, parts.headers, String::from_utf8(bytes.to_vec()).unwrap())
}

#[tokio::test]
async fn read_only_default_does_not_mount_logout() {
    let base = bez_panel_server::router(std::env::temp_dir(), "https://panel.example.test").unwrap();
    assert_eq!(send(&base, "POST", Some("vpn_panel_sid=fixture-only")).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn revokes_exact_cookie_before_ack_and_preserves_no_cookie_or_failed_cases() {
    let store = FixtureStore::default();
    let app = mount_session_logout(Router::new(), store.clone());
    for cookie in [None, Some("vpn_panel_sid="), Some("other=ignored; vpn_panel_sid=fixture%2Dactive")] {
        let (status, headers, body) = send(&app, "POST", cookie).await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(headers[header::LOCATION], "/login");
        assert_eq!(headers[header::SET_COOKIE], "vpn_panel_sid=; Max-Age=0; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; SameSite=Lax");
        assert_eq!(headers[header::CONTENT_LENGTH], "0");
        assert!(!headers.contains_key(header::CONTENT_TYPE));
        assert!(body.is_empty());
    }
    assert_eq!(*store.0.lock().unwrap(), ["fixture-active"]);
    let (status, headers, body) = send(&app, "POST", Some("vpn_panel_sid=fixture-retained")).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!headers.contains_key(header::LOCATION));
    assert!(!headers.contains_key(header::SET_COOKIE));
    assert_eq!(body, r#"{"error":"Internal Server Error"}"#);
    assert_eq!(*store.0.lock().unwrap(), ["fixture-active", "fixture-retained"]);
    let (status, headers, _) = send(&app, "GET", Some("vpn_panel_sid=fixture-other")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!headers.contains_key(header::SET_COOKIE));
    assert_eq!(*store.0.lock().unwrap(), ["fixture-active", "fixture-retained"]);
}

#[tokio::test]
async fn normal_browser_form_is_accepted_but_unsupported_payloads_are_inert() {
    let store = FixtureStore::default();
    let app = mount_session_logout(Router::new(), store.clone());
    for media in [None, Some("application/json"), Some("application/octet-stream")] {
        let mut request = Request::post("/api/logout").header(header::COOKIE, "vpn_panel_sid=fixture-reject");
        if let Some(media) = media { request = request.header(header::CONTENT_TYPE, media); }
        let rejected = app.clone().oneshot(request.body(Body::from("{")).unwrap()).await.unwrap();
        assert_eq!(rejected.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert!(!rejected.headers().contains_key(header::SET_COOKIE));
        assert!(!rejected.headers().contains_key(header::LOCATION));
    }
    assert!(store.0.lock().unwrap().is_empty());
    let form = Request::post("/api/logout")
        .header(header::COOKIE, "vpn_panel_sid=fixture-form")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded; charset=UTF-8")
        .body(Body::from("confirm=1")).unwrap();
    let result = app.oneshot(form).await.unwrap();
    assert_eq!(result.status(), StatusCode::FOUND);
    assert_eq!(*store.0.lock().unwrap(), ["fixture-form"]);
}
