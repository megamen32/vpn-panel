//! Test-only HTTP adapter; the production binary does not mount /login.
use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use bez_panel_server::presentation::{login_page, page_with_static_body, LoginKind};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tower::ServiceExt;

#[derive(Clone, Copy)]
enum ResolvedAccount {
    NoAccount,
    User,
    Admin,
}

fn login_get(resolve: impl FnOnce() -> Result<ResolvedAccount, ()>) -> Response {
    match resolve() {
        Ok(ResolvedAccount::User) => {
            (StatusCode::FOUND, [(header::LOCATION, "/account")]).into_response()
        }
        Ok(ResolvedAccount::NoAccount | ResolvedAccount::Admin) => (
            [(header::CONTENT_TYPE, "text/html")],
            login_page(LoginKind::User, None),
        )
            .into_response(),
        Err(()) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[tokio::test]
async fn fixture_router_preserves_legacy_get_only_contract() {
    for case in [
        Ok(ResolvedAccount::NoAccount),
        Ok(ResolvedAccount::User),
        Ok(ResolvedAccount::Admin),
        Err(()),
    ] {
        let reads = Arc::new(AtomicUsize::new(0));
        let reads_for_handler = Arc::clone(&reads);
        let fixture = Router::new().route(
            "/login",
            get(move || async move {
                login_get(|| {
                    reads_for_handler.fetch_add(1, Ordering::SeqCst);
                    case
                })
            })
            .fallback(|| async { StatusCode::NOT_FOUND }),
        );
        let response = fixture
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        let (head, body) = response.into_parts();
        let body = to_bytes(body, 256 * 1024).await.unwrap();
        match case {
            Ok(ResolvedAccount::User) => {
                assert_eq!(head.status, StatusCode::FOUND);
                assert_eq!(head.headers[header::LOCATION], "/account");
                assert!(body.is_empty());
            }
            Ok(ResolvedAccount::NoAccount | ResolvedAccount::Admin) => {
                assert_eq!(head.status, StatusCode::OK);
                assert_eq!(head.headers[header::CONTENT_TYPE], "text/html");
                assert!(!head.headers.contains_key(header::LOCATION));
                assert_eq!(body.as_ref(), login_page(LoginKind::User, None).as_bytes());
            }
            Err(()) => {
                assert_eq!(head.status, StatusCode::INTERNAL_SERVER_ERROR);
                assert!(body.is_empty()); // Real framework error body belongs to a future adapter.
            }
        }
        let post = fixture
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(post.status(), StatusCode::NOT_FOUND);
        assert_eq!(reads.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn public_shell_uses_escaped_title_and_verbatim_static_template() {
    let html = page_with_static_body("A < B & C", "<main>Fixture content.</main>");
    assert!(html.contains("<title>A &lt; B &amp; C</title>"));
    assert!(html.contains("<main>Fixture content.</main>"));
    assert!(!html.contains("__BEZ_PAGE_"));
}

#[tokio::test]
async fn existing_http_candidate_does_not_mount_login_or_admin() {
    let candidate = bez_panel_server::router(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/panel-geo/assets"),
        "https://panel.fixture.invalid",
    )
    .unwrap();
    for (method, path) in [
        ("GET", "/login"),
        ("GET", "/admin"),
        ("GET", "/admin/login"),
        ("POST", "/api/user/login"),
        ("POST", "/api/admin/login"),
    ] {
        let response = candidate
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
    }
}
