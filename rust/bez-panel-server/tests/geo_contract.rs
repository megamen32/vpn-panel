use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
};
use serde_json::Value;
use std::path::PathBuf;
use tower::ServiceExt;

fn fixture_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/panel-geo")
}

fn fixture_router(root: PathBuf) -> axum::Router {
    bez_panel_server::router(
        root.join("assets"),
        "https://panel.fixture.invalid:8443/path&name///",
    )
    .expect("valid operator-provided fixture URL")
}

#[tokio::test]
async fn router_matches_fastify_public_geo_contract() {
    let root = fixture_root();
    let cases: Value =
        serde_json::from_slice(&std::fs::read(root.join("contract.json")).unwrap()).unwrap();
    let router = fixture_router(root);

    for case in cases.as_array().unwrap() {
        let path = case["path"].as_str().unwrap();
        let method = case["method"].as_str().unwrap();
        let response = router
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
        assert_eq!(
            response.status().as_u16() as u64,
            case["status"].as_u64().unwrap(),
            "{method} {path}"
        );
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            case["cache"].as_str().unwrap()
        );
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            case["type"].as_str().unwrap()
        );
        if let Some(len) = case["length"].as_u64() {
            assert_eq!(
                response.headers()[header::CONTENT_LENGTH].to_str().unwrap(),
                len.to_string()
            );
        }
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(body.as_ref(), case["body"].as_str().unwrap().as_bytes());
    }
}

#[tokio::test]
async fn protected_paths_are_not_owned_by_candidate() {
    let response = fixture_router(fixture_root())
        .oneshot(
            Request::builder()
                .uri("/install/bez/version")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn landing_uses_the_verified_html_with_fastify_content_type() {
    let response = fixture_router(fixture_root())
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "text/html");
    let body = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
    assert_eq!(
        body.as_ref(),
        include_bytes!("../src/presentation_assets/landing.html")
    );
}

#[tokio::test]
async fn install_uses_only_validated_startup_configuration() {
    let router = fixture_router(fixture_root());
    let request = |host: &str| {
        Request::builder()
            .uri("/install")
            .header(header::HOST, host)
            .header("x-forwarded-host", host)
            .body(Body::empty())
            .unwrap()
    };
    let normal = router
        .clone()
        .oneshot(request("public.fixture.invalid"))
        .await
        .unwrap();
    let spoofed = router
        .oneshot(request("untrusted.fixture.invalid"))
        .await
        .unwrap();
    assert_eq!(normal.status(), StatusCode::OK);
    assert_eq!(spoofed.status(), StatusCode::OK);
    assert_eq!(normal.headers()[header::CONTENT_TYPE], "text/html");
    assert_eq!(spoofed.headers()[header::CONTENT_TYPE], "text/html");

    let normal = to_bytes(normal.into_body(), 256 * 1024).await.unwrap();
    let spoofed = to_bytes(spoofed.into_body(), 256 * 1024).await.unwrap();
    assert_eq!(normal, spoofed);
    let html = std::str::from_utf8(&normal).unwrap();
    assert!(html.contains("https://panel.fixture.invalid:8443/path&amp;name/install/bez"));
    assert!(!html.contains("untrusted.fixture.invalid"));
    assert!(!html.contains("public.fixture.invalid"));
}

#[test]
fn invalid_base_cannot_create_router() {
    for invalid in [
        "",
        "/relative",
        "https://user@panel.fixture.invalid",
        "https://panel.fixture.invalid/'quoted",
        "https://panel.fixture.invalid/?query=ignored",
    ] {
        assert!(bez_panel_server::router(fixture_root(), invalid).is_err());
    }
}
