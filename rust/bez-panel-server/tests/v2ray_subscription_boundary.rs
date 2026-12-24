use axum::{
    body::{to_bytes, Body},
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, Request, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use bez_panel_server::subscription_plain::{
    PlainReply, PlainSubscriptionPorts, CONTENT_TYPE, NOT_FOUND,
};
use bez_panel_server::subscription_v2ray::read_v2ray_subscription;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

#[derive(Clone, Default)]
struct Fixture(Arc<Mutex<Vec<&'static str>>>);

impl Fixture {
    fn record(&self, effect: &'static str) {
        self.0.lock().unwrap().push(effect);
    }
}

struct Bundle {
    endpoint_rows: Vec<(&'static str, bool)>,
    fail_metadata: bool,
    fail_capture: bool,
}

impl PlainSubscriptionPorts for Fixture {
    type Bundle = Bundle;
    type Endpoint = (&'static str, bool);
    type Metadata = HeaderMap;
    type Error = ();

    async fn find_bundle(&self, token: &str) -> Result<Option<Bundle>, ()> {
        self.record("lookup");
        match token {
            "fixture-missing" => Ok(None),
            "fixture-lookup-error" => Err(()),
            "fixture-utf8"
            | "fixture-empty"
            | "fixture-metadata-error"
            | "fixture-capture-error" => Ok(Some(Bundle {
                endpoint_rows: if token == "fixture-empty" {
                    vec![]
                } else {
                    vec![("fixture.invalid/#Ж", true), ("disabled.invalid", false)]
                },
                fail_metadata: token == "fixture-metadata-error",
                fail_capture: token == "fixture-capture-error",
            })),
            _ => panic!("fixture only"),
        }
    }

    async fn build_metadata(&self, bundle: &Bundle) -> Result<HeaderMap, ()> {
        self.record("metadata");
        if bundle.fail_metadata {
            return Err(());
        }
        let mut headers = HeaderMap::new();
        headers.insert("profile-title", HeaderValue::from_static("fixture-profile"));
        Ok(headers)
    }

    async fn capture_hwid_best_effort(&self, bundle: &Bundle) -> Result<(), ()> {
        self.record("capture:begin");
        tokio::task::yield_now().await;
        self.record("capture:end");
        if bundle.fail_capture {
            Err(())
        } else {
            Ok(())
        }
    }

    fn endpoints<'a>(&self, bundle: &'a Bundle) -> &'a [Self::Endpoint] {
        &bundle.endpoint_rows
    }

    fn endpoint_enabled(&self, row: &Self::Endpoint) -> bool {
        row.1
    }

    fn format_endpoint_links(&self, _: &Bundle, row: &Self::Endpoint) -> Vec<String> {
        self.record("render");
        vec![row.0.to_owned()]
    }
}

async fn fixture_get(Path(token): Path<String>, State(ports): State<Fixture>) -> Response {
    match read_v2ray_subscription(&ports, &token).await {
        Ok(PlainReply::Found { metadata, body }) => {
            (metadata, [(header::CONTENT_TYPE, CONTENT_TYPE)], body).into_response()
        }
        Ok(PlainReply::NotFound) => (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, CONTENT_TYPE)],
            NOT_FOUND,
        )
            .into_response(),
        Err(()) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn request(token: &str) -> Request<Body> {
    Request::builder()
        .uri(format!("/sub/{token}/v2ray"))
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn fixture_v2ray_http_checks_exact_bytes_status_headers_and_effect_order() {
    use StatusCode as S;
    let found = &[
        "lookup",
        "metadata",
        "capture:begin",
        "capture:end",
        "render",
    ][..];
    let cases = [
        ("fixture-utf8", S::OK, "Zml4dHVyZS5pbnZhbGlkLyPQlgo=", found),
        (
            "fixture-capture-error",
            S::OK,
            "Zml4dHVyZS5pbnZhbGlkLyPQlgo=",
            found,
        ),
        ("fixture-empty", S::OK, "Cg==", &found[..4]),
        (
            "fixture-missing",
            S::NOT_FOUND,
            "subscription not found",
            &found[..1],
        ),
        (
            "fixture-lookup-error",
            S::INTERNAL_SERVER_ERROR,
            "",
            &found[..1],
        ),
        (
            "fixture-metadata-error",
            S::INTERNAL_SERVER_ERROR,
            "",
            &found[..2],
        ),
    ];
    for (token, status, expected, effects) in cases {
        let ports = Fixture::default();
        let routes = Router::new()
            .route("/sub/:token/v2ray", get(fixture_get))
            .with_state(ports.clone());
        let reply = routes.oneshot(request(token)).await.unwrap();
        assert_eq!(reply.status(), status, "{token}");
        assert_eq!(
            reply
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|h| h.to_str().unwrap()),
            if status == S::INTERNAL_SERVER_ERROR {
                None
            } else {
                Some("text/plain; charset=utf-8")
            },
            "{token}",
        );
        assert_eq!(
            reply
                .headers()
                .get("profile-title")
                .map(|h| h.to_str().unwrap()),
            (status == S::OK).then_some("fixture-profile"),
            "{token}",
        );
        assert_eq!(
            to_bytes(reply.into_body(), 1024).await.unwrap().as_ref(),
            expected.as_bytes()
        );
        assert_eq!(ports.0.lock().unwrap().as_slice(), effects, "{token}");
    }
}

#[tokio::test]
async fn production_router_does_not_mount_fixture_v2ray_path() {
    let candidate = bez_panel_server::router(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/panel-geo/assets"),
        "https://panel.fixture.invalid",
    )
    .unwrap();
    let reply = candidate.oneshot(request("fixture-utf8")).await.unwrap();
    assert_eq!(reply.status(), StatusCode::NOT_FOUND);
    assert!(!reply.headers().contains_key("profile-title"));
}
