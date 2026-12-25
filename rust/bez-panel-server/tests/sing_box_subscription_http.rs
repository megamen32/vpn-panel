use axum::{
    body::{to_bytes, Body},
    http::{HeaderMap, Request},
};
use bez_panel_server::subscription_sing_box::{
    http::{sing_box_subscription_router, PreparedSubscription, SingBoxHttpPorts},
    PreparedEndpoint,
};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

type Trace = Arc<Mutex<Vec<&'static str>>>;

struct Ports {
    trace: Trace,
    panel_url: &'static str,
}

impl SingBoxHttpPorts for Ports {
    type Bundle = String;

    async fn find_bundle(&self, token: &str) -> Result<Option<Self::Bundle>, ()> {
        self.trace.lock().unwrap().push("admit");
        Ok((token != "absent").then(|| token.to_owned()))
    }

    async fn capture_hwid(&self, _: &Self::Bundle, headers: &HeaderMap) -> Result<(), ()> {
        self.trace.lock().unwrap().push("capture");
        assert_eq!(headers.len(), 1);
        assert_eq!(headers["hwid"], "synthetic");
        Err(())
    }

    async fn prepare<'a>(
        &'a self,
        bundle: &'a Self::Bundle,
    ) -> Result<PreparedSubscription<'a>, ()> {
        self.trace.lock().unwrap().push("prepare");
        let row = |tag, automatic| PreparedEndpoint {
            tag,
            automatic,
            output: json!({"tag":tag, "server": if tag == "manual" { "manual.invalid" } else { tag }}),
        };
        let endpoints = match bundle.as_str() {
            "manual" => vec![row("manual", false)],
            "empty" => vec![],
            "malformed" => vec![PreparedEndpoint {
                tag: "malformed",
                automatic: false,
                output: json!({"tag":"wrong"}),
            }],
            _ => vec![row("manual", false), row("fixture.invalid", true)],
        };
        Ok(PreparedSubscription {
            endpoints,
            public_base_url: self.panel_url,
        })
    }
}

async fn get(uri: &str, panel_url: &'static str) -> (u16, Value, Vec<&'static str>) {
    let trace = Trace::default();
    let app = sing_box_subscription_router(Ports {
        trace: trace.clone(),
        panel_url,
    });
    let r = app
        .oneshot(
            Request::builder()
                .uri(uri)
                .header("hwid", "synthetic")
                .header("authorization", "not a device field")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = r.status().as_u16();
    assert_eq!(r.headers()["cache-control"], "no-store");
    assert_eq!(
        r.headers()["content-type"],
        "application/json; charset=utf-8"
    );
    assert!(!r.headers().contains_key("routing"));
    let body = serde_json::from_slice(&to_bytes(r.into_body(), 100_000).await.unwrap()).unwrap();
    let events = trace.lock().unwrap().clone();
    (status, body, events)
}

const PANEL_URL: &str = "https://panel.invalid/app///";

#[tokio::test]
async fn sing_box_http_matches_the_legacy_ru_and_full_documents() {
    // Fixture is Fastify's actual handler and TS projection with synthetic
    // endpoints and the real RU rule-set construction. HTTP has no sockets.
    let legacy: Value =
        serde_json::from_str(include_str!("fixtures/sing-box/legacy.json")).unwrap();
    for (token, query, case) in [
        ("mixed", "", "default"),
        ("mixed", "?%6dode=ru", "?mode=ru"),
        ("mixed", "?mode=all", "?mode=all"),
        ("manual", "?mode=all", "manual"),
    ] {
        let uri = format!("/sub/{token}/sing-box{query}");
        let (status, body, calls) = get(&uri, PANEL_URL).await;
        assert_eq!(status, 200);
        assert_eq!(body, legacy[case], "{case}");
        assert_eq!(calls, ["admit", "capture", "prepare"]);
    }
}

#[tokio::test]
async fn rejected_sing_box_requests_keep_legacy_admission_and_failure_contract() {
    for uri in [
        "/sub/mixed/sing-box?mode=bad",
        "/sub/mixed/sing-box?mode=",
        "/sub/mixed/sing-box?mode=all&mode=all",
    ] {
        let (status, _, calls) = get(uri, PANEL_URL).await;
        assert_eq!(status, 400);
        assert!(calls.is_empty());
    }
    for (uri, base, expected_status, expected_error, expected_trace) in [
        (
            "/sub/absent/sing-box",
            PANEL_URL,
            404,
            "subscription not found",
            &["admit"][..],
        ),
        (
            "/sub/empty/sing-box",
            PANEL_URL,
            422,
            "client has no sing-box compatible endpoints",
            &["admit", "capture", "prepare"],
        ),
        (
            "/sub/mixed/sing-box",
            "",
            500,
            "the RU sing-box mode needs the public base URL of the panel",
            &["admit", "capture", "prepare"],
        ),
        (
            "/sub/malformed/sing-box?mode=all",
            PANEL_URL,
            500,
            "Internal Server Error",
            &["admit", "capture", "prepare"],
        ),
    ] {
        let (status, body, calls) = get(uri, base).await;
        assert_eq!(status, expected_status);
        assert_eq!(body["error"], expected_error);
        assert_eq!(calls, expected_trace);
    }
    assert_eq!(get("/sub/mixed/sing-box?mode=all", "").await.0, 200);
}
