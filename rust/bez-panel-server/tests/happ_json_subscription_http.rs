use axum::{
    body::{to_bytes, Body},
    http::{HeaderMap, HeaderValue, Request},
};
use bez_panel_server::subscription_happ_json::{
    http::{happ_json_subscription_router, HappJsonHttpPorts, QualityTarget},
    ManualProfile, PreparedAuto, AUTO_UNAVAILABLE,
};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

type Trace = Arc<Mutex<Vec<&'static str>>>;

struct Ports {
    trace: Trace,
    has_profiles: bool,
}

impl HappJsonHttpPorts for Ports {
    type Bundle = ();

    async fn find_bundle(&self, token: &str) -> Result<Option<()>, ()> {
        self.trace.lock().unwrap().push("admit");
        Ok((token == "fixture-current").then_some(()))
    }

    async fn metadata(&self, _: &()) -> Result<HeaderMap, ()> {
        self.trace.lock().unwrap().push("metadata");
        let mut h = HeaderMap::new();
        h.insert("profile-title", HeaderValue::from_static("BezVPN"));
        h.insert("cache-control", HeaderValue::from_static("public"));
        h.insert("x-fixture-extra", HeaderValue::from_static("not forwarded"));
        Ok(h)
    }

    async fn capture_hwid(&self, _: &(), headers: &HeaderMap) -> Result<(), ()> {
        self.trace.lock().unwrap().push("capture");
        assert_eq!(headers.len(), 1);
        assert_eq!(headers["hwid"], "synthetic");
        Err(()) // Existing endpoint treats device-write errors as best-effort.
    }

    async fn prepare<'a>(
        &'a self,
        _: &'a (),
        target: QualityTarget,
    ) -> Result<(PreparedAuto, Vec<ManualProfile<'a>>), ()> {
        self.trace.lock().unwrap().push(match target {
            QualityTarget::AllNetworks => "all",
            QualityTarget::ExternalMac => "mac",
            QualityTarget::ExternalWirelessAndroid => "android",
            QualityTarget::LanServer44 => "lan",
        });
        let Some(profile) = self.has_profiles.then_some(ManualProfile {
            endpoint_id: "fixture.invalid",
            label: "Проверка",
            outbound: json!({"tag":"fixture.invalid","protocol":"fixture"}),
            rules: vec![json!({"fixture":"approved policy shape"})],
        }) else {
            return Ok((PreparedAuto::NoEligibleRelay, Vec::new()));
        };
        Ok((PreparedAuto::NoEligibleRelay, vec![profile]))
    }
}

async fn get(uri: &str, has_profiles: bool) -> (u16, HeaderMap, Value, Vec<&'static str>) {
    let trace = Trace::default();
    let router = happ_json_subscription_router(Ports {
        trace: trace.clone(),
        has_profiles,
    });
    let response = router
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
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(headers["content-type"], "application/json; charset=utf-8");
    let bytes = to_bytes(response.into_body(), 100_000).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap();
    let events = trace.lock().unwrap().clone();
    (status, headers, body, events)
}

#[tokio::test]
async fn real_happ_path_resolves_target_and_preserves_wire_and_effect_order() {
    for (query, target) in [
        ("", "all"),
        ("?target=external-mac", "mac"),
        (
            "?unused=1&%74arget=external%2Dwireless%2Dandroid",
            "android",
        ),
        ("?target=lan-server44", "lan"),
    ] {
        let uri = format!("/sub/fixture-current/happ-json{query}");
        let (status, headers, body, calls) = get(&uri, true).await;
        assert_eq!(status, 200);
        assert_eq!(headers["profile-title"], "BezVPN");
        assert!(!headers.contains_key("x-fixture-extra"));
        assert_eq!(body.as_array().unwrap().len(), 1);
        assert_eq!(body[0]["remarks"], "Проверка");
        assert_eq!(
            body[0]["routing"]["rules"],
            json!([{"fixture":"approved policy shape"}])
        );
        assert_eq!(calls, ["admit", "metadata", "capture", target]);
    }
}

#[tokio::test]
async fn unknown_or_repeated_target_and_missing_bundle_do_not_reach_effects() {
    for query in [
        "?target=other",
        "?target=",
        "?target=external-mac&target=external-mac",
    ] {
        let uri = format!("/sub/fixture-current/happ-json{query}");
        let (status, headers, _, calls) = get(&uri, true).await;
        assert_eq!(status, 400);
        assert!(!headers.contains_key("profile-title"));
        assert!(calls.is_empty());
    }
    let (status, headers, body, calls) = get("/sub/fixture-absent/happ-json", true).await;
    assert_eq!(status, 404);
    assert!(!headers.contains_key("profile-title"));
    assert_eq!(body, json!({"error":"subscription not found"}));
    assert_eq!(calls, ["admit"]);
}

#[tokio::test]
async fn no_safe_profile_keeps_legacy_error_without_inventing_a_fallback_route() {
    let (status, headers, body, calls) = get("/sub/fixture-current/happ-json", false).await;
    assert_eq!(status, 500);
    assert_eq!(headers["profile-title"], "BezVPN");
    assert_eq!(body, json!({"error":AUTO_UNAVAILABLE}));
    assert_eq!(calls, ["admit", "metadata", "capture", "all"]);
}
