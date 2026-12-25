use super::*;
use axum::{
    body::{to_bytes, Body},
    http::{HeaderValue, Request},
};
use bez_panel_server::subscription_sqlx::happ_json_producer::manual::{
    ApprovedManualHappSettings, ManualHappProfiles,
};
use bez_panel_server::{
    subscription_happ_json::{ManualProfile, PreparedAuto},
    subscription_happ_quality::Quality,
    subscription_pg_port::AccountDetails,
    subscription_sqlx::{
        happ_json_producer::{native_happ_json_sqlx_router, ApprovedHappJsonProfiles},
        ApprovedHappRouting, AuthoritativeHappMetadata, ExistingPlainDelivery, HappAnnounceInputs,
        HappLocalTime, SubscriptionDeviceHeaders, SubscriptionEffectFailure,
    },
    subscription_sqlx_http::ranking::snapshots::sqlx_subscription_scope,
    subscription_token::ScopedBundle,
};
use serde_json::Value;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

type Trace = Arc<Mutex<Vec<&'static str>>>;

struct ApprovedRoute(Trace);
impl ApprovedHappRouting for ApprovedRoute {
    async fn approved_routing_link(
        &self,
        _: &AccountDetails,
    ) -> Result<String, SubscriptionEffectFailure> {
        self.0.lock().unwrap().push("routing");
        Ok("happ://routing/onadd/Zml4dHVyZQ==".into())
    }
    fn provider_code(&self) -> HeaderValue {
        HeaderValue::from_static("fixture-provider")
    }
}

struct Clock(Trace);
impl HappAnnounceInputs for Clock {
    type Draws = std::array::IntoIter<f64, 3>;
    fn observe_local(&self) -> Result<(HappLocalTime, Self::Draws), SubscriptionEffectFailure> {
        self.0.lock().unwrap().push("announce");
        Ok((
            HappLocalTime {
                weekday: 2,
                hour: 7,
            },
            [0.12, 0.99999, 0.3].into_iter(),
        ))
    }
}

struct Delivery(Trace);
impl ExistingPlainDelivery<AssignedEndpoint> for Delivery {
    async fn capture_hwid(
        &self,
        account: &AccountDetails,
        device: &SubscriptionDeviceHeaders,
    ) -> Result<(), SubscriptionEffectFailure> {
        assert_eq!(account.login, "Override");
        assert_eq!(device.fields().len(), 1);
        assert_eq!(device.fields()["hwid"], "synthetic");
        self.0.lock().unwrap().push("capture");
        Err(SubscriptionEffectFailure)
    }
    fn enabled(&self, _: &AssignedEndpoint) -> bool {
        panic!("no text-format call permitted")
    }
    fn format_links(&self, _: &AccountDetails, _: &AssignedEndpoint) -> Vec<String> {
        panic!("no text-format call permitted")
    }
}

struct Profiles {
    trace: Trace,
    inner: ManualHappProfiles,
    fail: bool,
}
impl ApprovedHappJsonProfiles for Profiles {
    async fn prepare_profiles<'a>(
        &'a self,
        scope: &'a ScopedBundle<AccountDetails, AssignedEndpoint>,
        quality: &[Quality<'a>],
    ) -> Result<(PreparedAuto, Vec<ManualProfile<'a>>), SubscriptionEffectFailure> {
        self.trace.lock().unwrap().push("profiles");
        assert_eq!(
            scope
                .endpoints
                .iter()
                .map(|e| e.id.as_str())
                .collect::<Vec<_>>(),
            ["quality-fixture", "quality-missing"]
        );
        assert_eq!(
            quality
                .iter()
                .map(|x| (x.endpoint_id, x.source, x.observations, x.latency_ms))
                .collect::<Vec<_>>(),
            [
                ("quality-fixture", "Mac", 1, Some(17.0)),
                ("quality-missing", "Mac", 0, None),
            ]
        );
        if self.fail {
            return Err(SubscriptionEffectFailure);
        }
        self.inner.prepare_profiles(scope, quality).await
    }
}

#[tokio::test]
#[ignore = "requires disposable Unix PostgreSQL fixture"]
async fn composed_happ_json_preserves_legacy_body_and_denial_boundaries() {
    let expected: Value = serde_json::from_str(include_str!(
        "../fixtures/subscription-ranking/happ-json-legacy.json"
    ))
    .unwrap();
    let announce: Value =
        serde_json::from_str(include_str!("../fixtures/happ-announce/full-legacy.json")).unwrap();
    for (role, token, target, status, failure, order) in [
        (
            "rank_fixture_http",
            "fixture-quality-allowed",
            "external-mac",
            200,
            false,
            &["routing", "announce", "capture", "profiles"][..],
        ),
        (
            "rank_fixture_http",
            "fixture-quality-allowed",
            "external-mac",
            500,
            true,
            &["routing", "announce", "capture", "profiles"][..],
        ),
        (
            "rank_fixture_http",
            "fixture-quality-neighbor",
            "external-mac",
            500,
            false,
            &["routing", "announce", "capture"][..],
        ),
        (
            "rank_fixture_no_telemetry",
            "fixture-quality-disabled",
            "external-mac",
            404,
            false,
            &[][..],
        ),
        (
            "rank_fixture_no_telemetry",
            "fixture-quality-allowed",
            "unknown",
            400,
            false,
            &[][..],
        ),
    ] {
        let pool = fixture_http_pool(role).await;
        let trace = Trace::default();
        let metadata = AuthoritativeHappMetadata::new(
            ApprovedRoute(trace.clone()),
            Clock(trace.clone()),
            Arc::new(serde_json::from_value(announce["overrides"].clone()).unwrap()),
        );
        let app = native_happ_json_sqlx_router(
            &pool,
            sqlx_subscription_scope(|| Ok(FROZEN_NOW), str::cmp),
            metadata,
            Delivery(trace.clone()),
            Profiles {
                trace: trace.clone(),
                inner: ManualHappProfiles::new(ApprovedManualHappSettings {
                    sni: "fixture.invalid".into(),
                    fingerprint: "chrome".into(),
                    flow: "xtls-rprx-vision".into(),
                    user_facing: Default::default(),
                    subscriptions: Default::default(),
                }),
                fail: failure,
            },
        );
        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/sub/{token}/happ-json?target={target}"))
                    .header("hwid", "synthetic")
                    .header("authorization", "not a device field")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(response.headers()["cache-control"], "no-store");
        if status == 200 {
            assert_eq!(
                response.headers()["announce"],
                announce["cases"][0]["header"].as_str().unwrap()
            );
        }
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
        match status {
            200 => assert_eq!(body, expected),
            500 => assert_eq!(body, json!({"error":"Internal Server Error"})),
            404 => assert_eq!(body, json!({"error":"subscription not found"})),
            400 => assert_eq!(body, json!({"error":"Invalid target"})),
            _ => panic!("unexpected case"),
        }
        assert_eq!(*trace.lock().unwrap(), order);
        pool.close().await;
    }
}
