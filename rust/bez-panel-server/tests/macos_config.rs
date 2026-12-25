#![cfg(feature = "subscription-pg-sqlx")]
use bez_domain::routing_policy::RoutingRule;
use bez_panel_server::subscription_macos_config::project_macos;
use serde_json::Value;

#[test]
fn actual_node_projection() {
    let rows: Vec<Value> =
        serde_json::from_str(include_str!("macos_config_node_fixture.json")).unwrap();
    for row in rows {
        let rules: Vec<RoutingRule> = serde_json::from_value(row["rules"].clone()).unwrap();
        assert_eq!(
            project_macos(row["base"].clone(), &rules).unwrap(),
            row["expected"]
        );
    }
}

use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use bez_panel_server::{
    subscription_macos_config::{macos_config_router, MacosConfigPorts},
    subscription_sing_box::{http::PreparedSubscription, PreparedEndpoint},
};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;
struct Fixture {
    calls: Arc<Mutex<Vec<&'static str>>>,
}
impl MacosConfigPorts for Fixture {
    type Bundle = bool;
    async fn find_bundle(&self, token: &str) -> Result<Option<Self::Bundle>, ()> {
        self.calls.lock().unwrap().push("bundle");
        Ok(match token {
            "valid+token" => Some(true),
            "empty-endpoints" => Some(false),
            _ => None,
        })
    }
    async fn policy(&self) -> Result<Vec<RoutingRule>, ()> {
        self.calls.lock().unwrap().push("policy");
        Ok(vec![])
    }
    async fn prepare<'a>(&'a self, bundle: &'a bool) -> Result<PreparedSubscription<'a>, ()> {
        self.calls.lock().unwrap().push("prepare");
        Ok(PreparedSubscription {
            endpoints: if *bundle {
                vec![PreparedEndpoint {
                    tag: "fake",
                    automatic: false,
                    output: serde_json::json!({"tag":"fake","type":"hysteria2"}),
                }]
            } else {
                vec![]
            },
            public_base_url: "https://fixture.invalid",
        })
    }
}
#[tokio::test]
async fn token_only_admission_and_no_hwid_effect() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let app = macos_config_router(Fixture {
        calls: calls.clone(),
    });
    for (query, status, trace) in [
        ("", 401, vec![]),
        ("?token", 401, vec![]),
        ("?token=", 401, vec![]),
        ("?token=x&%74oken=valid%2Btoken", 401, vec![]),
        ("?token=%ZZ", 401, vec![]),
        ("?token=unknown", 401, vec!["bundle"]),
        (
            "?token=valid%2Btoken&ignored=1",
            200,
            vec!["bundle", "policy", "prepare"],
        ),
        (
            "?token=empty-endpoints",
            422,
            vec!["bundle", "policy", "prepare"],
        ),
    ] {
        calls.lock().unwrap().clear();
        let reply = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/user/macos-config{query}"))
                    .header("hwid", "do-not-capture")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reply.status(), StatusCode::from_u16(status).unwrap());
        assert_eq!(reply.headers()["cache-control"], "no-store");
        let body: Value =
            serde_json::from_slice(&to_bytes(reply.into_body(), 65536).await.unwrap()).unwrap();
        if status == 200 {
            assert_eq!(body["route"]["final"], "direct");
        }
        assert_eq!(*calls.lock().unwrap(), trace);
    }
}
