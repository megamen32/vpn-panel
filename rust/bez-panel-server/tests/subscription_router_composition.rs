#![cfg(feature = "subscription-pg-sqlx")]

use axum::{
    body::{to_bytes, Body},
    http::{HeaderMap, Request},
};
use bez_panel_server::{
    subscription_happ_json::{http::QualityTarget, ManualProfile, PreparedAuto},
    subscription_mobileconfig::http::SmartDnsClient,
    subscription_pg_port::AccountDetails,
    subscription_sing_box::http::PreparedSubscription,
    subscription_sqlx::{ExistingScopePolicy, SqlxSubscriptionPorts, SubscriptionDeviceHeaders},
    subscription_sqlx_http::{
        subscription_output_router, subscription_router, HappJsonSqlxEffects, HappTextHttpEffects,
        MobileconfigSqlxEffects, PlainSubscriptionHttpEffects, SingBoxSqlxEffects,
    },
    subscription_token::{EndpointScope, ScopedBundle},
};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions},
    PgPool,
};
use tower::ServiceExt;

struct Unused;
impl ExistingScopePolicy for Unused {
    type Endpoint = ();

    async fn load_ordered(
        &self,
        _: &PgPool,
        _: &'static str,
        _: &str,
        _: EndpointScope,
    ) -> Result<Vec<()>, sqlx::Error> {
        panic!("malformed path must not enter the store")
    }
}
impl PlainSubscriptionHttpEffects<()> for Unused {
    async fn metadata(&self, _: &AccountDetails) -> Result<HeaderMap, ()> {
        panic!("no admitted bundle")
    }
    async fn capture_hwid(
        &self,
        _: &AccountDetails,
        _: &SubscriptionDeviceHeaders,
    ) -> Result<(), ()> {
        panic!("no admitted bundle")
    }
    fn enabled(&self, _: &()) -> bool {
        panic!("no admitted bundle")
    }
    fn format_links(&self, _: &AccountDetails, _: &()) -> Vec<String> {
        panic!("no admitted bundle")
    }
}
impl HappTextHttpEffects<()> for Unused {
    async fn routing_prefix(&self, _: &AccountDetails) -> Result<Option<String>, ()> {
        panic!("no admitted bundle")
    }
}
impl HappJsonSqlxEffects<()> for Unused {
    async fn prepare_happ_json<'a>(
        &'a self,
        _: &'a ScopedBundle<AccountDetails, ()>,
        _: QualityTarget,
    ) -> Result<(PreparedAuto, Vec<ManualProfile<'a>>), ()> {
        panic!("no admitted bundle")
    }
}

impl MobileconfigSqlxEffects for Unused {
    async fn find_smart_dns_client(&self, _: &str) -> Result<Option<SmartDnsClient>, ()> {
        panic!("no admitted bundle")
    }
}
impl SingBoxSqlxEffects<()> for Unused {
    async fn prepare_sing_box<'a>(
        &'a self,
        _: &'a ScopedBundle<AccountDetails, ()>,
    ) -> Result<PreparedSubscription<'a>, ()> {
        panic!("no admitted bundle")
    }
}

#[tokio::test]
async fn each_actual_subscription_route_is_mounted_with_the_same_boundary() {
    // Lazy pool with no TCP connection or data directory. All cases must
    // finish before subscription admission could require a connection.
    let disconnected = PgPoolOptions::new().connect_lazy_with(
        PgConnectOptions::new_without_pgpass()
            .socket("/dev/null")
            .username("fixture-no-connection")
            .database("fixture-no-connection"),
    );
    let original = subscription_router(SqlxSubscriptionPorts::from_primary(
        disconnected.clone(),
        Unused,
        Unused,
    ));
    let expanded = subscription_output_router(SqlxSubscriptionPorts::from_primary(
        disconnected,
        Unused,
        Unused,
    ));
    for (app, format) in [
        (&original, "plain"),
        (&original, "v2ray"),
        (&original, "happ"),
        (&original, "happ-json"),
        (&expanded, "plain"),
        (&expanded, "v2ray"),
        (&expanded, "happ"),
        (&expanded, "happ-json"),
        (&expanded, "smart-dns.mobileconfig"),
        (&expanded, "sing-box"),
    ] {
        for (method, uri, expected, message) in [
            ("GET", format!("/sub/%FF/{format}"), 400, "Bad Request"),
            ("POST", format!("/sub/opaque/{format}"), 404, "Not Found"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), expected, "{format} {method}");
            assert_eq!(response.headers()["cache-control"], "no-store");
            let body = to_bytes(response.into_body(), 1000).await.unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                serde_json::json!({"error":message})
            );
        }
    }
}
