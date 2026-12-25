use super::*;
use axum::{
    body::{to_bytes, Body},
    http::{HeaderValue, Request},
};
use bez_panel_server::{
    smart_dns_page_native_read::NativeSmartDnsPolicyInputs,
    subscription_sqlx::{
        happ_json_producer::routing::SavedHappRouting,
        plain_sqlx_producer::{native_plain_v2ray_sqlx_router, ApprovedPlainDefaults},
        AuthoritativeHappMetadata, HappAnnounceInputs, HappLocalTime, SubscriptionEffectFailure,
    },
    subscription_sqlx_http::ranking::snapshots::sqlx_subscription_scope,
};
use serde_json::Value;
use std::sync::Arc;
use tower::ServiceExt;

struct FixtureClock;
impl HappAnnounceInputs for FixtureClock {
    type Draws = std::array::IntoIter<f64, 3>;
    fn observe_local(&self) -> Result<(HappLocalTime, Self::Draws), SubscriptionEffectFailure> {
        Ok((
            HappLocalTime {
                weekday: 2,
                hour: 7,
            },
            [0.12, 0.99999, 0.3].into_iter(),
        ))
    }
}

#[tokio::test]
#[ignore = "requires disposable Unix PostgreSQL fixture"]
async fn actual_plain_and_v2ray_handlers_preserve_node_ordered_bytes_and_effects() {
    let legacy: Value = serde_json::from_str(include_str!(
        "../fixtures/subscription-ranking/plain-native-legacy.json"
    ))
    .unwrap();
    let announcement: Value =
        serde_json::from_str(include_str!("../fixtures/happ-announce/full-legacy.json")).unwrap();
    let routing: Value =
        serde_json::from_str(include_str!("../fixtures/happ-routing-link/legacy.json")).unwrap();
    let defaults = &legacy["defaults"];
    let owners = &routing["nativeInputs"];
    let scratch = std::path::PathBuf::from(std::env::var_os("BEZVPN_RANK_FIXTURE_ROOT").unwrap());
    assert!(scratch.join(".bezvpn-disposable-rank-pg").is_file());
    let saved = scratch.join("plain-happ-routing.json");
    std::fs::write(&saved, routing["fixtures"][0]["saved"].to_string()).unwrap();
    for (role, token, format, status, expected, touched) in [
        (
            "rank_fixture_http",
            "fixture-plain-native-ok",
            "plain",
            200,
            legacy["plain"].as_str().unwrap(),
            Some(true),
        ),
        (
            "rank_fixture_http",
            "fixture-plain-native-ok",
            "v2ray",
            200,
            legacy["v2ray"].as_str().unwrap(),
            Some(true),
        ),
        (
            "rank_fixture_http",
            "fixture-plain-native-empty",
            "plain",
            200,
            legacy["empty"].as_str().unwrap(),
            Some(true),
        ),
        (
            "rank_fixture_no_telemetry",
            "fixture-plain-native-denied",
            "plain",
            404,
            "subscription not found",
            Some(false),
        ),
        (
            "rank_fixture_no_telemetry",
            "fixture-plain-native-denied",
            "v2ray",
            404,
            "subscription not found",
            Some(false),
        ),
        (
            "rank_fixture_no_telemetry",
            "fixture-plain-native-ok",
            "v2ray",
            500,
            r#"{"error":"Internal Server Error"}"#,
            Some(true),
        ),
        (
            "rank_fixture_no_telemetry",
            "fixture-plain-native-ok",
            "happ",
            404,
            "",
            Some(false),
        ),
    ] {
        let pool = fixture_http_pool(role).await;
        sqlx::query("update subscription_tokens set last_used_at='2000-01-01 UTC' where token=$1")
            .bind(token)
            .execute(&pool)
            .await
            .unwrap();
        let authority = SavedHappRouting::new(
            saved.clone(),
            routing["base"].as_str().unwrap().into(),
            HeaderValue::from_static("fixture-provider"),
            NativeSmartDnsPolicyInputs {
                default_rules: serde_json::from_value(owners["default_rules"].clone()).unwrap(),
                protected_proxy_suffixes: serde_json::from_value(
                    owners["protected_proxy_suffixes"].clone(),
                )
                .unwrap(),
                openai_lan_suffixes: serde_json::from_value(owners["openai_lan_suffixes"].clone())
                    .unwrap(),
                openai_lan_domains: serde_json::from_value(owners["openai_lan_domains"].clone())
                    .unwrap(),
                control_direct_cidrs: Vec::new(),
            },
        )
        .unwrap();
        let metadata = AuthoritativeHappMetadata::new(
            authority,
            FixtureClock,
            Arc::new(serde_json::from_value(announcement["overrides"].clone()).unwrap()),
        );
        let settings = ApprovedPlainDefaults {
            flow: defaults["flow"].as_str().unwrap().into(),
            sni: defaults["sni"].as_str().unwrap().into(),
            fingerprint: defaults["fingerprint"].as_str().unwrap().into(),
            fragment: Some(defaults["fragment"].as_str().unwrap().into()),
        };
        let app = native_plain_v2ray_sqlx_router(
            &pool,
            sqlx_subscription_scope(|| Ok(FROZEN_NOW), str::cmp),
            metadata,
            settings,
        );
        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/sub/{token}/{format}"))
                    .header("hwid", "fixture-plain-device")
                    .header("device-name", "Concrete name")
                    .header("authorization", "not a device field")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), status);
        if format != "happ" {
            assert_eq!(response.headers()["cache-control"], "no-store");
        }
        if status == 200 {
            assert_eq!(
                response.headers()["content-type"],
                "text/plain; charset=utf-8"
            );
            assert_eq!(response.headers()["providerid"], "fixture-provider");
            assert_eq!(
                response.headers()["routing-enable"],
                if token.ends_with("-empty") { "0" } else { "1" }
            );
            if !token.ends_with("-empty") {
                assert_eq!(
                    response.headers()["routing"],
                    routing["fixtures"][0]["link"].as_str().unwrap()
                );
                assert_eq!(
                    response.headers()["announce"],
                    announcement["cases"][0]["header"].as_str().unwrap()
                );
            } else {
                assert!(!response.headers().contains_key("routing"));
            }
        } else {
            assert!(!response.headers().contains_key("announce"));
        }
        let actual = to_bytes(response.into_body(), 8192).await.unwrap();
        assert_eq!(actual.as_ref(), expected.as_bytes());
        let state:Option<bool>=sqlx::query_scalar("select last_used_at<>'2000-01-01 UTC'::timestamptz from subscription_tokens where token=$1").bind(token).fetch_optional(&pool).await.unwrap();
        assert_eq!(state, touched);
        pool.close().await;
    }
    let pool = fixture_http_pool("rank_fixture_http").await;
    let device: (String, String) =
        sqlx::query_as("select hwid,device_name from happ_hwids where account_id=92000")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        device,
        ("fixture-plain-device".into(), "Concrete name".into())
    );
    pool.close().await;
}
