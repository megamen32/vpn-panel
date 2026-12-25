use super::*;
use axum::{
    body::{to_bytes, Body},
    http::Request,
};
use bez_panel_server::{
    subscription_sqlx::sing_box_producer::{native_sing_box_sqlx_router, ApprovedSingBoxSettings},
    subscription_sqlx_http::ranking::snapshots::sqlx_subscription_scope,
};
use serde_json::Value;
use tower::ServiceExt;

#[tokio::test]
#[ignore = "requires disposable Unix PostgreSQL fixture"]
async fn ordinary_sing_box_uses_real_scoped_store_outbounds_and_device_effects() {
    let legacy: Value =
        serde_json::from_str(include_str!("../fixtures/sing-box/native-legacy.json")).unwrap();
    let defaults = &legacy["defaults"];
    for (role, token, query, hwid, status, expected) in [
        (
            "rank_fixture_http",
            "fixture-singbox-ok",
            "",
            "known-device",
            200,
            legacy["ru"].clone(),
        ),
        (
            "rank_fixture_http",
            "fixture-singbox-ok",
            "?mode=all",
            "new-device",
            200,
            legacy["all"].clone(),
        ),
        (
            "rank_fixture_http",
            "fixture-singbox-ok",
            "?mode=ru",
            "overflow-device",
            200,
            legacy["ru"].clone(),
        ),
        (
            "rank_fixture_http",
            "fixture-singbox-empty",
            "",
            "ignored",
            422,
            json!({"error":"client has no sing-box compatible endpoints"}),
        ),
        (
            "rank_fixture_no_telemetry",
            "fixture-singbox-denied",
            "",
            "ignored",
            404,
            json!({"error":"subscription not found"}),
        ),
        (
            "rank_fixture_no_telemetry",
            "fixture-singbox-ok",
            "?mode=unknown",
            "ignored",
            400,
            json!({"error":"Invalid mode"}),
        ),
    ] {
        let pool = fixture_http_pool(role).await;
        let settings = ApprovedSingBoxSettings {
            sni: defaults["sni"].as_str().unwrap().into(),
            fingerprint: defaults["fingerprint"].as_str().unwrap().into(),
            flow: defaults["flow"].as_str().unwrap().into(),
            public_base_url: legacy["publicBaseUrl"].as_str().unwrap().into(),
            catalog_user_facing: Default::default(),
        };
        let app = native_sing_box_sqlx_router(
            &pool,
            sqlx_subscription_scope(|| Ok(FROZEN_NOW), str::cmp),
            settings,
        );
        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/sub/{token}/sing-box{query}"))
                    .header("hwid", format!(" {hwid} "))
                    .header("device-name", "New name")
                    .header("authorization", "not a device field")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(
            response.headers()["content-type"],
            "application/json; charset=utf-8"
        );
        assert_eq!(response.headers()["cache-control"], "no-store");
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 32_768).await.unwrap()).unwrap();
        assert_eq!(body, expected);
        if role == "rank_fixture_no_telemetry" && status == 404 {
            let touched:bool=sqlx::query_scalar("select last_used_at<>'2000-01-01 UTC'::timestamptz from subscription_tokens where token=$1").bind(token).fetch_one(&pool).await.unwrap();
            assert!(!touched);
        }
        pool.close().await;
    }
    let pool = fixture_http_pool("rank_fixture_http").await;
    let known:Vec<(String,Option<String>,Option<String>)>=sqlx::query_as(
        "select hwid, device_name, device_model from happ_hwids where account_id=91000 order by hwid")
        .fetch_all(&pool).await.unwrap();
    assert_eq!(
        known,
        vec![
            (
                "known-device".into(),
                Some("New name".into()),
                Some("Old model".into())
            ),
            ("new-device".into(), Some("New name".into()), None),
        ]
    );
    pool.close().await;
}
