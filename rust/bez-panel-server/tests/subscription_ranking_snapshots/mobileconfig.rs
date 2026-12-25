use super::*;
use axum::{
    body::{to_bytes, Body},
    http::Request,
};
use bez_panel_server::{
    subscription_sqlx::mobileconfig_producer::native_mobileconfig_sqlx_router,
    subscription_sqlx_http::ranking::snapshots::sqlx_subscription_scope,
};
use tower::ServiceExt;

#[tokio::test]
#[ignore = "requires disposable Unix PostgreSQL fixture"]
async fn direct_mobileconfig_preserves_exact_wire_contract_and_account_scope() {
    let full = include_str!("../fixtures/mobileconfig/full.xml");
    let smart = include_str!("../fixtures/mobileconfig/smart.xml");
    for (role, token, query, status, expected, touched) in [
        (
            "rank_fixture_http",
            "fixture-profile-enabled",
            "",
            200,
            full,
            Some(true),
        ),
        (
            "rank_fixture_http",
            "fixture-profile-enabled",
            "?mode=smart",
            200,
            smart,
            Some(true),
        ),
        (
            "rank_fixture_http",
            "fixture-profile-disabled",
            "",
            404,
            "smart dns profile not found",
            Some(true),
        ),
        (
            "rank_fixture_http",
            "fixture-profile-missing",
            "",
            404,
            "smart dns profile not found",
            Some(true),
        ),
        (
            "rank_fixture_no_telemetry",
            "fixture-profile-invalid-token",
            "",
            404,
            "subscription not found",
            Some(false),
        ),
        (
            "rank_fixture_no_telemetry",
            "fixture-profile-unknown",
            "",
            404,
            "subscription not found",
            None,
        ),
        (
            "rank_fixture_no_telemetry",
            "fixture-profile-invalid-token",
            "?mode=unknown",
            400,
            r#"{"error":"Invalid mode"}"#,
            Some(false),
        ),
        // Valid token touches first but still fails the legacy endpoint scope;
        // it must not skip the read just because XML does not use endpoints.
        (
            "rank_fixture_mobile_no_scope",
            "fixture-profile-enabled",
            "",
            500,
            r#"{"error":"Internal Server Error"}"#,
            Some(true),
        ),
    ] {
        let pool = fixture_http_pool(role).await;
        sqlx::query("update subscription_tokens set last_used_at='2000-01-01 UTC' where token=$1")
            .bind(token)
            .execute(&pool)
            .await
            .unwrap();
        let app = native_mobileconfig_sqlx_router(
            &pool,
            sqlx_subscription_scope(|| Ok(FROZEN_NOW), str::cmp),
        );
        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/sub/{token}/smart-dns.mobileconfig{query}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let kind = match status {
            200 => "application/x-apple-aspen-config",
            404 => "text/plain; charset=utf-8",
            _ => "application/json; charset=utf-8",
        };
        assert_eq!(response.headers()["content-type"], kind);
        assert_eq!(
            response
                .headers()
                .get("content-disposition")
                .map(|v| v.to_str().unwrap()),
            (status == 200).then_some("attachment; filename=\"bezvpn-smart-dns--A-.mobileconfig\"")
        );
        let body = to_bytes(response.into_body(), 8192).await.unwrap();
        assert_eq!(body.as_ref(), expected.as_bytes());
        let state: Option<bool> = sqlx::query_scalar("select last_used_at<>'2000-01-01 UTC'::timestamptz from subscription_tokens where token=$1")
            .bind(token).fetch_optional(&pool).await.unwrap();
        assert_eq!(state, touched);
        pool.close().await;
    }
}
