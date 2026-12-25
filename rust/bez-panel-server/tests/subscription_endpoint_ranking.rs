#![cfg(feature = "subscription-pg-sqlx")]

use bez_panel_server::{
    subscription_sqlx_http::ranking::{
        rank_assigned_endpoints, AssignedEndpoint, EndpointHealth, EndpointScore, RankingError,
        RankingEvidence,
    },
    subscription_token::EndpointScope,
};
use serde_json::{json, Value};

fn synthetic(row: &Value) -> AssignedEndpoint {
    let id = row[0].as_str().unwrap();
    AssignedEndpoint {
        id: id.into(),
        label: format!("Fixture {id}"),
        kind: row[1].as_str().unwrap().into(),
        enabled: row[2].as_bool().unwrap(),
        sort_order: row[3].as_i64().unwrap() as i32,
        address: "relay.invalid".into(),
        port: 443,
        profile_id: id.into(),
        config: json!({"fixture":true}),
    }
}

#[test]
fn legacy_fastify_order_parity_includes_non_transitive_and_unicode_cases() {
    // Captured from the actually imported current TS function on Node 22/24.
    // These collation weights are only fixture evidence. A caller must supply
    // the real ICU collation comparator for the deployed locale.
    let mut examined = 0;
    for (locale, data) in [
        (
            "ru-RU",
            include_str!("fixtures/subscription-ranking/ru-RU.ndjson"),
        ),
        (
            "en-US",
            include_str!("fixtures/subscription-ranking/en-US.ndjson"),
        ),
    ] {
        let mut fixture = data.lines();
        let header: Value = serde_json::from_str(fixture.next().unwrap()).unwrap();
        let now = header["now"].as_i64().unwrap();
        assert_eq!(header["locale"], locale);
        for line in fixture {
            let c: Value = serde_json::from_str(line).unwrap();
            let evidence = RankingEvidence {
                now_ms: now,
                scores: c["scores"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| EndpointScore {
                        endpoint_id: s[0].as_str().unwrap().into(),
                        effective_observations: s[1].as_i64().unwrap() as i32,
                        score: s[2].as_f64(),
                    })
                    .collect(),
                health: c["health"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|h| EndpointHealth {
                        endpoint_id: h[0].as_str().unwrap().into(),
                        pass_count: h[1].as_i64().unwrap() as i32,
                        fail_count: h[2].as_i64().unwrap() as i32,
                        checked_at_ms: h[3].as_i64().map(|offset| now - offset),
                        latency_ms: h[4].as_f64(),
                    })
                    .collect(),
            };
            let weights = |id: &str| c["weights"][id].as_i64().unwrap();
            for (scope, key) in [
                (EndpointScope::All, "all"),
                (EndpointScope::Working, "working"),
            ] {
                let assigned = c["catalog"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(synthetic)
                    .collect();
                let ordered = rank_assigned_endpoints(assigned, &evidence, scope, &|a, b| {
                    weights(a).cmp(&weights(b))
                })
                .unwrap();
                let expected: Vec<&str> = c[key]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|id| id.as_str().unwrap())
                    .collect();
                assert_eq!(
                    ordered.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
                    expected,
                    "case {} {key} {locale}",
                    c["name"]
                );
                assert!(ordered
                    .iter()
                    .all(|row| row.config == json!({"fixture":true})));
                examined += 1;
            }
        }
    }
    assert_eq!(examined, 60);
}

#[test]
fn refuses_unproven_sort_range_without_ignoring_the_working_filter() {
    let rows = || {
        (0..64)
            .map(|i| synthetic(&json!([format!("r{i}"), "vless-reality", true, 0])))
            .collect()
    };
    let empty = RankingEvidence {
        now_ms: 0,
        scores: vec![],
        health: vec![],
    };
    assert!(matches!(
        rank_assigned_endpoints(rows(), &empty, EndpointScope::All, &str::cmp),
        Err(RankingError::UnverifiedRunSize { selected: 64 })
    ));
    // Nothing verified: Working falls back to All instead of an empty list,
    // so the same unproven run is refused rather than silently emptied.
    assert!(matches!(
        rank_assigned_endpoints(rows(), &empty, EndpointScope::Working, &str::cmp),
        Err(RankingError::UnverifiedRunSize { selected: 64 })
    ));
}

#[tokio::test]
async fn concrete_assignment_provider_calls_the_admitted_store_effect_seam() {
    use bez_panel_server::{
        subscription_sqlx::ExistingEndpointRanking,
        subscription_sqlx_http::ranking::{AccountEndpointRanking, SubscriptionRankingEvidence},
    };
    use sqlx::{
        postgres::{PgConnectOptions, PgPoolOptions},
        PgPool,
    };

    struct ExistingEvidence;
    impl SubscriptionRankingEvidence for ExistingEvidence {
        async fn load(&self, _: &PgPool) -> Result<RankingEvidence, sqlx::Error> {
            Ok(RankingEvidence {
                now_ms: 10,
                scores: vec![],
                health: vec![EndpointHealth {
                    endpoint_id: "verified".into(),
                    pass_count: 7,
                    fail_count: 3,
                    latency_ms: Some(50.0),
                    checked_at_ms: Some(10),
                }],
            })
        }
    }

    let disconnected = PgPoolOptions::new().connect_lazy_with(
        PgConnectOptions::new_without_pgpass()
            .socket("/dev/null")
            .username("fixture-no-connection")
            .database("fixture-no-connection"),
    );
    let provider = AccountEndpointRanking::scoped_provider(ExistingEvidence, str::cmp);
    let assigned = vec![
        synthetic(&json!(["unknown", "vless-reality", true, 0])),
        synthetic(&json!(["verified", "vless-reality", true, 5])),
        synthetic(&json!(["disabled", "vless-reality", false, 0])),
    ];
    let rows = provider
        .0
        .rank_scoped(&disconnected, assigned, EndpointScope::Working)
        .await
        .unwrap();
    assert_eq!(
        rows.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        ["verified"]
    );
}
