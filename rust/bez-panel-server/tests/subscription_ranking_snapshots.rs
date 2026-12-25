#![cfg(feature = "subscription-pg-sqlx")]

use bez_panel_server::{
    subscription_sqlx_http::ranking::{
        rank_assigned_endpoints,
        snapshots::{project_snapshot, HealthRow, ScoreRow, SqlxRankingEvidence},
        AssignedEndpoint, SubscriptionRankingEvidence,
    },
    subscription_token::EndpointScope,
};
use serde_json::json;

const FROZEN_NOW: i64 = 1775304000001;

#[test]
fn legacy_score_and_health_projection_preserve_nulls_negative_evidence_and_time() {
    let output = project_snapshot(
        FROZEN_NOW,
        vec![
            ScoreRow {
                endpoint_id: "unmeasured".into(),
                effective_observations: 0,
                reliability: None,
                telegram_median_ms: Some(20),
            },
            ScoreRow {
                endpoint_id: "failed".into(),
                effective_observations: 20,
                reliability: Some(0.0),
                telegram_median_ms: None,
            },
            ScoreRow {
                endpoint_id: "slow".into(),
                effective_observations: 3,
                reliability: Some(80.0),
                telegram_median_ms: Some(2000),
            },
        ],
        vec![HealthRow {
            endpoint_id: "failed".into(),
            pass_count: 0,
            fail_count: 8,
            latency_ms: None,
            legacy_checked_at_ms: Some(1775299500000),
        }],
    );
    assert_eq!(output.now_ms, FROZEN_NOW);
    assert_eq!(
        output
            .scores
            .iter()
            .map(|row| row.score)
            .collect::<Vec<_>>(),
        [None, Some(0.0), Some(28.0)]
    );
    assert_eq!(output.scores[1].effective_observations, 20);
    assert_eq!(output.health[0].checked_at_ms, Some(1775299500000));
    assert_eq!(output.health[0].fail_count, 8);
}

async fn fixture_connection(role: &str, expected_read_only: &str) -> sqlx::PgPool {
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
    use std::{
        os::unix::fs::FileTypeExt,
        path::{Path, PathBuf},
        time::Duration,
    };

    let root = PathBuf::from(
        std::env::var_os("BEZVPN_RANK_FIXTURE_ROOT").expect("disposable fixture root"),
    )
    .canonicalize()
    .unwrap();
    assert_eq!(root.parent(), Some(Path::new("/tmp")));
    assert!(root
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("bezvpn-rank-pg."));
    assert!(root.join(".bezvpn-disposable-rank-pg").is_file());
    let socket = root.join("s");
    assert!(std::fs::symlink_metadata(socket.join(".s.PGSQL.55443"))
        .unwrap()
        .file_type()
        .is_socket());
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(3))
        .connect_with(
            PgConnectOptions::new_without_pgpass()
                .socket(socket)
                .port(55443)
                .username(role)
                .database("postgres")
                .ssl_mode(PgSslMode::Disable),
        )
        .await
        .unwrap();
    let addresses: String = sqlx::query_scalar("show listen_addresses")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(addresses.is_empty());
    let read_only: String = sqlx::query_scalar("show default_transaction_read_only")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(read_only, expected_read_only);
    pool
}

async fn fixture_pool() -> sqlx::PgPool {
    fixture_connection("rank_fixture_reader", "on").await
}

async fn fixture_http_pool(role: &str) -> sqlx::PgPool {
    assert!(matches!(
        role,
        "rank_fixture_http" | "rank_fixture_no_telemetry" | "rank_fixture_mobile_no_scope"
    ));
    fixture_connection(role, "off").await
}

#[tokio::test]
#[ignore = "requires an explicitly seeded, disposable PostgreSQL Unix cluster"]
async fn full_dashboard_score_read_matches_legacy_node_snapshot() {
    use bez_panel_server::subscription_sqlx_http::ranking::snapshots::read_endpoint_scores;
    let pool = fixture_pool().await;
    let rows = read_endpoint_scores(&pool, 3).await.unwrap();
    let expected: serde_json::Value = serde_json::from_str(include_str!(
        "fixtures/subscription-ranking/full-scores-legacy.json"
    ))
    .unwrap();
    assert_eq!(
        serde_json::Value::Array(rows.iter().map(|row| row.to_json()).collect()),
        expected
    );
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an explicitly seeded, disposable PostgreSQL Unix cluster"]
async fn actual_queries_preserve_legacy_events_and_timestamptz_floor_at_the_health_gate() {
    let pool = fixture_pool().await;
    let output = SqlxRankingEvidence::with_clock(|| Ok(FROZEN_NOW))
        .load(&pool)
        .await
        .unwrap();
    let score = |id: &str| {
        output
            .scores
            .iter()
            .find(|row| row.endpoint_id == id)
            .unwrap()
    };
    let health = |id: &str| {
        output
            .health
            .iter()
            .find(|row| row.endpoint_id == id)
            .unwrap()
    };
    assert_eq!(score("working").effective_observations, 3);
    assert_eq!(score("working").score, Some(51.7)); // 66.7 reliability, 1250ms median
    assert_eq!(score("runner-only").effective_observations, 0);
    assert_eq!(score("runner-only").score, None);
    assert_eq!(score("failed").score, Some(0.0));
    assert!(!output.scores.iter().any(|r| r.endpoint_id == "old-only"));
    assert_eq!(health("boundary").checked_at_ms, Some(1775299500000));
    assert_eq!(health("working").checked_at_ms, Some(1775299501000));
    assert_eq!(health("infinite").checked_at_ms, None);
    assert_eq!(health("failed").pass_count, 0);
    assert_eq!(health("failed").fail_count, 5);
    let rows = ["boundary", "working", "failed", "infinite"]
        .into_iter()
        .map(|id| AssignedEndpoint {
            id: id.into(),
            label: id.into(),
            kind: "vless-reality".into(),
            address: "relay.invalid".into(),
            port: 443,
            profile_id: id.into(),
            enabled: true,
            sort_order: 0,
            config: json!({"fixture":true}),
        })
        .collect();
    let working =
        rank_assigned_endpoints(rows, &output, EndpointScope::Working, &str::cmp).unwrap();
    assert_eq!(
        working.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        ["working"]
    );
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an explicitly seeded, disposable PostgreSQL Unix cluster"]
async fn exact_assignment_query_binds_bigint_and_keeps_adjacent_client_ids_scoped() {
    use bez_panel_server::{
        subscription_pg_port::ASSIGNED_ENDPOINTS_SQL, subscription_sqlx::ExistingScopePolicy,
        subscription_sqlx_http::ranking::AccountEndpointRanking,
    };

    let pool = fixture_pool().await;
    let provider = AccountEndpointRanking::scoped_provider(
        SqlxRankingEvidence::with_clock(|| Ok(FROZEN_NOW)),
        str::cmp,
    );
    let rows = provider
        .load_ordered(
            &pool,
            ASSIGNED_ENDPOINTS_SQL,
            "9007199254740993",
            EndpointScope::Working,
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "working");
    assert_eq!(rows[0].profile_id, "own-fixture");
    assert_eq!(rows[0].port, 10443);
    assert_eq!(rows[0].config, json!({"fixture":"own-assignment"}));

    let neighbor = provider
        .load_ordered(
            &pool,
            ASSIGNED_ENDPOINTS_SQL,
            "9007199254740992",
            EndpointScope::Working,
        )
        .await
        .unwrap();
    assert_eq!(neighbor.len(), 1);
    assert_eq!(neighbor[0].id, "foreign");

    for invalid in [
        "not-an-id",
        "9223372036854775808",
        "+9007199254740993",
        "09007199254740993",
    ] {
        let result = provider
            .load_ordered(
                &pool,
                ASSIGNED_ENDPOINTS_SQL,
                invalid,
                EndpointScope::Working,
            )
            .await;
        assert!(matches!(result, Err(sqlx::Error::Protocol(_))));
    }
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an explicitly seeded, disposable PostgreSQL Unix cluster"]
async fn composed_provider_matches_real_legacy_node_assignment_results() {
    use bez_panel_server::{
        subscription_pg_port::ASSIGNED_ENDPOINTS_SQL, subscription_sqlx::ExistingScopePolicy,
        subscription_sqlx_http::ranking::snapshots::sqlx_subscription_scope,
    };
    use serde_json::Value;

    let oracle: Value =
        serde_json::from_str(include_str!("fixtures/subscription-ranking/legacy-db.json")).unwrap();
    assert_eq!(oracle["locale"], "en-US");
    assert_eq!(oracle["frozenNow"], FROZEN_NOW);
    assert_eq!(oracle["raw_boundary_ms"], 1775299500789_i64);
    assert_eq!(oracle["parsed_boundary_ms"], 1775299500000_i64);

    let pool = fixture_pool().await;
    // The small synthetic collation map is from that actual Node/ICU run.
    // Unknown strings aren't permitted by the fixture comparator.
    let weight = |id: &str| oracle["weights"][id].as_i64().unwrap();
    let provider = sqlx_subscription_scope(|| Ok(FROZEN_NOW), |a, b| weight(a).cmp(&weight(b)));
    for case in oracle["cases"].as_array().unwrap() {
        let client_id = case["id"].as_str().unwrap();
        for (scope, key) in [
            (EndpointScope::All, "all"),
            (EndpointScope::Working, "working"),
        ] {
            let actual = provider
                .load_ordered(&pool, ASSIGNED_ENDPOINTS_SQL, client_id, scope)
                .await
                .unwrap();
            let ids: Vec<_> = actual.iter().map(|r| r.id.as_str()).collect();
            let expected: Vec<_> = case[key]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            assert_eq!(ids, expected, "synthetic client {client_id}, {key}");
            assert!(actual.iter().all(|row| row.enabled));
        }
    }
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires disposable Unix PostgreSQL fixture"]
async fn persisted_happ_routing_uses_only_eligible_exact_accounts() {
    use axum::http::HeaderValue;
    use bez_panel_server::{
        subscription_pg_port::AccountDetails,
        subscription_sqlx::{
            ApprovedHappMetadata, ExistingHappMetadataPolicy, ExistingPlainDelivery,
            HappTextHttpEffects, PlainSubscriptionHttpEffects, SqlxHappMetadataPolicy,
            SubscriptionDeviceHeaders, SubscriptionEffectFailure, SubscriptionHttpEffects,
        },
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Approved<'a> {
        routing: &'a AtomicUsize,
        announce: &'a AtomicUsize,
        fail: bool,
    }
    impl ApprovedHappMetadata for Approved<'_> {
        async fn approved_routing_link(
            &self,
            _: &AccountDetails,
        ) -> Result<String, SubscriptionEffectFailure> {
            self.routing.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err(SubscriptionEffectFailure);
            }
            Ok("happ://routing/fixture-authoritative".into())
        }
        fn provider_code(&self) -> HeaderValue {
            HeaderValue::from_static("fixture-provider")
        }
        async fn announce(
            &self,
            _: &AccountDetails,
        ) -> Result<HeaderValue, SubscriptionEffectFailure> {
            self.announce.fetch_add(1, Ordering::SeqCst);
            Ok(HeaderValue::from_static("fixture-announcement"))
        }
    }

    struct NoDelivery;
    impl ExistingPlainDelivery<()> for NoDelivery {
        async fn capture_hwid(
            &self,
            _: &AccountDetails,
            _: &SubscriptionDeviceHeaders,
        ) -> Result<(), SubscriptionEffectFailure> {
            panic!("metadata must never capture a device")
        }
        fn enabled(&self, _: &()) -> bool {
            panic!("metadata must never enumerate endpoints")
        }
        fn format_links(&self, _: &AccountDetails, _: &()) -> Vec<String> {
            panic!("unexpected rendering")
        }
    }

    let pool = fixture_pool().await;
    let routing = AtomicUsize::new(0);
    let announce = AtomicUsize::new(0);
    let effects = SubscriptionHttpEffects {
        metadata: SqlxHappMetadataPolicy::new(
            &pool,
            Approved {
                routing: &routing,
                announce: &announce,
                fail: false,
            },
        ),
        delivery: NoDelivery,
    };
    let account = |id: &str| AccountDetails {
        account_id: id.into(),
        login: "fixture".into(),
        display_name: "Fixture".into(),
        xray_uuid: "unused".into(),
    };
    for (id, on) in [
        ("9007199254740993", true),
        ("9007199254740992", false),
        ("9007199254740991", false),
        ("9007199254740990", false),
        ("9007199254740989", false),
    ] {
        let details = account(id);
        let headers = effects.metadata(&details).await.unwrap();
        assert_eq!(headers["routing-enable"], if on { "1" } else { "0" });
        assert_eq!(headers["providerid"], "fixture-provider");
        assert_eq!(headers["announce"], "fixture-announcement");
        let link = "happ://routing/fixture-authoritative";
        assert_eq!(
            headers.get("routing").and_then(|v| v.to_str().ok()),
            on.then_some(link)
        );
        assert_eq!(
            effects.routing_prefix(&details).await.unwrap().as_deref(),
            on.then_some(link)
        );
    }
    for invalid in [
        "+9007199254740993",
        "09007199254740993",
        "9223372036854775808",
    ] {
        assert!(effects
            .metadata
            .routing_enabled(&account(invalid))
            .await
            .is_err());
    }
    assert_eq!(routing.load(Ordering::SeqCst), 2);
    assert_eq!(announce.load(Ordering::SeqCst), 5);
    let failure = SubscriptionHttpEffects {
        metadata: SqlxHappMetadataPolicy::new(
            &pool,
            Approved {
                routing: &routing,
                announce: &announce,
                fail: true,
            },
        ),
        delivery: NoDelivery,
    };
    assert!(failure
        .metadata(&account("9007199254740993"))
        .await
        .is_err());
    assert!(failure
        .routing_prefix(&account("9007199254740993"))
        .await
        .is_err());
    assert_eq!(routing.load(Ordering::SeqCst), 4);
    assert_eq!(announce.load(Ordering::SeqCst), 5);
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires disposable Unix PostgreSQL fixture"]
async fn stored_happ_quality_matches_legacy_over_only_scoped_endpoint_ids() {
    use bez_panel_server::{
        subscription_happ_quality::{sqlx::SqlxHappQuality, Target},
        subscription_pg_port::{AccountDetails, ASSIGNED_ENDPOINTS_SQL},
        subscription_sqlx::ExistingScopePolicy,
        subscription_sqlx_http::ranking::snapshots::sqlx_subscription_scope,
        subscription_token::ScopedBundle,
    };

    let pool = fixture_pool().await;
    let lookup = sqlx_subscription_scope(|| Ok(FROZEN_NOW), str::cmp);
    let account = || AccountDetails {
        account_id: "fixture".into(),
        display_name: "unused".into(),
        login: "unused".into(),
        xray_uuid: "unused".into(),
    };
    let load_scope = |client_id| {
        lookup.load_ordered(&pool, ASSIGNED_ENDPOINTS_SQL, client_id, EndpointScope::All)
    };
    let bundle = ScopedBundle {
        details: account(),
        endpoints: load_scope("71401").await.unwrap(),
    };
    let other = ScopedBundle {
        details: account(),
        endpoints: load_scope("71402").await.unwrap(),
    };
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "fixtures/subscription-ranking/quality-legacy.json"
    ))
    .unwrap();
    let adapter = SqlxHappQuality::new(&pool);
    for (case, target) in fixture["cases"].as_array().unwrap().iter().zip([
        None,
        Some(Target::Mac),
        Some(Target::Android),
        Some(Target::Lan),
    ]) {
        let rows = adapter.load_scoped(&bundle, target).await.unwrap();
        let values = rows.iter().map(|row| json!({"endpointId":row.endpoint_id,"observations":row.observations,
            "reliability":row.reliability,"latencyMs":row.latency_ms,"mbps":row.mbps,"source":row.source})).collect::<Vec<_>>();
        let current: serde_json::Value = json!(values);
        // The text boundary examples in JS have integer JSON numbers; normalize f64s.
        compare_quality_json(&current, &case["rows"]);
    }
    let failure = adapter.load_scoped(&other, None).await.unwrap_err();
    assert_eq!(format!("{failure:?}"), "HappQualityReadFailure");
    pool.close().await;
}

fn compare_quality_json(actual: &serde_json::Value, expected: &serde_json::Value) {
    use serde_json::Value;
    match (actual, expected) {
        (Value::Array(a), Value::Array(b)) => {
            assert_eq!(a.len(), b.len());
            for (a, b) in a.iter().zip(b) {
                compare_quality_json(a, b);
            }
        }
        (Value::Object(a), Value::Object(b)) => {
            assert_eq!(a.len(), b.len());
            for (key, value) in a {
                compare_quality_json(value, &b[key]);
            }
        }
        (Value::Number(a), Value::Number(b)) => assert_eq!(a.as_f64(), b.as_f64()),
        _ => assert_eq!(actual, expected),
    }
}

#[path = "subscription_ranking_snapshots/happ_json.rs"]
mod happ_json;

#[path = "subscription_ranking_snapshots/mobileconfig.rs"]
mod mobileconfig;

#[path = "subscription_ranking_snapshots/mobileconfig_startup.rs"]
mod mobileconfig_startup;

#[path = "subscription_ranking_snapshots/sing_box_native.rs"]
mod sing_box_native;

#[path = "subscription_ranking_snapshots/plain_v2ray_native.rs"]
mod plain_v2ray_native;

#[path="subscription_ranking_snapshots/smart_dns_mutation.rs"]
mod smart_dns_mutation;
