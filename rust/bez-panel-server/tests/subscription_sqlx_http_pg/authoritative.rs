use super::*;

#[tokio::test]
#[ignore = "requires freshly seeded disposable PostgreSQL Unix socket"]
async fn authoritative_happ_metadata_matches_legacy_header_on_http() {
    use bez_panel_server::subscription_sqlx::{
        ApprovedHappRouting, AuthoritativeHappMetadata, HappAnnounceInputs, HappLocalTime,
        SqlxHappMetadataPolicy,
    };
    use serde_json::Value;
    use std::{
        collections::BTreeMap,
        sync::atomic::{AtomicUsize, Ordering},
    };

    struct ApprovedRoute {
        trace: Trace,
        fail: bool,
    }
    impl ApprovedHappRouting for ApprovedRoute {
        async fn approved_routing_link(
            &self,
            account: &AccountDetails,
        ) -> Result<String, SubscriptionEffectFailure> {
            assert_eq!(account.account_id, "1");
            self.trace.lock().unwrap().push("approved-route");
            if self.fail {
                Err(SubscriptionEffectFailure)
            } else {
                Ok("happ://routing/onadd/Zml4dHVyZQ==".into())
            }
        }
        fn provider_code(&self) -> HeaderValue {
            HeaderValue::from_static("fixture-provider")
        }
    }

    struct Inputs(Arc<AtomicUsize>);
    struct Draws {
        count: Arc<AtomicUsize>,
        values: std::array::IntoIter<f64, 3>,
    }
    impl Iterator for Draws {
        type Item = f64;
        fn next(&mut self) -> Option<f64> {
            self.count.fetch_add(1, Ordering::SeqCst);
            self.values.next()
        }
    }
    impl HappAnnounceInputs for Inputs {
        type Draws = Draws;
        fn observe_local(&self) -> Result<(HappLocalTime, Draws), SubscriptionEffectFailure> {
            Ok((
                HappLocalTime {
                    weekday: 2,
                    hour: 7,
                },
                Draws {
                    count: self.0.clone(),
                    values: [0.12, 0.99999, 0.3].into_iter(),
                },
            ))
        }
    }

    let fixture: Value =
        serde_json::from_str(include_str!("../fixtures/happ-announce/full-legacy.json")).unwrap();
    let expected = fixture["cases"][0]["header"].as_str().unwrap();
    let mut overrides: BTreeMap<String, String> =
        serde_json::from_value(fixture["overrides"].clone()).unwrap();
    // Use this admitted account's fixture login without modifying the quoted legacy case.
    overrides.insert("fixture".into(), overrides["Override"].clone());
    let overrides = Arc::new(overrides);

    let fixture_options = authoritative_fixture_options();
    let normal = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(fixture_options.clone())
        .await
        .unwrap();
    let listen: String = sqlx::query_scalar("show listen_addresses")
        .fetch_one(&normal)
        .await
        .unwrap();
    assert!(listen.is_empty());

    sqlx::query("alter table accounts add column role text not null default 'user', add column routing_enabled bool")
        .execute(&normal).await.unwrap();
    let flags = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|db, _| {
            Box::pin(async move {
                sqlx::query("set default_transaction_read_only = on")
                    .execute(db)
                    .await?;
                Ok(())
            })
        })
        .connect_with(fixture_options)
        .await
        .unwrap();
    for (segment, key, routing, failure) in [
        ("v2ray", "fixture-authoritative-v2ray", Some(true), false),
        ("happ", "fixture-authoritative-happ", Some(true), false),
        ("happ", "fixture-authoritative-off", Some(false), false),
        ("happ", "fixture-authoritative-null", None, false),
        ("happ", "fixture-authoritative-fails", Some(true), true),
    ] {
        sqlx::query("update accounts set routing_enabled=$1 where id=1")
            .bind(routing)
            .execute(&normal)
            .await
            .unwrap();
        sqlx::query("insert into subscription_tokens(token,client_id,enabled) values($1,10,true)")
            .bind(key)
            .execute(&normal)
            .await
            .unwrap();
        let trace = Trace::default();
        let count = Arc::new(AtomicUsize::new(0));
        let metadata = AuthoritativeHappMetadata::new(
            ApprovedRoute {
                trace: trace.clone(),
                fail: failure,
            },
            Inputs(count.clone()),
            overrides.clone(),
        );
        let effects = SubscriptionHttpEffects {
            metadata: SqlxHappMetadataPolicy::new(&flags, metadata),
            delivery: Effects {
                trace: trace.clone(),
                failure: "",
            },
        };
        let app = text_subscription_router(SqlxSubscriptionPorts::from_primary(
            normal.clone(),
            Scope {
                expected_fixture_key: key,
                trace: trace.clone(),
            },
            effects,
        ));
        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/sub/{key}/{segment}"))
                    .header("hwid", "fixture-device")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.headers()["cache-control"], "no-store");
        let routes = trace
            .lock()
            .unwrap()
            .iter()
            .filter(|x| **x == "approved-route")
            .count();
        let want_routing = routing == Some(true);
        assert_eq!(
            routes,
            if failure {
                1
            } else if want_routing && segment == "happ" {
                2
            } else {
                usize::from(want_routing)
            }
        );
        if failure {
            assert_eq!(response.status().as_u16(), 500);
            assert!(response.headers().get("announce").is_none());
            assert!(response.headers().get("routing").is_none());
            assert_eq!(count.load(Ordering::SeqCst), 0);
        } else {
            assert_eq!(response.status().as_u16(), 200);
            assert_eq!(response.headers()["announce"], expected);
            assert_eq!(response.headers()["providerid"], "fixture-provider");
            assert_eq!(
                response.headers()["routing-enable"],
                if want_routing { "1" } else { "0" }
            );
            assert_eq!(response.headers().contains_key("routing"), want_routing);
            let body = to_bytes(response.into_body(), 4096).await.unwrap();
            assert_eq!(
                body.starts_with(b"happ://routing/onadd/Zml4dHVyZQ==\n"),
                segment == "happ" && want_routing
            );
            assert_eq!(count.load(Ordering::SeqCst), 2);
        }
    }
    flags.close().await;
    normal.close().await;
}

fn authoritative_fixture_options() -> PgConnectOptions {
    let lab = PathBuf::from(
        std::env::var_os("VPN_PANEL_HAPP_HTTP_LAB").expect("disposable Happ fixture"),
    )
    .canonicalize()
    .unwrap();
    assert_eq!(lab.parent().unwrap(), std::path::Path::new("/tmp"));
    assert!(lab
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("bezvpn-happ-http."));
    assert!(lab.join(".bezvpn-happ-http-fixture").is_file());
    let socket = lab.join("socket");
    assert!(std::fs::metadata(socket.join(".s.PGSQL.55448"))
        .unwrap()
        .file_type()
        .is_socket());
    PgConnectOptions::new_without_pgpass()
        .socket(socket)
        .port(55448)
        .username("fixture_owner")
        .database("postgres")
        .ssl_mode(PgSslMode::Disable)
        .application_name("subscription-happ-isolated-http")
}
