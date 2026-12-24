#![cfg(feature = "subscription-pg-sqlx")]

use bez_panel_server::{
    subscription_pg_port::{PgAdmissionError, SubscriptionPgPort, ASSIGNED_ENDPOINTS_SQL},
    subscription_sqlx::{ExistingScopePolicy, SqlxSubscriptionDriver},
    subscription_token::{resolve_serving_bundle, EndpointScope},
};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
    PgPool,
};
use std::{os::unix::fs::FileTypeExt, path::PathBuf, time::Duration};

struct FixtureScope;

impl ExistingScopePolicy for FixtureScope {
    type Endpoint = ();

    async fn load_ordered(
        &self,
        pool: &PgPool,
        sql: &'static str,
        client_id: &str,
        scope: EndpointScope,
    ) -> Result<Vec<()>, sqlx::Error> {
        assert_eq!(sql, ASSIGNED_ENDPOINTS_SQL);
        let scope = match scope {
            EndpointScope::All => "all",
            EndpointScope::Working => "working",
        };
        // Test the production port's typed assignment call through actual PG,
        // not full service ranking or commercial policy.
        let _: String = sqlx::query_scalar(
            "select endpoint_scope from fixture_scope where client_id::text=$1 and endpoint_scope=$2",
        ).bind(client_id).bind(scope).fetch_one(pool).await?;
        Ok(vec![])
    }
}

fn fixture_options() -> PgConnectOptions {
    let lab =
        PathBuf::from(std::env::var_os("VPN_PANEL_SQLX_TEST_LAB").expect("disposable fixture lab"))
            .canonicalize()
            .unwrap();
    let socket = PathBuf::from(
        std::env::var_os("VPN_PANEL_SQLX_TEST_SOCKET").expect("private fixture socket"),
    )
    .canonicalize()
    .unwrap();
    let port: u16 = std::env::var("VPN_PANEL_SQLX_TEST_PORT")
        .unwrap()
        .parse()
        .unwrap();
    assert!(lab.starts_with("/mnt/seagate-exos-6tb/gptadmin-mcp-qa-20261209/.tmp"));
    assert!(socket.starts_with(&lab));
    assert!(std::fs::metadata(socket.join(format!(".s.PGSQL.{port}")))
        .unwrap()
        .file_type()
        .is_socket());
    assert!(socket.join(".vpn-panel-disposable-fixture").is_file());
    PgConnectOptions::new_without_pgpass()
        .socket(socket)
        .port(port)
        .username("fixture_owner")
        .database("postgres")
        // The socket-only disposable fixture uses peer-local transport.
        // This is never used to configure the production pool.
        .ssl_mode(PgSslMode::Disable)
        .application_name("vpn-panel-disposable-sqlx")
}

#[tokio::test]
#[ignore = "requires freshly seeded disposable PostgreSQL Unix socket"]
async fn real_sqlx_driver_matches_disposable_pg_token_contract() {
    let opts = fixture_options();
    let normal = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(2))
        .connect_with(opts.clone())
        .await
        .unwrap();
    let restricted = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(2))
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE fixture_no_select")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with(opts)
        .await
        .unwrap();
    let empty: String = sqlx::query_scalar("show listen_addresses")
        .fetch_one(&normal)
        .await
        .unwrap();
    assert!(empty.is_empty(), "fixture must have no TCP listener");
    let store = SubscriptionPgPort(SqlxSubscriptionDriver::from_primary(
        normal.clone(),
        FixtureScope,
    ));
    let restricted_store = SubscriptionPgPort(SqlxSubscriptionDriver::from_primary(
        restricted.clone(),
        FixtureScope,
    ));
    for (key, outcome, touched) in [
        ("fixture-known", Ok(true), Some(true)),
        ("fixture-missing", Ok(false), None),
        ("fixture-disabled-token", Ok(false), Some(false)),
        ("fixture-disabled-client", Ok(false), Some(false)),
        ("fixture-disabled-account", Ok(false), Some(false)),
        (
            "fixture-lookup-fails",
            Err(PgAdmissionError::Lookup),
            Some(false),
        ),
        (
            "fixture-touch-fails",
            Err(PgAdmissionError::Touch),
            Some(false),
        ),
        (
            "fixture-scope-fails",
            Err(PgAdmissionError::Scope),
            Some(true),
        ),
    ] {
        let adapter = if key == "fixture-lookup-fails" {
            &restricted_store
        } else {
            &store
        };
        let observed = resolve_serving_bundle(adapter, key)
            .await
            .map(|row| row.is_some());
        assert_eq!(observed, outcome, "{key}");
        let got: Option<bool> = sqlx::query_scalar(
            "select last_used_at <> '2000-01-01 UTC'::timestamptz from subscription_tokens where token=$1",
        ).bind(key).fetch_optional(&normal).await.unwrap();
        assert_eq!(got, touched, "{key}");
        println!("PG + SQLx PASS {key}");
    }
    restricted.close().await;
    normal.close().await;
}
