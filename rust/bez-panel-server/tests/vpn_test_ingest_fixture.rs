#![cfg(all(unix, feature = "subscription-pg-sqlx"))]
use bez_panel_server::vpn_test_ingest_fixture::{Error, FixtureWriter, Outcome};
use serde_json::{json, Value};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
    PgPool,
};
use std::{
    os::unix::fs::FileTypeExt,
    path::{Path, PathBuf},
    time::Duration,
};

async fn connect(role: &str) -> PgPool {
    let root = PathBuf::from(std::env::var_os("BEZVPN_TELEMETRY_FIXTURE_ROOT").unwrap())
        .canonicalize()
        .unwrap();
    assert_eq!(root.parent(), Some(Path::new("/tmp")));
    assert!(root
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("bezvpn-telemetry-pg."));
    assert!(root.join(".bezvpn-disposable-telemetry-pg").is_file());
    let sock = root.join("s");
    assert!(std::fs::symlink_metadata(sock.join(".s.PGSQL.55453"))
        .unwrap()
        .file_type()
        .is_socket());
    PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(3))
        .connect_with(
            PgConnectOptions::new_without_pgpass()
                .socket(sock)
                .port(55453)
                .username(role)
                .database("telemetry_fixture")
                .ssl_mode(PgSslMode::Disable),
        )
        .await
        .unwrap()
}
fn event(run: &str, id: &str, seq: i32, kind: &str, payload: Value) -> Value {
    json!({"schemaVersion":1,"eventId":id,"runId":run,"sequence":seq,"timestamp":format!("2026-01-01T10:00:{:02}Z",seq),
    "type":kind,"profile":"quick","target":{"id":"fixture","networkClass":"lan","client":"xray","accessMethod":"http-proxy","wireMethod":"wire-internal","hostRole":"mac"},"payload":payload})
}
#[tokio::test]
#[ignore = "explicit disposable Unix PostgreSQL fixture"]
async fn atomic_event_and_run_ledger_rejects_conflicting_replay() {
    let pool = connect("telemetry_fixture_writer").await;
    let observer = connect("telemetry_fixture_reader").await;
    assert!(matches!(
        FixtureWriter::admit(observer.clone(), Path::new("/fixture")).await,
        Err(Error::Scope)
    ));
    let writer = FixtureWriter::admit(pool, Path::new("/fixture"))
        .await
        .unwrap();
    let start = event(
        "run-one",
        "e1",
        1,
        "run_started",
        json!({"engine":"fixture"}),
    );
    assert_eq!(writer.apply(&start).await.unwrap(), Outcome::Recorded);
    let sample = event(
        "run-one",
        "e2",
        2,
        "endpoint_finished",
        json!({"eligible":true}),
    );
    let (a, b) = tokio::join!(writer.apply(&sample), writer.apply(&sample));
    let (a, b) = (a.unwrap(), b.unwrap());
    assert!(matches!(
        (a, b),
        (Outcome::Recorded, Outcome::Replay) | (Outcome::Replay, Outcome::Recorded)
    ));
    let finish = event("run-one", "e3", 3, "run_finished", json!({}));
    assert_eq!(writer.apply(&finish).await.unwrap(), Outcome::Recorded);
    let snapshot = || async {
        sqlx::query_as::<_,(i64,String,String,String,bool)>("select (select count(*) from vpn_test_events where run_id='run-one'),status,summary::text,engine,finished_at=last_event_at from vpn_test_runs where run_id='run-one'").fetch_one(&observer).await.unwrap()
    };
    let before = snapshot().await;
    assert_eq!(
        (before.0, before.1.as_str(), before.3.as_str(), before.4),
        (3, "passed", "fixture", true)
    );
    assert_eq!(
        serde_json::from_str::<Value>(&before.2).unwrap(),
        json!({"total":1,"eligible":1,"errors":0})
    );
    assert_eq!(writer.apply(&finish).await.unwrap(), Outcome::Replay);
    let mut conflicting = finish.clone();
    conflicting["payload"]["summary"] = json!({"errors":99});
    assert_eq!(
        writer.apply(&conflicting).await.unwrap_err(),
        Error::Conflict
    );
    let mut same_sequence = finish.clone();
    same_sequence["eventId"] = json!("another-id");
    assert_eq!(
        writer.apply(&same_sequence).await.unwrap_err(),
        Error::Conflict
    );
    let mut same_id = finish.clone();
    same_id["runId"] = json!("another-run");
    assert_eq!(writer.apply(&same_id).await.unwrap_err(), Error::Conflict);
    assert_eq!(snapshot().await, before);
    let other_count = sqlx::query_scalar::<_, i64>(
        "select count(*) from vpn_test_runs where run_id='another-run'",
    )
    .fetch_one(&observer)
    .await
    .unwrap();
    assert_eq!(other_count, 0);
    let fault = event(
        "fixture-reject",
        "must-rollback",
        1,
        "run_started",
        json!({}),
    );
    assert_eq!(writer.apply(&fault).await.unwrap_err(), Error::Unavailable);
    let residue = sqlx::query_scalar::<_, i64>(
        "select count(*) from vpn_test_events where event_id='must-rollback'",
    )
    .fetch_one(&observer)
    .await
    .unwrap();
    assert_eq!(residue, 0);
}
