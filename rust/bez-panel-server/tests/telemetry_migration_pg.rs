#![cfg(all(feature = "subscription-pg-sqlx", unix))]

use bez_panel_server::telemetry_migration::migrate_telemetry_schema;
use sqlx::{
    postgres::{PgConnectOptions, PgSslMode},
    Connection, PgConnection,
};
use std::{
    ffi::OsStr,
    os::unix::{
        ffi::OsStrExt,
        fs::{FileTypeExt, MetadataExt},
    },
    path::{Path, PathBuf},
};

const EVENT_COLUMNS: &[&str] = &[
    "event_id",
    "run_id",
    "sequence",
    "event_timestamp",
    "event_type",
    "profile",
    "target_id",
    "client",
    "access_method",
    "wire_method",
    "host_role",
    "network_class",
    "endpoint_id",
    "stage",
    "payload",
    "received_at",
];
const RUN_COLUMNS: &[&str] = &[
    "run_id",
    "profile",
    "target_id",
    "client",
    "access_method",
    "wire_method",
    "host_role",
    "network_class",
    "engine",
    "status",
    "summary",
    "artifact_url",
    "started_at",
    "finished_at",
    "last_event_at",
    "received_at",
];
const INDEXES: &[(&str, &str)] = &[
    ("vpn_test_events_run_sequence_idx", "(run_id, sequence)"),
    ("vpn_test_events_received_idx", "(received_at DESC)"),
    ("vpn_test_runs_started_idx", "(started_at DESC)"),
    (
        "vpn_test_runs_filter_idx",
        "(network_class, target_id, profile, status, started_at DESC)",
    ),
    (
        "vpn_test_events_matrix_idx",
        "(client, access_method, wire_method, endpoint_id, event_timestamp DESC)",
    ),
    (
        "vpn_test_runs_matrix_idx",
        "(client, access_method, wire_method, host_role, started_at DESC)",
    ),
];

// No connection options may be inherited from libpq/SQLx environment
// defaults. The real adapter checks only names; it discards all values.
fn allowed_env_name(name: &OsStr) -> bool {
    !name.as_bytes().starts_with(b"PG")
}

#[derive(Clone, Copy)]
enum FixtureKind {
    Directory,
    Marker,
    Socket,
}

fn owned_fixture_metadata(metadata: &std::fs::Metadata, owner: u32, kind: FixtureKind) -> bool {
    if metadata.uid() != owner {
        return false;
    }
    match kind {
        FixtureKind::Directory => metadata.is_dir() && metadata.mode() & 0o7777 == 0o700,
        FixtureKind::Marker => {
            metadata.is_file() && metadata.mode() & 0o7777 == 0o600 && metadata.nlink() == 1
        }
        FixtureKind::Socket => metadata.file_type().is_socket(),
    }
}

fn effective_uid() -> u32 {
    // Test harness only. A fixed executable and cleared environment avoid
    // external configuration and do not read credentials or identity files.
    let output = std::process::Command::new("/usr/bin/id")
        .arg("-u")
        .env_clear()
        .output()
        .unwrap();
    assert!(output.status.success());
    std::str::from_utf8(&output.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

fn fixture_socket(provided: &Path, port: u16, owner: u32) -> PathBuf {
    assert_ne!(port, 0, "disposable fixture port is required");
    let root = Path::new("/tmp").canonicalize().unwrap();
    let name = provided.file_name().expect("direct fixture directory");
    assert!(name.as_bytes().starts_with(b"bezvpn-telemetry-ddl-"));
    let expected = root.join(name);
    // Allow the platform's /tmp alias, but no nested paths, traversal or
    // alternate direct directory. Do not follow a symlink in the leaf.
    assert!(provided == Path::new("/tmp").join(name).as_path() || provided == expected.as_path());
    let meta = std::fs::symlink_metadata(provided).unwrap();
    assert!(owned_fixture_metadata(&meta, owner, FixtureKind::Directory));
    assert_eq!(provided.canonicalize().unwrap(), expected);
    let canonical_meta = std::fs::symlink_metadata(&expected).unwrap();
    assert!(owned_fixture_metadata(
        &canonical_meta,
        owner,
        FixtureKind::Directory
    ));
    assert_eq!(
        (meta.dev(), meta.ino()),
        (canonical_meta.dev(), canonical_meta.ino())
    );
    let marker = std::fs::symlink_metadata(expected.join(".vpn-panel-disposable-fixture")).unwrap();
    assert!(owned_fixture_metadata(&marker, owner, FixtureKind::Marker));
    let socket = std::fs::symlink_metadata(expected.join(format!(".s.PGSQL.{port}"))).unwrap();
    assert!(owned_fixture_metadata(&socket, owner, FixtureKind::Socket));
    expected
}

#[test]
fn rejects_pg_environment_names_without_values() {
    for name in [
        "PGPASSWORD",
        "PGOPTIONS",
        "PGSSLMODE",
        "PGSSLROOTCERT",
        "PGHOST",
        "PGPORT",
        "PGDATABASE",
        "PGAPPNAME",
        "PG",
    ] {
        assert!(!allowed_env_name(OsStr::new(name)));
    }
    assert!(allowed_env_name(OsStr::new(
        "BEZVPN_TELEMETRY_DDL_TEST_PORT"
    )));
    assert!(allowed_env_name(OsStr::new("HOME")));
}

#[test]
fn rejects_unsafe_fixture_metadata() {
    use std::fs::{symlink_metadata, DirBuilder, OpenOptions};
    use std::os::unix::fs::{symlink, DirBuilderExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::net::UnixListener;
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let dir = Path::new("/tmp").join(format!(
        "bezvpn-telemetry-ddl-meta-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let _cleanup = Cleanup(dir.clone());
    let owner = symlink_metadata(&dir).unwrap().uid();
    assert!(owned_fixture_metadata(
        &symlink_metadata(&dir).unwrap(),
        owner,
        FixtureKind::Directory
    ));
    assert!(!owned_fixture_metadata(
        &symlink_metadata(&dir).unwrap(),
        owner ^ 1,
        FixtureKind::Directory
    ));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!owned_fixture_metadata(
        &symlink_metadata(&dir).unwrap(),
        owner,
        FixtureKind::Directory
    ));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let marker = dir.join("marker");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&marker)
        .unwrap();
    assert!(owned_fixture_metadata(
        &symlink_metadata(&marker).unwrap(),
        owner,
        FixtureKind::Marker
    ));
    let link = dir.join("link");
    symlink(&marker, &link).unwrap();
    assert!(!owned_fixture_metadata(
        &symlink_metadata(&link).unwrap(),
        owner,
        FixtureKind::Marker
    ));
    let hard = dir.join("hard");
    std::fs::hard_link(&marker, &hard).unwrap();
    assert!(!owned_fixture_metadata(
        &symlink_metadata(&marker).unwrap(),
        owner,
        FixtureKind::Marker
    ));
    std::fs::remove_file(hard).unwrap();
    std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!owned_fixture_metadata(
        &symlink_metadata(&marker).unwrap(),
        owner,
        FixtureKind::Marker
    ));
    let socket = dir.join("socket");
    let _listener = UnixListener::bind(&socket).unwrap();
    assert!(owned_fixture_metadata(
        &symlink_metadata(&socket).unwrap(),
        owner,
        FixtureKind::Socket
    ));
    assert!(!owned_fixture_metadata(
        &symlink_metadata(&marker).unwrap(),
        owner,
        FixtureKind::Socket
    ));
}

async fn fixture() -> PgConnection {
    // No DATABASE_URL, password, pgpass or TCP fallback. Refuse inherited
    // PostgreSQL defaults before constructing PgConnectOptions.
    assert!(
        std::env::vars_os().all(|(name, _)| allowed_env_name(&name)),
        "inherited PostgreSQL environment is forbidden"
    );
    let provided = PathBuf::from(
        std::env::var_os("BEZVPN_TELEMETRY_DDL_TEST_SOCKET").expect("private disposable socket"),
    );
    let port: u16 = std::env::var("BEZVPN_TELEMETRY_DDL_TEST_PORT")
        .unwrap()
        .parse()
        .unwrap();
    let socket = fixture_socket(&provided, port, effective_uid());
    let opts = PgConnectOptions::new_without_pgpass()
        .socket(socket)
        .port(port)
        .username("fixture_owner")
        .database("postgres")
        .ssl_mode(PgSslMode::Disable)
        .application_name("bezvpn-telemetry-ddl-test");
    let mut conn = PgConnection::connect_with(&opts).await.unwrap();
    let listen: String = sqlx::query_scalar("SHOW listen_addresses")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert!(listen.is_empty(), "fixture must have no TCP listener");
    let role: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(role, "fixture_owner");
    conn
}

async fn assert_schema(conn: &mut PgConnection, upgraded: bool) {
    for (table, expected) in [
        ("vpn_test_events", EVENT_COLUMNS),
        ("vpn_test_runs", RUN_COLUMNS),
    ] {
        let mut columns: Vec<String> = sqlx::query_scalar("SELECT column_name::text FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=$1 ORDER BY ordinal_position").bind(table).fetch_all(&mut *conn).await.unwrap();
        // ALTER appends the four fields on an old schema; logical consumers
        // use names, so fresh and upgraded schemas need the same column set.
        let mut expected = expected.to_vec();
        if upgraded {
            columns.sort();
            expected.sort_unstable();
        }
        assert_eq!(
            columns,
            expected
                .iter()
                .map(|name| name.to_string())
                .collect::<Vec<_>>(),
            "{table}"
        );
        for (name, value) in [
            ("client", "xray"),
            ("access_method", "socks-proxy"),
            ("wire_method", "wire-internal"),
            ("host_role", "server-100"),
        ] {
            let (kind, nullable, default): (String, String, Option<String>) = sqlx::query_as("SELECT data_type::text,is_nullable::text,column_default::text FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=$1 AND column_name=$2").bind(table).bind(name).fetch_one(&mut *conn).await.unwrap();
            assert_eq!(kind, "text");
            assert_eq!(nullable, "NO");
            assert_eq!(
                default.as_deref(),
                Some(format!("'{value}'::text").as_str())
            );
        }
    }
    for (name, columns) in INDEXES {
        let def: String = sqlx::query_scalar(
            "SELECT indexdef FROM pg_indexes WHERE schemaname=current_schema() AND indexname=$1",
        )
        .bind(*name)
        .fetch_one(&mut *conn)
        .await
        .unwrap();
        assert!(def.ends_with(&format!(" USING btree {columns}")), "{def}");
    }
    let constraints: Vec<String> = sqlx::query_scalar("SELECT pg_get_constraintdef(c.oid) FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid JOIN pg_namespace n ON n.oid=t.relnamespace WHERE n.nspname=current_schema() AND t.relname IN ('vpn_test_events','vpn_test_runs') AND c.contype IN ('p','u') ORDER BY 1").fetch_all(&mut *conn).await.unwrap();
    assert_eq!(
        constraints,
        vec![
            "PRIMARY KEY (event_id)",
            "PRIMARY KEY (run_id)",
            "UNIQUE (run_id, sequence)"
        ]
    );
}

// Deliberately synthetic old shape (the eight columns absent), not a claim
// about a currently installed database. Seed values are fictional.
const OLD: &str = r#"
CREATE TABLE vpn_test_events (
    event_id text primary key, run_id text not null, sequence integer not null,
    event_timestamp timestamptz not null, event_type text not null, profile text not null,
    target_id text not null, network_class text not null, endpoint_id text, stage text,
    payload jsonb not null default '{}', received_at timestamptz not null default now(),
    unique(run_id, sequence)
);
CREATE TABLE vpn_test_runs (
    run_id text primary key, profile text not null, target_id text not null,
    network_class text not null, engine text, status text not null default 'running',
    summary jsonb not null default '{}', artifact_url text, started_at timestamptz not null,
    finished_at timestamptz, last_event_at timestamptz not null,
    received_at timestamptz not null default now()
);
"#;
const SEED: &str = r#"
INSERT INTO vpn_test_events(event_id,run_id,sequence,event_timestamp,event_type,profile,target_id,network_class,payload,received_at)
VALUES ('evt-fixture','run-fixture',7,'2020-01-02T03:04:05Z','fixture','fixture','fixture','fixture','{"preserve":7}','2020-01-02T03:04:05Z');
INSERT INTO vpn_test_runs(run_id,profile,target_id,network_class,status,summary,started_at,last_event_at,received_at)
VALUES ('run-fixture','fixture','fixture','fixture','finished','{"preserve":8}','2020-01-02T03:04:05Z','2020-01-02T03:05:05Z','2020-01-02T03:05:05Z');
"#;

async fn assert_rows(conn: &mut PgConnection, changed: bool) {
    let events: i64 = sqlx::query_scalar("SELECT count(*) FROM vpn_test_events WHERE event_id='evt-fixture' AND run_id='run-fixture' AND sequence=7 AND payload='{\"preserve\":7}'::jsonb AND event_timestamp='2020-01-02T03:04:05Z'::timestamptz AND received_at='2020-01-02T03:04:05Z'::timestamptz").fetch_one(&mut *conn).await.unwrap();
    let runs: i64 = sqlx::query_scalar("SELECT count(*) FROM vpn_test_runs WHERE run_id='run-fixture' AND status='finished' AND summary='{\"preserve\":8}'::jsonb AND started_at='2020-01-02T03:04:05Z'::timestamptz AND last_event_at='2020-01-02T03:05:05Z'::timestamptz AND received_at='2020-01-02T03:05:05Z'::timestamptz").fetch_one(&mut *conn).await.unwrap();
    assert_eq!((events, runs), (1, 1));
    for table in ["vpn_test_events", "vpn_test_runs"] {
        let fields: (String, String, String, String) = sqlx::query_as(&format!(
            "SELECT client,access_method,wire_method,host_role FROM {table}"
        ))
        .fetch_one(&mut *conn)
        .await
        .unwrap();
        let expected = if changed {
            (
                "fixture-client",
                "fixture-access",
                "fixture-wire",
                "fixture-host",
            )
        } else {
            ("xray", "socks-proxy", "wire-internal", "server-100")
        };
        assert_eq!(
            fields,
            (
                expected.0.into(),
                expected.1.into(),
                expected.2.into(),
                expected.3.into()
            )
        );
    }
}

async fn exercise(conn: &mut PgConnection, upgraded: bool) {
    if upgraded {
        sqlx::raw_sql(OLD).execute(&mut *conn).await.unwrap();
        sqlx::raw_sql(SEED).execute(&mut *conn).await.unwrap();
    }
    migrate_telemetry_schema(conn).await.unwrap();
    assert_schema(conn, upgraded).await;
    if !upgraded {
        sqlx::raw_sql(SEED).execute(&mut *conn).await.unwrap();
    }
    assert_rows(conn, false).await;
    for table in ["vpn_test_events", "vpn_test_runs"] {
        sqlx::query(&format!("UPDATE {table} SET client='fixture-client',access_method='fixture-access',wire_method='fixture-wire',host_role='fixture-host'")).execute(&mut *conn).await.unwrap();
    }
    migrate_telemetry_schema(conn).await.unwrap();
    assert_schema(conn, upgraded).await;
    assert_rows(conn, true).await;
    let unique = sqlx::query("INSERT INTO vpn_test_events(event_id,run_id,sequence,event_timestamp,event_type,profile,target_id,network_class) VALUES ('evt-duplicate','run-fixture',7,now(),'fixture','fixture','fixture','fixture')").execute(&mut *conn).await.unwrap_err();
    assert_eq!(
        unique.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("23505")
    );
}

#[tokio::test]
#[ignore = "requires fresh socket-only disposable PostgreSQL fixture"]
async fn fresh_old_repeat_and_rollback() {
    let mut conn = fixture().await;
    sqlx::raw_sql(
        "CREATE SCHEMA fixture_telemetry_fresh; SET search_path=fixture_telemetry_fresh;",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    exercise(&mut conn, false).await;
    sqlx::raw_sql("CREATE SCHEMA fixture_telemetry_old; SET search_path=fixture_telemetry_old;")
        .execute(&mut conn)
        .await
        .unwrap();
    exercise(&mut conn, true).await;

    // Existing incompatible runs table causes the later started_at index
    // statement to fail; earlier CREATE/INDEX operations must roll back.
    sqlx::raw_sql("CREATE SCHEMA fixture_telemetry_rollback; SET search_path=fixture_telemetry_rollback; CREATE TABLE vpn_test_runs(run_id text primary key); INSERT INTO vpn_test_runs VALUES ('preserve');").execute(&mut conn).await.unwrap();
    assert!(migrate_telemetry_schema(&mut conn).await.is_err());
    let created: Option<String> = sqlx::query_scalar("SELECT to_regclass('vpn_test_events')::text")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(created, None);
    let surviving: String = sqlx::query_scalar("SELECT run_id FROM vpn_test_runs")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(surviving, "preserve");
}
