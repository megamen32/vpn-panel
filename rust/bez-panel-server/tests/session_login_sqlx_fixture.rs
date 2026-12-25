#![cfg(all(unix, feature = "subscription-pg-sqlx"))]

use axum::{body::Body, http::{header, Request, StatusCode}, Router};
use bez_panel_server::{
    credential_sqlx::{SecureSessionTokenSource, SqlxCredentialAuthority, VettedPasswordVerification},
    session_admission::{issue_session, Role, SessionIssue},
    session_issuance_sqlx::SqlxSessionIssuer,
    session_login_http::{mount_session_logins, SessionLoginService},
};
use sqlx::{postgres::{PgConnectOptions, PgPoolOptions, PgSslMode}, ConnectOptions};
use std::{fs, os::unix::fs::FileTypeExt, path::PathBuf, sync::{Arc, Mutex}, time::Duration};
use tower::ServiceExt;

#[derive(Clone, Default)]
struct FixtureEvents(Arc<Mutex<Vec<&'static str>>>);
impl VettedPasswordVerification for FixtureEvents {
    type Error = ();
    async fn verify(&self, supplied: &str, hash: &str) -> Result<bool, ()> {
        self.0.lock().unwrap().push("verify-fixture");
        Ok(supplied == "fixture-only" && hash == "opaque-fixture-marker")
    }
    async fn verify_dummy(&self, _: &str) -> Result<(), ()> {
        self.0.lock().unwrap().push("dummy-fixture");
        Ok(())
    }
}
impl SecureSessionTokenSource for FixtureEvents {
    type Error = ();
    fn generate(&self, bytes: usize) -> Result<String, ()> {
        assert_eq!(bytes, 36);
        self.0.lock().unwrap().push("generate-fixture");
        Ok("F".repeat(48))
    }
}
type Issuer = SqlxSessionIssuer<SqlxCredentialAuthority<FixtureEvents, FixtureEvents>>;
#[derive(Clone)]
struct TestOnlyLogin(Arc<Issuer>);
impl SessionLoginService for TestOnlyLogin {
    async fn issue(&self, role: Role, login: &str, password: &str) -> Result<SessionIssue, ()> {
        issue_session(self.0.as_ref(), role, login, password).await.map_err(|_| ())
    }
}

const SEED: &str = r#"
do $fixture$
begin
  if inet_server_addr() is not null or current_setting('listen_addresses') <> '' then
    raise exception 'not an isolated fixture';
  end if;
  perform set_config('search_path', 'pg_temp', false);
  perform set_config('TimeZone', 'UTC', false);
  create temporary table accounts(id bigint primary key, login text not null, role text not null, enabled boolean not null, password_hash text not null);
  create temporary table sessions(id text primary key, account_id bigint not null check (account_id <> 3), expires_at timestamptz not null);
  insert into accounts values (1,'customer','user',true,'opaque-fixture-marker'),
      (2,'disabled','user',false,'opaque-fixture-marker'), (3,'store-error','user',true,'opaque-fixture-marker');
end;
$fixture$ language plpgsql;
"#;

#[tokio::test]
#[ignore = "requires an explicitly scoped disposable PostgreSQL Unix socket"]
async fn trusted_sqlx_shape_issues_exact_role_session_only_after_real_insert() {
    let lab = fs::canonicalize(PathBuf::from(std::env::var_os("BEZ_PANEL_LOGIN_TEST_LAB").unwrap())).unwrap();
    assert!(lab.starts_with("/var/tmp") && lab.file_name().unwrap().to_string_lossy().starts_with("bezvpn-p4-native-login."));
    let socket = fs::canonicalize(lab.join("fixture-socket")).unwrap();
    assert!(socket.starts_with(&lab));
    assert!(fs::metadata(socket.join(".s.PGSQL.55483")).unwrap().file_type().is_socket());
    assert!(socket.join(".disposable-bezvpn-login-fixture").is_file());
    let options = PgConnectOptions::new_without_pgpass().socket(socket).port(55483)
        .username("fixture_owner").database("postgres").ssl_mode(PgSslMode::Disable).disable_statement_logging();
    let pool = PgPoolOptions::new().max_connections(1).acquire_timeout(Duration::from_secs(3))
        .after_connect(|conn, _| Box::pin(async move { sqlx::query(SEED).execute(conn).await?; Ok(()) }))
        .connect_with(options).await.unwrap();
    let fixture = FixtureEvents::default();
    let authority = SqlxCredentialAuthority::from_primary(pool.clone(), fixture.clone(), fixture.clone());
    let issuer = TestOnlyLogin(Arc::new(SqlxSessionIssuer::from_pool(pool.clone(), authority)));
    let app = mount_session_logins(Router::new(), issuer);
    for (role, login, password, expected, effects) in [
        ("admin", "customer", "fixture-only", StatusCode::UNAUTHORIZED, &["dummy-fixture"][..]),
        ("user", "disabled", "fixture-only", StatusCode::UNAUTHORIZED, &["dummy-fixture"][..]),
        ("user", "customer", "fixture-wrong", StatusCode::UNAUTHORIZED, &["verify-fixture"][..]),
        ("user", "store-error", "fixture-only", StatusCode::INTERNAL_SERVER_ERROR, &["verify-fixture", "generate-fixture"][..]),
        ("user", "customer", "fixture-only", StatusCode::FOUND, &["verify-fixture", "generate-fixture"][..]),
    ] {
        let response = app.clone().oneshot(Request::post(format!("/api/{role}/login"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("login={login}&password={password}"))).unwrap()).await.unwrap();
        assert_eq!(response.status(), expected);
        assert_eq!(response.headers().contains_key(header::SET_COOKIE), expected == StatusCode::FOUND);
        assert_eq!(fixture.0.lock().unwrap().drain(..).collect::<Vec<_>>(), effects);
    }
    let rows: Vec<(i64, bool)> = sqlx::query_as(
        "select account_id, expires_at > now() + interval '29 days' and expires_at <= now() + interval '30 days' from sessions",
    ).fetch_all(&pool).await.unwrap();
    assert_eq!(rows, [(1, true)]);
    pool.close().await;
}
