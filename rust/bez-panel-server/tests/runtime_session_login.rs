#![cfg(all(unix, feature = "native-login-runtime"))]

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    Router,
};
use bez_panel_server::runtime_session_login::{mount_scoped_session_login, LoginRuntimeError};
use serde_json::Value;
use sqlx::{postgres::{PgConnectOptions, PgPoolOptions, PgSslMode}, ConnectOptions, PgPool};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    os::unix::fs::FileTypeExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};
use tower::ServiceExt;

#[path = "runtime_session_login/account_journey.rs"]
mod account_journey;
#[path = "runtime_session_login/account_bundle.rs"]
mod account_bundle;

async fn pool(socket: &Path, actor: &str) -> PgPool {
    let options = PgConnectOptions::new_without_pgpass()
        .socket(socket).port(55489).username(actor).database("postgres")
        .ssl_mode(PgSslMode::Disable).disable_statement_logging();
    PgPoolOptions::new().max_connections(1).acquire_timeout(Duration::from_secs(3))
        .connect_with(options).await.unwrap()
}

struct Staged(Child);

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn verify_package(bundle: &Path) {
    // The existing loose fixture-bundle path is retained for isolated Rust
    // tests. An exact native release stage additionally proves its provenance.
    let Ok(expected) = std::env::var("BEZ_PANEL_EXPECTED_NATIVE_PACKAGE_COMMIT") else {
        return;
    };
    assert!(
        expected.len() == 40
            && expected
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
    let receipt = fs::read_to_string(bundle.join("source.receipt")).unwrap();
    let source = format!("source_commit={expected}");
    assert!(receipt.lines().any(|line| line == source));
    assert!(receipt
        .lines()
        .any(|line| line == "features=subscription-pg-sqlx,native-login-runtime,native-install-grants"));
    let checksums = fs::read_to_string(bundle.join("SHA256SUMS")).unwrap();
    let names = checksums
        .lines()
        .map(|line| line.split_once("  ").unwrap().1)
        .collect::<Vec<_>>();
    assert_eq!(names, ["bin/bez-panel-server", "start", "source.receipt"]);
    let checked = Command::new("/usr/bin/sha256sum")
        .current_dir(bundle)
        .env_clear()
        .args(["--strict", "--check", "SHA256SUMS"])
        .output()
        .unwrap();
    assert!(
        checked.status.success(),
        "native staging artifact checksum did not verify"
    );
}

fn start_installed(lab: &Path, socket: &Path) -> (Staged, String) {
    let bundle = fs::canonicalize(lab.join("fixture-bundle")).unwrap();
    assert!(bundle.starts_with(lab));
    let launcher = bundle.join("start");
    assert!(launcher.is_file() && !launcher.is_symlink());
    let binary = bundle.join("bin/bez-panel-server");
    assert!(binary.is_file() && !binary.is_symlink());
    verify_package(&bundle);
    let configuration = serde_json::json!({
        "socket": socket, "port": 55489, "user": "fixture_login", "database": "postgres"
    }).to_string();
    let mut child = Staged(Command::new(launcher)
        .env_clear().env("PATH", "").env("BEZ_TEST_RUNTIME_LOGIN_PG", configuration)
        .current_dir(lab)
        .args(["0", "https://panel.example.test", "--session-login-pg-env", "BEZ_TEST_RUNTIME_LOGIN_PG"])
        .stdout(Stdio::piped()).spawn().unwrap());
    let mut address = String::new();
    BufReader::new(child.0.stdout.take().unwrap()).read_line(&mut address).unwrap();
    assert!(address.starts_with("127.0.0.1:"));
    (child, address.trim().to_owned())
}

fn send_installed(address: &str, path: &str, form: &str) -> (StatusCode, header::HeaderMap) {
    let mut connection = TcpStream::connect(address).unwrap();
    connection.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    write!(connection, "POST {path} HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}", form.len()).unwrap();
    let mut raw = String::new();
    connection.read_to_string(&mut raw).unwrap();
    let (headers, _) = raw.split_once("\r\n\r\n").unwrap();
    let mut lines = headers.split("\r\n");
    let status = lines.next().unwrap().split_whitespace().nth(1).unwrap().parse::<u16>().unwrap();
    let mut result = header::HeaderMap::new();
    for line in lines {
        let (name, value) = line.split_once(':').unwrap();
        result.append(header::HeaderName::from_bytes(name.as_bytes()).unwrap(), value.trim().parse().unwrap());
    }
    (StatusCode::from_u16(status).unwrap(), result)
}

#[tokio::test]
#[ignore = "requires an explicitly scoped disposable PostgreSQL Unix socket"]
async fn real_node_credentials_verify_through_the_dedicated_sql_actor() {
    let lab = fs::canonicalize(PathBuf::from(std::env::var_os("BEZ_PANEL_RUNTIME_LOGIN_LAB").unwrap())).unwrap();
    assert!(lab.starts_with("/var/tmp") && lab.file_name().unwrap().to_string_lossy().starts_with("bezvpn-p4-runtime-login."));
    let socket = fs::canonicalize(lab.join("fixture-socket")).unwrap();
    assert!(socket.starts_with(&lab));
    assert!(fs::metadata(socket.join(".s.PGSQL.55489")).unwrap().file_type().is_socket());
    assert!(socket.join(".disposable-bezvpn-login-runtime").is_file());

    let owner = pool(&socket, "fixture_owner").await;
    assert!(sqlx::query_scalar::<_, bool>("select inet_server_addr() is null and current_setting('listen_addresses') = ''")
        .fetch_one(&owner).await.unwrap());
    for statement in [
        "create role fixture_login login noinherit",
        "create table accounts(id bigint primary key, login text not null, role text not null, enabled boolean not null, password_hash text not null)",
        "create table sessions(id text primary key, account_id bigint not null references accounts(id), expires_at timestamptz not null)",
        "grant usage on schema public to fixture_login",
        "grant select(id, login, role, enabled, password_hash) on accounts to fixture_login",
        "grant insert(id, account_id, expires_at) on sessions to fixture_login",
    ] {
        sqlx::query(statement).execute(&owner).await.unwrap();
    }
    let fixtures: Value = serde_json::from_str(include_str!("fixtures/legacy-node-scrypt.json")).unwrap();
    for (id, login, role, enabled, fixture) in [
        (1_i64, "customer", "user", true, 0_usize),
        (2_i64, "operator", "admin", true, 1_usize),
        (3_i64, "disabled", "user", false, 0_usize),
    ] {
        sqlx::query("insert into accounts(id,login,role,enabled,password_hash) values($1,$2,$3,$4,$5)")
            .bind(id).bind(login).bind(role).bind(enabled).bind(fixtures[fixture]["nodeEnvelope"].as_str().unwrap())
            .execute(&owner).await.unwrap();
    }

    assert!(matches!(mount_scoped_session_login(Router::new(), owner.clone()).await, Err(LoginRuntimeError::Role)));
    let actor = pool(&socket, "fixture_login").await;
    let app = mount_scoped_session_login(Router::new(), actor.clone()).await.unwrap();
    let staged = if std::env::var_os("BEZ_PANEL_RUNTIME_LOGIN_INSTALLED").is_some() {
        Some(start_installed(&lab, &socket))
    } else {
        None
    };
    if let Some((_, address)) = &staged {
        // Selecting login alone mounts neither logout nor protected admin reads.
        assert_eq!(send_installed(address, "/api/logout", "").0, StatusCode::NOT_FOUND);
        assert_eq!(send_installed(address, "/api/admin/users", "").0, StatusCode::NOT_FOUND);
    }
    let mut issued = Vec::new();
    for (route, login, password, expected) in [
        ("user", "customer", fixtures[0]["syntheticPassword"].as_str().unwrap(), StatusCode::FOUND),
        ("admin", "operator", fixtures[1]["syntheticPassword"].as_str().unwrap(), StatusCode::FOUND),
        ("admin", "customer", fixtures[0]["syntheticPassword"].as_str().unwrap(), StatusCode::UNAUTHORIZED),
        ("user", "disabled", fixtures[0]["syntheticPassword"].as_str().unwrap(), StatusCode::UNAUTHORIZED),
        ("user", "customer", fixtures[0]["otherSyntheticPassword"].as_str().unwrap(), StatusCode::UNAUTHORIZED),
    ] {
        let form = url::form_urlencoded::Serializer::new(String::new()).append_pair("login", login)
            .append_pair("password", password).finish();
        let path = format!("/api/{route}/login");
        let (status, headers) = if let Some((_, address)) = &staged {
            send_installed(address, &path, &form)
        } else {
            let response = app.clone().oneshot(Request::post(path)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form)).unwrap()).await.unwrap();
            (response.status(), response.into_parts().0.headers)
        };
        assert_eq!(status, expected);
        if expected == StatusCode::FOUND {
            assert_eq!(headers[header::LOCATION], if route == "admin" { "/admin" } else { "/account" });
            let cookie = headers[header::SET_COOKIE].to_str().unwrap();
            let (sid, attributes) = cookie.strip_prefix("vpn_panel_sid=").unwrap().split_once(';').unwrap();
            assert_eq!(sid.len(), 48);
            assert!(sid.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')));
            assert_eq!(attributes, " Max-Age=2592000; Path=/; HttpOnly; Secure; SameSite=Strict");
            issued.push(sid.to_owned());
        } else {
            assert!(!headers.contains_key(header::SET_COOKIE));
            assert!(!headers.contains_key(header::LOCATION));
        }
    }
    let privilege: (bool, bool, bool) = sqlx::query_as(
        "select has_table_privilege('accounts','UPDATE'), has_table_privilege('sessions','DELETE'), has_any_column_privilege('sessions','SELECT')",
    ).fetch_one(&actor).await.unwrap();
    assert_eq!(privilege, (false, false, false));
    let rows: Vec<(i64, String)> = sqlx::query_as("select account_id,id from sessions order by account_id").fetch_all(&owner).await.unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows[0].0 == 1 && rows[0].1 == issued[0]);
    assert!(rows[1].0 == 2 && rows[1].1 == issued[1]);
    assert!(issued[0] != issued[1]);
    // The following journey starts a separate installed process, so release
    // the earlier launcher and its database connection first.
    drop(staged);
    account_bundle::qualify(&owner, &socket).await;
    account_journey::qualify(&owner, &actor, &socket,
        fixtures[0]["syntheticPassword"].as_str().unwrap(), &issued[1]).await;
    actor.close().await;
    owner.close().await;
}

#[test]
fn login_flag_requires_distinct_explicit_configuration_before_listener() {
    let binary = env!("CARGO_BIN_EXE_bez-panel-server");
    for (flags, raw, expected) in [
        (vec!["--session-login-pg-env", "BEZ_TEST_RUNTIME_LOGIN_PG"], None, "session login database configuration is required"),
        (vec!["--session-login-pg-env", "BEZ_TEST_RUNTIME_LOGIN_PG"], Some("synthetic-unparseable"), "invalid session login database configuration"),
        (vec!["--session-logout-pg-env", "BEZ_TEST_RUNTIME_LOGIN_PG", "--session-login-pg-env", "BEZ_TEST_RUNTIME_LOGIN_PG"], None, "usage: bez-panel-server"),
    ] {
        let mut command = Command::new(binary);
        command.env_clear().arg(std::env::temp_dir()).args(["0", "https://panel.example.test"]).args(flags);
        if let Some(raw) = raw { command.env("BEZ_TEST_RUNTIME_LOGIN_PG", raw); }
        let output = command.output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{stderr}");
        assert!(!stderr.contains("synthetic-unparseable"));
    }
}
