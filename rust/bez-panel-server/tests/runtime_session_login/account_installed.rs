use super::*;
use bez_panel_server::install_grant::{issue, parse, Platform, TTL_SECONDS};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

const ACCOUNT_ENV: &str = "BEZ_TEST_RUNTIME_ACCOUNT_PG";
const LOGIN_ENV: &str = "BEZ_TEST_RUNTIME_LOGIN_PG";
const EXPECTED_HTML: &str = super::NODE_ACCOUNT_DIGEST;

fn command(lab: &Path, socket: &Path, manifest: &Path, read_role: &str) -> Command {
    let launcher = lab.join("fixture-bundle/start");
    let explicit = |role: &str| {
        serde_json::json!({
            "socket":socket, "port":55489, "user":role, "database":"postgres"
        })
        .to_string()
    };
    let mut child = Command::new(launcher);
    child
        .env_clear()
        .env("PATH", "")
        .env(LOGIN_ENV, explicit("fixture_login"))
        .env(ACCOUNT_ENV, explicit(read_role))
        .current_dir(lab)
        .args([
            "0",
            "https://panel.example.test",
            "--session-login-pg-env",
            LOGIN_ENV,
            "--account-settings-manifest",
        ])
        .arg(manifest);
    child
}

fn legacy_digest(html: &str) -> String {
    let key = "selected-synthetic";
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut normalized = html.to_owned();
    for (platform, prefix, byte) in [
        (Platform::Macos, "bezmac1.", 42),
        (Platform::Windows, "bezwin1.", 43),
    ] {
        let start = html.find(prefix).expect("ordinary native installer grant");
        let text: String = html[start..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            .collect();
        let parsed = parse(platform, &text, now).expect("ordinary current grant");
        assert_eq!(parsed.account_id(), "1");
        assert!(parsed.verify(key));
        let fixture = issue(platform, "1", key, NOW, TTL_SECONDS, [byte; 16]).unwrap();
        normalized = normalized.replace(&text, &fixture);
    }
    hex::encode(Sha256::digest(normalized.as_bytes()))
}

pub(super) async fn qualify(owner: &PgPool, socket: &Path, form: &str, admin_session: &str) {
    for statement in [
        "create table vpn_test_events(endpoint_id text, event_type text, event_timestamp timestamptz, stage text, payload jsonb)",
        "create table endpoint_health(endpoint_id text primary key, latency_ms integer, pass_count integer, fail_count integer, checked_at timestamptz)",
        "insert into endpoint_health values('first',12,7,0,now()),('second',12,7,0,now())",
        "grant select on vpn_test_events,endpoint_health to fixture_bundle_reader",
    ] { sqlx::query(statement).execute(owner).await.unwrap(); }

    let lab = socket.parent().unwrap();
    let manifest = lab.join("fixture-account.json");
    let valid = serde_json::json!({
        "schemaVersion": 1,
        "readPgEnv": ACCOUNT_ENV,
        "locale": "node-ascii-v1",
        "builtInOrder": ["second","missing"],
        "defaults": {"flow":"fixture-flow","sni":"fixture.example.test","fingerprint":"firefox","fragment":null},
        "artifacts": {"directory":"fixture-composed-artifacts","version":"1.4.4"},
    });
    let missing = command(lab, socket, &manifest, "fixture_bundle_reader")
        .output()
        .unwrap();
    assert!(!missing.status.success() && missing.stdout.is_empty());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("invalid account settings manifest"));
    let mut wrong = valid.clone();
    wrong["artifacts"]["directory"] = serde_json::json!("../out-of-scope");
    fs::write(&manifest, wrong.to_string()).unwrap();
    let invalid = command(lab, socket, &manifest, "fixture_bundle_reader")
        .output()
        .unwrap();
    assert!(!invalid.status.success() && invalid.stdout.is_empty());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("invalid account settings manifest"));
    fs::write(&manifest, valid.to_string()).unwrap();

    let shared = command(lab, socket, &manifest, "fixture_login")
        .output()
        .unwrap();
    assert!(!shared.status.success() && shared.stdout.is_empty());
    assert!(String::from_utf8_lossy(&shared.stderr).contains("separate account read database role"));
    let owner_role = command(lab, socket, &manifest, "fixture_owner")
        .output()
        .unwrap();
    assert!(!owner_role.status.success() && owner_role.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&owner_role.stderr).contains("scoped account read database role")
    );

    let mut child = Staged(
        command(lab, socket, &manifest, "fixture_bundle_reader")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    // Read a synchronously emitted pre-bind result, as on installed launcher startup.
    let mut raw = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut raw)
        .unwrap();
    let address: std::net::SocketAddr = raw
        .trim()
        .parse()
        .expect("explicit installed account listener");
    assert!(address.ip().is_loopback());
    let wrong = send(
        address,
        "GET",
        "/account",
        "application/json",
        Some(&format!("vpn_panel_sid={admin_session}")),
        "",
    )
    .await;
    assert_eq!(wrong.status, 401);
    let logged = send(address, "POST", "/api/user/login", "text/html", None, form).await;
    assert_eq!(logged.status, 302);
    let cookie = logged.headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let account = send(
        address,
        "GET",
        "/account?account_id=2",
        "text/html",
        Some(cookie),
        "",
    )
    .await;
    assert_eq!(account.status, 200);
    assert_eq!(legacy_digest(&account.body), EXPECTED_HTML);
    check_user_links(address, cookie, owner, admin_session).await;
    check_public_downloads(address).await;
    check_publication_refresh(address, lab).await;
}

async fn check_public_downloads(address: std::net::SocketAddr) {
    // Capture from the actual legacy Fastify GET/automatic HEAD over HTTP on
    // a synthetic publication. Volatile Date and connection headers excluded.
    let fixture: Vec<Value> =
        serde_json::from_str(include_str!("installer_download_node_fixture.json")).unwrap();
    for case in fixture {
        let method = case["method"].as_str().unwrap();
        let path = case["path"].as_str().unwrap();
        let actual = send(address, method, path, "*/*", None, "").await;
        assert_eq!(
            u64::from(actual.status),
            case["status"].as_u64().unwrap(),
            "{method} {path}"
        );
        for (name, value) in case["headers"].as_object().unwrap() {
            assert_eq!(
                actual.headers.get(name).and_then(|v| v.to_str().ok()),
                value.as_str(),
                "{method} {path} {name}"
            );
        }
        let decoded = if actual
            .headers
            .get("transfer-encoding")
            .is_some_and(|v| v == "chunked")
        {
            decode_ordinary_chunked_fixture(&actual.body)
        } else {
            actual.body
        };
        assert_eq!(decoded, case["body"].as_str().unwrap(), "{method} {path}");
    }
}

fn decode_ordinary_chunked_fixture(mut wire: &str) -> String {
    let mut body = String::new();
    loop {
        let (size, remainder) = wire.split_once("\r\n").unwrap();
        let size = usize::from_str_radix(size, 16).unwrap();
        if size == 0 {
            assert_eq!(remainder, "\r\n");
            return body;
        }
        let (chunk, remainder) = remainder.split_at(size);
        body += chunk;
        wire = remainder.strip_prefix("\r\n").unwrap();
    }
}

async fn check_publication_refresh(address: std::net::SocketAddr, lab: &Path) {
    // Replace a synthetic publication through its known approved directory.
    // The download must use fresh receipt verification instead of the
    // account card's deliberately fixed startup availability snapshot.
    let directory = lab.join("fixture-composed-artifacts/1.4.4");
    let file = "Bez-1.4.4-macos-x64.pkg";
    let receipt_path = directory.join(format!("{file}.json"));
    let binary_path = directory.join(file);
    fs::remove_file(&receipt_path).unwrap();
    let path = "/install/bez-package/macos-x64";
    let absent = send(address, "GET", path, "*/*", None, "").await;
    assert_eq!(absent.status, 404);
    assert_eq!(absent.body, "Installer not published for this version");

    let text = "ordinary-replacement-bytes".repeat(9000);
    let next_file = directory.join("fixture-next-package");
    fs::write(&next_file, &text).unwrap();
    fs::rename(next_file, binary_path).unwrap();
    let receipt = serde_json::json!({
        "schema":"bez.desktop.installer.v1", "platform":"macos-x64", "version":"1.4.4",
        "file":file, "size":text.len(), "sourceCommit":"a".repeat(40),
        "sha256":hex::encode(Sha256::digest(text.as_bytes())),
    });
    let next_receipt = directory.join("fixture-next-receipt");
    fs::write(&next_receipt, receipt.to_string()).unwrap();
    fs::rename(next_receipt, receipt_path).unwrap();
    let next = send(address, "GET", path, "*/*", None, "").await;
    assert_eq!(next.status, 200);
    assert_eq!(next.headers["transfer-encoding"], "chunked");
    assert_eq!(decode_ordinary_chunked_fixture(&next.body), text);
}

async fn check_user_links(
    address: std::net::SocketAddr,
    cookie: &str,
    owner: &PgPool,
    admin_session: &str,
) {
    // The old JSON handler does not read Smart DNS or prepare install grants.
    // The preceding full /account request still used the real scoped DNS row.
    sqlx::query("revoke select on smart_dns_clients from fixture_bundle_reader")
        .execute(owner)
        .await
        .unwrap();
    let cases: Vec<Value> = include_str!("user_links_node_fixture.jsonl")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    for (case, session) in cases
        .iter()
        .zip([cookie, "vpn_panel_sid=account-no-client"])
    {
        let response = send(
            address,
            "GET",
            "/api/user/links?account_id=2",
            "application/json",
            Some(session),
            "",
        )
        .await;
        assert_eq!(
            u64::from(response.status),
            case["status"].as_u64().unwrap(),
            "native user links status"
        );
        assert_eq!(
            response.headers[header::CONTENT_TYPE].to_str().unwrap(),
            case["contentType"].as_str().unwrap()
        );
        assert_eq!(
            response.headers[header::CONTENT_LENGTH].to_str().unwrap(),
            case["contentLength"].as_str().unwrap()
        );
        assert_eq!(response.body, case["body"].as_str().unwrap());
        assert!(!response.headers.contains_key(header::CACHE_CONTROL));
    }
    let cookie = format!("vpn_panel_sid={admin_session}");
    let role = send(
        address,
        "GET",
        "/api/user/links",
        "application/json",
        Some(&cookie),
        "",
    )
    .await;
    assert_eq!(role.status, 401);
    assert_eq!(role.body, r#"{"error":"unauthorized"}"#);
    let browser = send(address, "GET", "/api/user/links", "text/html", None, "").await;
    assert_eq!(browser.status, 302);
    assert_eq!(browser.headers[header::LOCATION], "/login");
}
