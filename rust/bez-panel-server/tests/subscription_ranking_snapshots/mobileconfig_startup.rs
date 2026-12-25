use super::*;
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    process::{Child, Command, Stdio},
    time::Duration,
};

const MOBILE_ENV: &str = "BEZVPN_MOBILECONFIG_FIXTURE";
const FLAG: &str = "--diagnostic-mobileconfig-ascii-pg-env";

fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bez-panel-server"));
    command.env_clear().args([
        env!("CARGO_MANIFEST_DIR"),
        "0",
        "https://panel.fixture.invalid",
    ]);
    command
}

struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn listen(command: &mut Command) -> (Running, SocketAddr) {
    let mut process = Running(
        command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    // The enclosing disposable runner has a hard timeout and tears down its DB.
    let mut line = String::new();
    BufReader::new(process.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    if line.is_empty() {
        let mut errors = String::new();
        process
            .0
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut errors)
            .unwrap();
        panic!("native startup refused fixture: {errors}");
    }
    let address: SocketAddr = line.trim().parse().unwrap();
    assert!(address.ip().is_loopback());
    (process, address)
}

fn request(address: SocketAddr, path: &str) -> (u16, String, Vec<u8>) {
    request_with_cookie(address, path, None)
}

fn request_with_cookie(
    address: SocketAddr,
    path: &str,
    cookie: Option<&str>,
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(3)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let cookie = cookie.map_or(String::new(), |value| format!("Cookie: {value}\r\n"));
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {address}\r\n{cookie}Connection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let header_end = response
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .unwrap();
    let headers = std::str::from_utf8(&response[..header_end])
        .unwrap()
        .to_ascii_lowercase();
    let status = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, headers, response[header_end + 4..].to_vec())
}

#[test]
fn explicit_mobileconfig_startup_refuses_missing_configuration_without_binding() {
    let failed = binary().args([FLAG, MOBILE_ENV]).output().unwrap();
    assert!(!failed.status.success());
    assert!(failed.stdout.is_empty());
    assert!(String::from_utf8_lossy(&failed.stderr)
        .contains("mobileconfig database configuration is required"));
}

#[tokio::test]
#[ignore = "requires disposable Unix PostgreSQL fixture"]
async fn installed_native_panel_binary_serves_diagnostic_mobileconfig() {
    let pool = fixture_http_pool("rank_fixture_http").await;
    let (unchanged, safe) = listen(&mut binary());
    assert_eq!(request(safe, "/").0, 200);
    assert_eq!(
        request(safe, "/sub/fixture-profile-enabled/smart-dns.mobileconfig").0,
        404
    );
    drop(unchanged);

    let lab = std::path::PathBuf::from(std::env::var_os("BEZVPN_RANK_FIXTURE_ROOT").unwrap());
    let config = |role: &str| {
        json!({"socket":lab.join("s"),"port":55443,"user":role,"database":"postgres"}).to_string()
    };
    let original = include_bytes!("../fixtures/mobileconfig/full.xml");
    let smart = include_bytes!("../fixtures/mobileconfig/smart.xml");
    for (role, token, query, expected, mime, body, touched) in [
        (
            "rank_fixture_http",
            "fixture-profile-enabled",
            "",
            200,
            "application/x-apple-aspen-config",
            &original[..],
            Some(true),
        ),
        (
            "rank_fixture_http",
            "fixture-profile-enabled",
            "?mode=smart",
            200,
            "application/x-apple-aspen-config",
            &smart[..],
            Some(true),
        ),
        (
            "rank_fixture_http",
            "fixture-profile-disabled",
            "",
            404,
            "text/plain; charset=utf-8",
            &b"smart dns profile not found"[..],
            Some(true),
        ),
        (
            "rank_fixture_http",
            "fixture-profile-enabled",
            "?mode=bad",
            400,
            "application/json; charset=utf-8",
            &br#"{"error":"Invalid mode"}"#[..],
            Some(false),
        ),
        (
            "rank_fixture_no_telemetry",
            "fixture-profile-invalid-token",
            "",
            404,
            "text/plain; charset=utf-8",
            &b"subscription not found"[..],
            Some(false),
        ),
        // This fixture has a non-ASCII assignment. Same legacy touch order,
        // but the diagnostic comparator deliberately declines unqualified IDs.
        (
            "rank_fixture_http",
            "fixture-profile-missing",
            "",
            500,
            "application/json; charset=utf-8",
            &br#"{"error":"Internal Server Error"}"#[..],
            Some(true),
        ),
        (
            "rank_fixture_mobile_no_scope",
            "fixture-profile-enabled",
            "",
            500,
            "application/json; charset=utf-8",
            &br#"{"error":"Internal Server Error"}"#[..],
            Some(true),
        ),
    ] {
        sqlx::query("update subscription_tokens set last_used_at='2000-01-01 UTC' where token=$1")
            .bind(token)
            .execute(&pool)
            .await
            .unwrap();
        let (_native, address) = listen(
            binary()
                .args([FLAG, MOBILE_ENV])
                .env(MOBILE_ENV, config(role)),
        );
        let (status, headers, actual) = request(
            address,
            &format!("/sub/{token}/smart-dns.mobileconfig{query}"),
        );
        assert_eq!(status, expected);
        assert!(headers.contains(&format!("\r\ncontent-type: {mime}")));
        assert!(headers.contains("\r\ncache-control: no-store"));
        assert_eq!(headers.contains("\r\ncontent-disposition: attachment; filename=\"bezvpn-smart-dns--a-.mobileconfig\""),status==200);
        assert_eq!(actual, body);
        let receipt: Option<bool> = sqlx::query_scalar("select last_used_at<>'2000-01-01 UTC'::timestamptz from subscription_tokens where token=$1").bind(token).fetch_optional(&pool).await.unwrap();
        assert_eq!(receipt, touched);
    }
    pool.close().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires disposable Unix PostgreSQL fixture"]
async fn one_native_binary_serves_delivery_and_mobileconfig_using_separate_roles() {
    const ADMIN_ENV: &str = "BEZVPN_ADMIN_FIXTURE";
    const DELIVERY: &str = "/api/admin/smart-dns/delivery";
    const PROFILE: &str = "/sub/fixture-profile-enabled/smart-dns.mobileconfig";
    let pool = fixture_http_pool("rank_fixture_http").await;
    let lab = std::path::PathBuf::from(std::env::var_os("BEZVPN_RANK_FIXTURE_ROOT").unwrap());
    let config = |role: &str| {
        json!({"socket":lab.join("s"),"port":55443,"user":role,"database":"postgres"}).to_string()
    };
    let policy = lab.join("combined-policy.json");
    let manifest = lab.join("combined-manifest.json");
    std::fs::write(&policy, r#"{"rules":[]}"#).unwrap();
    std::fs::write(&manifest, json!({
        "schemaVersion": 1, "policyFile":policy, "deliveryEnabled":true, "defaultRules":[],
        "protectedProxySuffixes":["protected.test"],"openaiLanSuffixes":["ai.test"],"openaiLanDomains":[],
    }).to_string()).unwrap();

    let installed = lab.join("installed");
    std::fs::create_dir_all(installed.join("bin")).unwrap();
    std::fs::create_dir(installed.join("assets")).unwrap();
    let empty_path = lab.join("empty-path");
    std::fs::create_dir(&empty_path).unwrap();
    std::fs::copy(
        env!("CARGO_BIN_EXE_bez-panel-server"),
        installed.join("bin/bez-panel-server"),
    )
    .unwrap();
    std::fs::copy(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/native-panel/start.sh"),
        installed.join("start"),
    )
    .unwrap();
    let start = || {
        let mut command = Command::new(installed.join("start"));
        command
            .env_clear()
            .env("PATH", &empty_path)
            .args(["0", "https://panel.fixture.invalid"]);
        command
    };

    let (admin_only, admin_address) = listen(
        start()
            .arg(ADMIN_ENV)
            .arg(&manifest)
            .env(ADMIN_ENV, config("rank_fixture_panel_admin")),
    );
    assert_eq!(request(admin_address, DELIVERY).0, 401);
    assert_eq!(request(admin_address, PROFILE).0, 404);
    assert_eq!(
        request_with_cookie(
            admin_address,
            DELIVERY,
            Some("vpn_panel_sid=fixture-native-combined-admin")
        )
        .0,
        200
    );
    drop(admin_only);

    let invalid = start()
        .args(["--admin-users-pg-env", ADMIN_ENV, FLAG, ADMIN_ENV])
        .env(ADMIN_ENV, config("rank_fixture_panel_admin"))
        .output()
        .unwrap();
    assert!(!invalid.status.success());
    assert!(invalid.stdout.is_empty());

    sqlx::query("update subscription_tokens set last_used_at='2000-01-01 UTC' where token=$1")
        .bind("fixture-profile-enabled")
        .execute(&pool)
        .await
        .unwrap();
    let mut combined = start();
    combined
        .args([
            "--admin-users-pg-env",
            ADMIN_ENV,
            "--smart-dns-delivery-manifest",
        ])
        .arg(&manifest)
        .args([FLAG, MOBILE_ENV])
        .env(ADMIN_ENV, config("rank_fixture_panel_admin"))
        .env(MOBILE_ENV, config("rank_fixture_http"));
    let (_combined, address) = listen(&mut combined);
    for flags in [
        vec!["--unrecognized-native-fixture-option", "synthetic"],
        vec!["--admin-users-pg-env"],
        vec!["--smart-dns-delivery-manifest", "/nonexistent-fixture-path"],
    ] {
        let refused = start().args(flags).output().unwrap();
        assert!(!refused.status.success());
        assert!(refused.stdout.is_empty());
        assert!(String::from_utf8_lossy(&refused.stderr).contains("usage: bez-panel-server"));
    }
    assert!(String::from_utf8_lossy(&invalid.stderr).contains(
        "admin and mobileconfig database configuration must use distinct environment names"
    ));
    assert_eq!(request(address, "/").0, 200);
    assert_eq!(request(address, DELIVERY).0, 401);
    assert_eq!(
        request_with_cookie(
            address,
            DELIVERY,
            Some("vpn_panel_sid=fixture-native-combined-user")
        )
        .0,
        401
    );
    let (status, headers, body) = request_with_cookie(
        address,
        DELIVERY,
        Some("vpn_panel_sid=fixture-native-combined-admin"),
    );
    assert_eq!(status, 200);
    assert!(headers.contains("\r\ncache-control: no-store"));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["state"],
        "pending"
    );

    let (status, headers, body) = request(address, PROFILE);
    assert_eq!(status, 200);
    assert!(headers.contains("\r\ncontent-type: application/x-apple-aspen-config"));
    assert_eq!(
        body.as_slice(),
        include_bytes!("../fixtures/mobileconfig/full.xml")
    );
    let touched: bool = sqlx::query_scalar("select last_used_at<>'2000-01-01 UTC'::timestamptz from subscription_tokens where token=$1")
        .bind("fixture-profile-enabled").fetch_one(&pool).await.unwrap();
    assert!(touched);
    pool.close().await;
}

#[cfg(target_os = "linux")]
mod sing_box_installed {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };
    const FLAG: &str = "--diagnostic-sing-box-ascii-pg-env";
    const SETTINGS: &str = "--sing-box-settings";
    const ENV: &str = "BEZVPN_SING_BOX_FIXTURE";
    const PUBLIC: &str = "https://panel.fixture.invalid/";

    struct Package(PathBuf);
    impl Package {
        fn create() -> Self {
            let time = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = PathBuf::from(format!(
                "/var/tmp/bez-sing-installed-{}-{time}",
                std::process::id()
            ));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            let package = Self(root);
            for name in ["bin", "assets", "empty-path"] {
                fs::create_dir(package.0.join(name)).unwrap();
            }
            fs::copy(
                env!("CARGO_BIN_EXE_bez-panel-server"),
                package.0.join("bin/bez-panel-server"),
            )
            .unwrap();
            fs::write(
                package.0.join("start"),
                include_bytes!("../../../../deploy/native-panel/start.sh"),
            )
            .unwrap();
            fs::set_permissions(package.0.join("start"), fs::Permissions::from_mode(0o700))
                .unwrap();
            package
        }
        fn command(&self) -> Command {
            let mut command = Command::new(self.0.join("start"));
            command
                .env_clear()
                .env("PATH", self.0.join("empty-path"))
                .current_dir(&self.0)
                .args(["0", PUBLIC]);
            command
        }
        fn config(&self, name: &str, data: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, data).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            path
        }
    }
    impl Drop for Package {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn legacy_fixture() -> serde_json::Value {
        serde_json::from_str(include_str!("../fixtures/sing-box/native-legacy.json")).unwrap()
    }
    fn valid_projection() -> serde_json::Value {
        let defaults = legacy_fixture()["defaults"].clone();
        json!({"sni":defaults["sni"],"fingerprint":defaults["fingerprint"],"flow":defaults["flow"],
            "publicBaseUrl":PUBLIC,"catalogUserFacing":[]})
    }

    #[test]
    fn installed_sing_box_rejects_missing_or_malformed_settings_before_binding() {
        let package = Package::create();
        let missing = package.0.join("missing.json");
        let empty = package.config("empty.json", b"");
        let malformed = package.config(
            "bad.json",
            br#"{"private_key":"irrelevant-fixture-never-log"}"#,
        );
        let mut wrong = valid_projection();
        wrong["publicBaseUrl"] = json!("https://other.invalid/");
        let wrong = package.config("wrong.json", wrong.to_string().as_bytes());
        let approved = package.config("approved.json", valid_projection().to_string().as_bytes());
        let alias = package.0.join("alias.json");
        std::os::unix::fs::symlink(approved, &alias).unwrap();
        for path in [
            missing,
            empty,
            malformed,
            wrong,
            alias,
            PathBuf::from("approved.json"),
        ] {
            let output = package
                .command()
                .args([FLAG, ENV, SETTINGS])
                .arg(path)
                .output()
                .unwrap();
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
            let diagnostic = String::from_utf8_lossy(&output.stderr);
            assert!(
                diagnostic.contains("invalid sing-box settings"),
                "{diagnostic}"
            );
            assert!(!diagnostic.contains("irrelevant-fixture-never-log"));
        }
    }

    #[tokio::test]
    #[ignore = "requires disposable Unix PostgreSQL fixture"]
    async fn installed_panel_launcher_serves_sing_box_and_mobileconfig_together() {
        let package = Package::create();
        let projection = package.config("sing-box.json", valid_projection().to_string().as_bytes());
        let lab = PathBuf::from(std::env::var_os("BEZVPN_RANK_FIXTURE_ROOT").unwrap());
        let config = |role: &str| {
            json!({"socket":lab.join("s"),"port":55443,"user":role,"database":"postgres"})
                .to_string()
        };
        let (_native, address) = listen(
            package
                .command()
                .args([super::FLAG, super::MOBILE_ENV, FLAG, ENV, SETTINGS])
                .arg(projection)
                .env(super::MOBILE_ENV, config("rank_fixture_http"))
                .env(ENV, config("rank_fixture_sing_box")),
        );
        assert_eq!(request(address, "/").0, 200);
        let (status, _, profile) = request(
            address,
            "/sub/fixture-profile-enabled/smart-dns.mobileconfig",
        );
        assert_eq!(status, 200);
        assert_eq!(
            profile.as_slice(),
            include_bytes!("../fixtures/mobileconfig/full.xml")
        );
        let legacy = legacy_fixture();
        for (query, key) in [("", "ru"), ("?mode=ru", "ru"), ("?mode=all", "all")] {
            let (status, headers, body) =
                request(address, &format!("/sub/fixture-singbox-ok/sing-box{query}"));
            assert_eq!(status, 200);
            assert!(headers.contains("\r\ncache-control: no-store"));
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                legacy[key]
            );
        }
        assert_eq!(
            request(address, "/sub/fixture-singbox-ok/sing-box?mode=bad").0,
            400
        );
        assert_eq!(
            request(address, "/sub/fixture-singbox-denied/sing-box").0,
            404
        );
        assert_eq!(
            request(address, "/sub/fixture-singbox-empty/sing-box").0,
            422
        );
        // Ensure the other pool necessarily did the work: sing-box's role
        // does not have the grant to fetch a registered Smart DNS device.
        assert_eq!(
            request(address, "/sub/fixture-profile-missing/sing-box").0,
            500
        );
    }
}
