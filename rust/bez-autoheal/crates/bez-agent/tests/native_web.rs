//! Native HTTP consumer acceptance without Python or a shell adapter.
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct Server {
    process: Child,
    port: u16,
}
impl Server {
    fn start(directory: PathBuf) -> Self {
        let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = reservation.local_addr().unwrap().port();
        drop(reservation);
        let process = Command::new(env!("CARGO_BIN_EXE_bezvpn"))
            .args(["serve", "--port", &port.to_string()])
            .env("BEZ_DESKTOP_STATE_DIR", &directory)
            .env("BEZ_RUNTIME_ROOT", directory.join("runtime"))
            .env_remove("BEZ_WEB_CSRF")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut server = Self { process, port };
        let deadline = Instant::now() + Duration::from_secs(8);
        while TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(
                server.process.try_wait().unwrap().is_none(),
                "native web exited"
            );
            assert!(Instant::now() < deadline, "native web did not bind");
            std::thread::sleep(Duration::from_millis(20));
        }
        server
    }
    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        headers: &[(&str, &str)],
    ) -> (u16, String) {
        let body = body.map(|body| body.to_string()).unwrap_or_default();
        let mut request=format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\nConnection: close\r\n",self.port,body.len());
        for (key, value) in headers {
            request.push_str(&format!("{key}: {value}\r\n"));
        }
        request.push_str("\r\n");
        request.push_str(&body);
        let mut connection = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        connection
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        connection.write_all(request.as_bytes()).unwrap();
        let mut result = String::new();
        connection.read_to_string(&mut result).unwrap();
        let status = result.split_whitespace().nth(1).unwrap().parse().unwrap();
        let (_, body) = result.split_once("\r\n\r\n").unwrap();
        (status, body.to_owned())
    }
    fn stop(&mut self) {
        if self.process.try_wait().unwrap().is_none() {
            self.process.kill().unwrap();
        }
        self.process.wait().unwrap();
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}
#[test]
fn native_server_persists_real_settings_and_needs_no_engine_or_legacy_owner() {
    let directory = std::env::temp_dir().join(format!(
        "bez-native-web-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&directory).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(directory.join("state"), "mode=smart\n").unwrap();
    fs::write(directory.join("proxy-mode"), "mode=socks\n").unwrap();
    fs::write(directory.join("ports"), "socks=59198\nhttp=59199\n").unwrap();
    fs::write(directory.join("endpoint"), "auto-maxspeed\n").unwrap();
    fs::write(
        directory.join("auto-heal.json"),
        r#"{"backgroundEnabled":false,"intervalSeconds":300,"speedLimitMiBPerHour":0}"#,
    )
    .unwrap();
    fs::write(directory.join("config.json"),r#"{"inbounds":[],"outbounds":[{"tag":"fixture","protocol":"vless"}],"routing":{"rules":[{"type":"field","domain":["domain:local"],"outboundTag":"direct"},{"type":"field","domain":["full:chatgpt.com"],"outboundTag":"fixture"}]}}"#).unwrap();
    let updater_error =
        "native component failed (56): curl: (56) The requested URL returned error: 503\n";
    fs::write(
        directory.join("cli-update-status.json"),
        json!({"state":"error","error":updater_error}).to_string(),
    )
    .unwrap();
    let mut server = Server::start(directory.clone());
    let (status, html) = server.request("GET", "/", None, &[]);
    assert_eq!(status, 200);
    assert!(html.contains("/api/v1/actions"));
    let (status, session) = server.request("GET", "/api/v1/session", None, &[]);
    assert_eq!(status, 200);
    let session: Value = serde_json::from_str(&session).unwrap();
    let token = session["csrfToken"].as_str().unwrap();
    assert!(token.len() >= 32);
    // The tutorial opens by itself once, whichever browser asks.
    let tutorial = |server: &Server| server.request("GET", "/api/tutorial", None, &[]);
    let done = Some(json!({"seen":true}));
    assert_eq!(tutorial(&server), (200, "{\"seen\":false}".to_owned()));
    let (status, _) = server.request("POST", "/api/tutorial", done.clone(), &[]);
    assert_eq!(status, 403);
    let (status, _) = server.request("POST", "/api/tutorial", done, &[("X-Bez-CSRF", token)]);
    assert_eq!(status, 200);
    assert_eq!(tutorial(&server), (200, "{\"seen\":true}".to_owned()));
    assert_ne!(token, "bootstrap-csrf");
    let (status, state) = server.request("GET", "/api/v1/state", None, &[]);
    assert_eq!(status, 200, "{state}");
    let state: Value = serde_json::from_str(&state).unwrap();
    let tray = bez_platform::ui::tray::DesktopTraySnapshot::from_value(state.clone())
        .expect("the real native API response must satisfy its actual tray consumer");
    assert_eq!(tray.button_title(), "BezVPN · Off");
    let update_label = &tray
        .menu
        .iter()
        .find(|node| node.id == "update-state")
        .unwrap()
        .label;
    assert_eq!(update_label, updater_error.trim());
    assert_eq!(
        state["update"]["error"], updater_error,
        "raw diagnostics remain available outside render labels"
    );
    assert_eq!(state["runtimeEngine"], "rust");
    assert_eq!(state["connection"], "off");
    assert_eq!(state["endpoint"]["selectionLabel"], "Авто: скорость");
    assert_eq!(state["endpoint"]["selected"], "auto-maxspeed");
    assert!(
        state["endpoint"]["active"].is_null(),
        "selection label must not fabricate a verified route"
    );
    assert_eq!(state["support"]["telemetryEnabled"], false);
    assert!(state["menu"]
        .as_array()
        .unwrap()
        .iter()
        .any(|node| node["local"] == "open"));
    let (status, _) = server.request(
        "POST",
        "/api/support-settings",
        Some(json!({"telemetryEnabled":true})),
        &[],
    );
    assert_eq!(status, 403);
    assert!(!directory.join("telemetry").exists());
    let (status, _) = server.request(
        "POST",
        "/api/support-settings",
        Some(json!({"telemetryEnabled":true})),
        &[("X-Bez-CSRF", token), ("Origin", "http://evil.example")],
    );
    assert_eq!(status, 403);
    assert!(!directory.join("telemetry").exists());
    let (status, body) = server.request(
        "POST",
        "/api/support-settings",
        Some(json!({"telemetryEnabled":true})),
        &[("X-Bez-CSRF", token)],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        fs::read_to_string(directory.join("telemetry")).unwrap(),
        "on\n"
    );
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["state"]["support"]["telemetryEnabled"], true);
    let (status, _) = server.request(
        "POST",
        "/api/v1/actions",
        Some(json!({"action":"off","extra":true})),
        &[("X-Bez-CSRF", token)],
    );
    assert_eq!(status, 400);
    let (status, advanced) = server.request("GET", "/advanced", None, &[]);
    assert_eq!(status, 200);
    for marker in [
        "id=\"group-editor\"",
        "id=\"smart-dns-health-form\"",
        "id=\"exit-country-form\"",
        "/api/connection-compare",
    ] {
        assert!(
            advanced.contains(marker),
            "canonical advanced editor missing {marker}"
        );
    }
    let (status, legacy) = server.request("GET", "/api/status", None, &[]);
    assert_eq!(status, 200, "{legacy}");
    let legacy: Value = serde_json::from_str(&legacy).unwrap();
    assert_eq!(legacy["endpoint"]["candidates"], json!(["fixture"]));
    assert_eq!(legacy["endpoint"]["mode"], "auto");
    assert!(legacy["endpoint"]["primary"].is_null());
    assert_eq!(
        legacy["endpoint"]["transports"]["fixture"]["protocol"],
        "vless"
    );
    assert!(legacy["endpoint"]["active"].is_object());
    assert!(legacy["exitCountry"]["available"].is_array());
    assert!(legacy["routeHistory"]["network"].is_object());
    let compiled_before = fs::read(directory.join("config.json")).unwrap();
    let (status, route) = server.request(
        "POST",
        "/api/site-rule",
        Some(json!({"address":"chatgpt.com","action":"check"})),
        &[("X-Bez-CSRF", token)],
    );
    assert_eq!(
        status, 200,
        "compiled private LAN rules must not invalidate a public lookup: {route}"
    );
    let route: Value = serde_json::from_str(&route).unwrap();
    assert_eq!(route["host"], "chatgpt.com");
    assert_eq!(route["route"], "proxy");
    assert_eq!(
        fs::read(directory.join("config.json")).unwrap(),
        compiled_before,
        "checking a site never rewrites LAN routing"
    );
    let desired = json!({"block":["blocked.example"],"direct":[],"proxy":["example.org"]});
    let (status, saved) = server.request(
        "POST",
        "/api/policy",
        Some(json!({"policy":desired,"apply":false,"scope":"local"})),
        &[("X-Bez-CSRF", token)],
    );
    assert_eq!(status, 200, "{saved}");
    let saved: Value = serde_json::from_str(&saved).unwrap();
    assert_eq!(saved["policy"], desired);
    assert_eq!(
        saved["status"]["profile"], "smart",
        "saving rules must not activate Custom"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(directory.join("custom-policy.json")).unwrap())
            .unwrap(),
        desired
    );
    let (status, _) = server.request(
        "POST",
        "/api/policy",
        Some(json!({"policy":desired,"apply":"true","scope":"local"})),
        &[("X-Bez-CSRF", token)],
    );
    assert_eq!(status, 400);
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(directory.join("custom-policy.json")).unwrap())
            .unwrap(),
        desired
    );
    let (status, xray) = server.request("GET", "/api/xray-policy", None, &[]);
    assert_eq!(status, 200, "{xray}");
    assert!(serde_json::from_str::<Value>(&xray).unwrap()["rules"].is_array());
    let (status, _) = server.request(
        "POST",
        "/api/connection-compare",
        Some(json!({"url":"http://127.0.0.1:1"})),
        &[("X-Bez-CSRF", token)],
    );
    assert_eq!(
        status, 400,
        "comparison accepts only its fixed public targets"
    );
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let revision =
        bez_platform::runtime_update::hash_bytes(&fs::read(directory.join("config.json")).unwrap());
    fs::write(directory.join("endpoint-diagnostics-history.json"),json!({"runs":[
        {"id":"stale","configRevision":"old-config","finishedAtUnixMs":time,"network":{"key":"net-a"},"results":[{"group":"bez-de","endpoint":"fixture","reachable":true,"latencyMs":333,"checkedAtUnixMs":time}]},
        {"id":"a","configRevision":revision,"finishedAtUnixMs":time,"network":{"key":"net-a","label":"A"},"results":[{"group":"bez-de","endpoint":"fixture","reachable":true,"latencyMs":11,"checkedAtUnixMs":time}]},
        {"id":"b","configRevision":revision,"finishedAtUnixMs":time,"network":{"key":"net-b","label":"B"},"results":[{"group":"bez-de","endpoint":"fixture","reachable":true,"latencyMs":99,"checkedAtUnixMs":time}]}
    ],"daily":{"2026-01-02":{"runs":1,"failedRuns":0,"networks":{"net-a":{"runs":1,"failedRuns":0,"routes":{"bez-de":{"fixture":{"samples":2,"succeeded":1,"latencyMs":[20,2],"speedMbps":[0,0]}}}}}}}}).to_string()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            directory.join("endpoint-diagnostics-history.json"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    let (status, trend) = server.request(
        "GET",
        "/api/route-history/trend?network=net-a&group=bez-de&route=fixture&hours=6",
        None,
        &[],
    );
    assert_eq!(status, 200, "{trend}");
    let trend: Value = serde_json::from_str(&trend).unwrap();
    assert_eq!(trend["ping"].as_array().unwrap().len(), 1);
    assert_eq!(
        trend["ping"][0][1], 11.0,
        "never mix measurements from another physical network"
    );
    let (status, history) = server.request(
        "GET",
        "/api/diagnostics?network=net-a&run=day%3A2026-01-02",
        None,
        &[],
    );
    assert_eq!(status, 200, "{history}");
    let history: Value = serde_json::from_str(&history).unwrap();
    assert_eq!(history["day"]["date"], "2026-01-02");
    assert_eq!(history["results"][0]["latencyMs"], 10.0);
    let (status, budget) = server.request("GET", "/api/auto-heal", None, &[]);
    assert_eq!(status, 200, "{budget}");
    assert!(
        serde_json::from_str::<Value>(&budget).unwrap()["speedBudget"]["accountedMiB"].is_number()
    );

    let (status, policy) = server.request("GET", "/api/site-groups", None, &[]);
    assert_eq!(status, 200, "{policy}");
    let policy: Value = serde_json::from_str(&policy).unwrap();
    assert!(policy["revision"]
        .as_str()
        .is_some_and(|revision| !revision.is_empty()));
    let (status, _) = server.request(
        "POST",
        "/api/site-groups",
        Some(json!({"action":"delete","id":"0123456789ab","revision":"stale"})),
        &[("X-Bez-CSRF", token)],
    );
    assert_eq!(status, 409);
    assert!(!directory.join("site-routing.json").exists());
    let (status, _) = server.request(
        "POST",
        "/api/auto-heal",
        Some(json!({"enabled":false,"intervalSeconds":120})),
        &[("X-Bez-CSRF", token)],
    );
    assert_eq!(status, 200);
    let settings: Value =
        serde_json::from_slice(&fs::read(directory.join("auto-heal.json")).unwrap()).unwrap();
    assert_eq!(settings["backgroundEnabled"], false);
    assert_eq!(settings["intervalSeconds"], 120);
    let (status, support) = server.request(
        "POST",
        "/api/support-settings",
        Some(json!({"supportEnabled":false})),
        &[("X-Bez-CSRF", token)],
    );
    assert_eq!(status, 200, "{support}");
    let support: Value = serde_json::from_str(&support).unwrap();
    assert_eq!(support["support"]["supportEnabled"], false);
    assert_eq!(support["support"]["consentUntil"], Value::Null);
    assert!(support["support"].get("deviceKey").is_none());
    let (status, support) = server.request(
        "POST",
        "/api/support-settings",
        Some(json!({"supportEnabled":true,"command":"anything"})),
        &[("X-Bez-CSRF", token)],
    );
    assert_eq!(status, 400, "{support}");
    server.stop();
    let restarted = Server::start(directory.clone());
    let (status, body) = restarted.request("GET", "/api/v1/state", None, &[]);
    assert_eq!(status, 200);
    let state: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(state["support"]["telemetryEnabled"], true);
    assert_eq!(state["connection"], "off");
    drop(restarted);
    fs::remove_file(directory.join("config.json")).unwrap();
    let without_engine = Server::start(directory.clone());
    let (status, body) = without_engine.request("GET", "/api/v1/state", None, &[]);
    assert_eq!(
        status, 200,
        "empty engine state must keep Web available: {body}"
    );
    let empty: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(empty["connection"], "off");
    assert_eq!(empty["endpoint"]["candidates"], json!([]));
    drop(without_engine);
    drop(server);
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn confirmed_profile_cache_actions_reach_native_cache_validation() {
    use std::os::unix::fs::PermissionsExt;

    let directory = std::env::temp_dir().join(format!(
        "bez-native-profile-cache-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    let unchanged = [
        ("state", "mode=smart\n"),
        ("proxy-mode", "mode=socks\n"),
        ("ports", "socks=59198\nhttp=59199\n"),
        ("endpoint", "auto-maxspeed\n"),
        (
            "config.json",
            r#"{"inbounds":[],"outbounds":[{"tag":"fixture","protocol":"vless"}],"routing":{"rules":[]}}"#,
        ),
    ];
    for (name, contents) in unchanged {
        fs::write(directory.join(name), contents).unwrap();
    }
    fs::write(
        directory.join("auto-heal.json"),
        r#"{"backgroundEnabled":false,"intervalSeconds":300,"speedLimitMiBPerHour":0}"#,
    )
    .unwrap();
    let client = directory.join("native-client.json");
    fs::write(
        &client,
        json!({
            "schema": "bez.native.client.v1",
            "baseUrl": "https://127.0.0.1:1",
            "configToken": "DEMO-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL"
        })
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(&client, fs::Permissions::from_mode(0o600)).unwrap();

    // Each confirmed action must parse its cached profile before any platform
    // effect. A malformed local cache gives a deterministic native error on Linux
    // without an engine or external network. Custom uses the Smart base cache.
    let malformed_cache = r#"{"offline_fixture":"#;
    for profile in ["smart", "all", "ru"] {
        fs::write(
            directory.join(format!("config-{profile}.json")),
            malformed_cache,
        )
        .unwrap();
    }

    let server = Server::start(directory.clone());
    let (status, session) = server.request("GET", "/api/v1/session", None, &[]);
    assert_eq!(status, 200, "{session}");
    let session: Value = serde_json::from_str(&session).unwrap();
    let token = session["csrfToken"].as_str().unwrap();
    for profile in ["smart", "full", "except-ru", "custom"] {
        let (status, body) = server.request(
            "POST",
            "/api/v1/actions",
            Some(json!({
                "action": "profile",
                "value": profile,
                "confirmation": "profile-cache"
            })),
            &[("X-Bez-CSRF", token)],
        );
        assert_eq!(status, 503, "{profile}: {body}");
        let response: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            response["code"], "native_command_failed",
            "{profile}: {body}"
        );
        assert!(
            response["error"]
                .as_str()
                .is_some_and(|error| error.starts_with("EOF while parsing a value")),
            "confirmed {profile} must reach native cache validation: {body}"
        );
        for (name, contents) in unchanged {
            assert_eq!(
                fs::read(directory.join(name)).unwrap(),
                contents.as_bytes(),
                "invalid cached {profile} changed {name}"
            );
        }
    }

    drop(server);
    fs::remove_dir_all(directory).unwrap();
}
