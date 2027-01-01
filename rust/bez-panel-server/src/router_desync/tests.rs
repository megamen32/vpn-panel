#[test]
fn scope_parity() {
    assert_eq!(
        super::normalize("HTTPS://B.Example/path, a.example; b.example #x.com bad-.com localhost"),
        ["a.example", "b.example"]
    );
}
use super::*;
#[test]
fn views_escape_status_and_only_offer_controls_when_online() {
    let offline = view::render(&json!({"reachable":false,"error":"<offline>"}), "hidden");
    assert!(offline.contains("&lt;offline&gt;") && !offline.contains("Save scope and refresh"));
    let page = view::render(
        &json!({"reachable":true,"serviceRunning":true,"scopeConfig":{"domains":["</textarea>"]},"job":{"running":true}}),
        "<script>bad</script>",
    );
    assert!(page.contains("&lt;script&gt;bad") && page.contains("&lt;/textarea&gt;"));
    assert!(page.contains("disabled>Enable desync") && page.contains("Save scope and refresh"));
}
#[tokio::test]
#[ignore = "run with tests/router-desync-http.sh and an isolated PostgreSQL cluster"]
async fn disposable_http() {
    let socket = std::env::var("DESYNC_TEST_SOCKET").unwrap();
    assert_eq!(
        std::env::var("VPN_PANEL_ROUTER_HOST").unwrap(),
        "fixture.invalid"
    );
    let db = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(
            sqlx::postgres::PgConnectOptions::new()
                .socket(socket)
                .database("postgres")
                .username("fixture"),
        )
        .await
        .unwrap();
    let store = Store {
        traffic: Default::default(),
        checks: Default::default(),
        probe: Default::default(),
        base: "http://localhost".into(),
        site: Default::default(),
        results: Arc::new(".".into()),
        mac_key: None,
        policy: Arc::new("policy.json".into()),
        db,
        health_key: None,
        workers: Arc::new(Semaphore::new(1)),
    };
    let app = routes()
        .route_layer(axum::middleware::from_fn_with_state(
            store.clone(),
            accounts::admin,
        ))
        .with_state(store);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let request = |path: &'static str, body: &'static str, cookie: &'static str| async move {
        use tokio::io::AsyncReadExt;
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let method = if body.is_empty() { "GET" } else { "POST" };
        let media = if body.starts_with('{') {
            "application/json"
        } else {
            "application/x-www-form-urlencoded"
        };
        stream.write_all(format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nCookie: vpn_panel_sid={cookie}\r\nConnection: close\r\nContent-Type: {media}\r\nContent-Length: {}\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
        let mut out = String::new();
        stream.read_to_string(&mut out).await.unwrap();
        out
    };
    const STATUS: &str = "/api/admin/router/desync/status";
    const ACTION: &str = "/api/admin/router/desync/action";
    assert!(request(STATUS, "", "").await.starts_with("HTTP/1.1 401"));
    assert!(request(ACTION, "action=stop", "ordinary")
        .await
        .starts_with("HTTP/1.1 401"));
    assert!(request(ACTION, "action=invalid", "fixture")
        .await
        .starts_with("HTTP/1.1 400"));
    assert!(request(
        "/api/admin/router/desync/scope",
        r#"{"domains":null}"#,
        "fixture"
    )
    .await
    .starts_with("HTTP/1.1 400"));
    assert!(!Path::new("calls").exists());
    fs::write("offline", "").await.unwrap();
    assert!(request(PAGE, "", "fixture")
        .await
        .contains("Router unreachable"));
    fs::remove_file("offline").await.unwrap();
    let response = request(STATUS, "", "fixture").await;
    assert!(
        response.contains("application/json; charset=utf-8"),
        "{response}"
    );
    let state: Value = serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(
        state["status"]["plan"]["resolverFiles"],
        json!(["/fixture/resolved.lst"])
    );
    assert_eq!(load(file("STATUS_CACHE")).await.unwrap(), state["status"]);
    assert!(
        request("/admin/router/desync?message=%3Cok%3E", "", "fixture")
            .await
            .contains("&lt;ok&gt;")
    );
    fs::write("disabled", "").await.unwrap();
    for action in ["action=start", "action=reload"] {
        assert!(request(ACTION, action, "fixture")
            .await
            .contains("desync%20is%20disabled%20by%20the%20owner"));
    }
    let stop = request(ACTION, "action=stop&return_to=%2F%2Fexample.org", "fixture").await;
    assert!(
        stop.contains("location: /admin/router/desync?message=zapret%20stop%3A%20stopped"),
        "{stop}"
    );
    fs::remove_file("disabled").await.unwrap();
    save("JOB", &json!({"running":true})).await.unwrap();
    assert!(request(
        ACTION,
        r#"{"action":"refresh","return_to":"/admin"}"#,
        "fixture"
    )
    .await
    .contains("/admin?message=a%20refresh%20is%20already%20running"));
    fs::remove_file(file("JOB")).await.unwrap();
    for fail in [true, false] {
        if fail {
            fs::write("fail", "").await.unwrap()
        } else {
            fs::remove_file("fail").await.unwrap()
        }
        let out = request(
            "/api/admin/router/desync/scope",
            "domains=Z.example%3Ba.example%20z.example",
            "fixture",
        )
        .await;
        assert!(out.contains("scope%20saved%3A%202%20domains"), "{out}");
        let config = scope().await.unwrap();
        assert_eq!(config["source"], "admin:tester");
        assert_eq!(config["domains"], json!(["a.example", "z.example"]));
        let job = tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                if let Ok(v) = load(file("JOB")).await {
                    if v["running"] == false {
                        break v;
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(job["ok"], !fail, "{job}");
        fs::remove_file(file("JOB")).await.unwrap();
    }
    let calls = fs::read_to_string("calls").await.unwrap();
    assert!(
        calls.contains("mv -f '/fixture/resolved.lst.panel-backup'")
            && !calls.contains("zapret restart")
    );
    assert_eq!(
        fs::read_to_string("uploaded").await.unwrap(),
        "a.example\nz.example\n"
    );
    assert_eq!(
        load(file("STATE")).await.unwrap()["services"][0]["addresses"][0],
        "192.0.2.3"
    );
    assert_eq!(
        fs::read_to_string(file("AUDIT_LOG"))
            .await
            .unwrap()
            .lines()
            .count(),
        3
    );
    for (action, expected) in [
        ("action=start", "zapret%20start%3A%20running"),
        ("action=reload", "zapret%20restart%3A%20running"),
    ] {
        assert!(request(ACTION, action, "fixture").await.contains(expected));
    }
    let calls = fs::read_to_string("calls").await.unwrap();
    assert!(calls.contains("nft delete table inet zapret 2>/dev/null; /etc/init.d/zapret start"));
    assert!(calls.contains("/etc/init.d/zapret restart 2>&1 || true"));
    server.abort();
}
