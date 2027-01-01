#[test]
fn route_parity() {
    let html = super::check_html(
        &serde_json::json!({"input":"<test>","route":"local-proxy","localRoute":"proxy","publicRoute":"direct","vpnRoute":"unknown"}),
    );
    for expected in [
        "Yes — in the local network only.",
        "&lt;test&gt;",
        "quickVpnRoute('smart-dns')",
        "no VPN rule",
    ] {
        assert!(html.contains(expected), "{expected}");
    }
}

use super::*;
#[test]
fn catalog_and_editor() {
    let c: Value = serde_json::from_str(include_str!(
        "../../../../../vpn-testing/restricted-services.json"
    ))
    .unwrap();
    assert!(probes::valid_catalog(&c));
    let draft = catalog::legacy(c.clone()).unwrap();
    let forms = services::render(
        &draft,
        &[json!({"id":"vpn2","capabilities":{"lanEgress":false}})],
    );
    assert!(forms.contains("requires LAN egress"));
    assert_eq!(
        forms.matches("Save service").count(),
        list(&c["services"]).len()
    );
    let rules = json!([{"id":"test","text":"example.ua","match":"suffix","through":["vpn2"],"conditions":["internalDns"]}]);
    let page = editor::render(list(&rules), "revision", &json!(["</script>"]));
    assert!(page.contains("data-locked=\"1\""));
    assert!(page.contains("\\u003c/script>"));
    assert!(!page.contains("${"));
}
#[test]
fn status_is_observational() {
    let c = json!({"updatedAt":"2026-12-01","services":[{"id":"demo","route":"proxy"}]});
    let mut v = json!({"schemaVersion":2,"observationalOnly":true,"durationMs":9,"generatedAt":"2026-12-01T12:00:00Z","catalogUpdatedAt":"2026-12-01","run":{"probes":true,"externalFeeds":false,"attempts":1,"laneConcurrency":1},"sourceSummary":{"configured":0,"fetched":0,"failed":0,"skipped":0,"rules":0},"feeds":[],"laneDefinitions":[{"id":"lane","label":"Test","kind":"direct"}],"rows":[{"id":"demo","label":"Demo","restriction":"Test","route":"proxy","externalFeeds":[],"lanes":{"lane":{"reachable":true,"stability":"stable","attempts":1,"successes":1,"httpCode":403,"latencyMs":1,"error":null,"remoteIp":null,"evidence":[{"attempt":1,"startedAt":"2026-12-01","durationMs":1,"curlExitCode":0,"reachable":true,"httpCode":403,"latencyMs":1,"remoteIp":null,"error":null}]}}}],"summary":{"lane":{"reachable":1,"stable":1,"flaky":0,"down":0,"skipped":0,"total":1,"attempts":1,"successes":1}}});
    let time = catalog::timestamp(s(&v["generatedAt"])).unwrap();
    let html = probes::render(&c, Ok(Some(v.clone())), time);
    assert!(html.contains("up to date") && html.contains("stable · HTTP 403"));
    assert!(probes::render(&c, Ok(Some(v.clone())), time + 5400001).contains("stale"));
    v["rows"][0]["lanes"]["lane"]["attempts"] = json!(2);
    assert!(probes::render(&c, Ok(Some(v)), time).contains("status file error"));
}

#[tokio::test]
#[ignore = "runs a disposable PostgreSQL cluster via pg_virtualenv"]
async fn loopback() {
    use std::{fs, os::unix::fs::PermissionsExt, sync::Arc};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if std::env::var_os("DNS_PAGE_FIXTURE").is_none() {
        let root = std::env::temp_dir().join(format!("dns-page-{}", rand::random::<u64>()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let status = std::process::Command::new("pg_virtualenv")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &root)
            .env("TMPDIR", &root)
            .env("DNS_PAGE_FIXTURE", "1")
            .env("VPN_PANEL_SECURE_CONFIG", root.join("fake.json"))
            .env("VPN_PANEL_XRAY_GEO_DIR", &root)
            .current_dir(&root)
            .arg("-t")
            .arg(std::env::current_exe().unwrap())
            .args(["dns_page::tests::loopback", "--ignored", "--nocapture"])
            .status()
            .unwrap();
        fs::remove_dir_all(&root).unwrap();
        assert!(status.success());
        return;
    }
    let db = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::postgres::PgConnectOptions::new())
        .await
        .unwrap();
    sqlx::raw_sql("CREATE TEMP TABLE accounts(id text,role text,enabled bool); CREATE TEMP TABLE sessions(id text,account_id text,expires_at timestamptz); INSERT INTO accounts VALUES ('a','admin',true),('b','user',true); INSERT INTO sessions VALUES ('admin-test','a',now()+interval '5 minutes'),('user-test','b',now()+interval '5 minutes');").execute(&db).await.unwrap();
    for dir in ["private", "data", "vpn-testing"] {
        fs::create_dir(dir).unwrap()
    }
    fs::write("private/infrastructure.json",json!({"smartEdgePresets":{},"vpsRegistry":[{"id":"demo","label":"Registry","publicIp":"192.0.2.9"}],"routing":{"controlDirectCidrs":["192.0.2.1/32"]}}).to_string()).unwrap();
    fs::set_permissions(
        "private/infrastructure.json",
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    fs::write("fake.json", r#"{"vps_list":[],"password":"never-render"}"#).unwrap();
    fs::write("data/smart-edge-targets.json",r#"[{"id":"a","sshHost":"fake","publicIp":"192.0.2.2"},{"id":"b","sshHost":"fake","publicIp":"192.0.2.3"}]"#).unwrap();
    fs::write(
        "data/smart-edge-state.json",
        r#"{"activeEdgeId":"a","lastAction":"validate","lastActionOutput":"<escaped>"}"#,
    )
    .unwrap();
    fs::write("geoip.dat", [0u8; 1024]).unwrap();
    fs::write(
        "vpn-testing/restricted-services.json",
        include_bytes!("../../../../../vpn-testing/restricted-services.json"),
    )
    .unwrap();
    fs::write("policy.json",r#"{"rules":[{"id":"local","text":"example.org","match":"suffix","through":["vpn2"],"conditions":["internalDns"]}]}"#).unwrap();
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
        workers: Arc::new(tokio::sync::Semaphore::new(1)),
    };
    let app = axum::Router::new()
        .route("/admin/smart-dns", axum::routing::get(page))
        .route_layer(axum::middleware::from_fn_with_state(
            store.clone(),
            super::super::accounts::admin,
        ))
        .with_state(store);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let request = |query: &'static str, cookie: &'static str, accept: &'static str| async move {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(format!("GET /admin/smart-dns{query} HTTP/1.1\r\nHost: localhost\r\nAccept: {accept}\r\nCookie: vpn_panel_sid={cookie}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut out = String::new();
        stream.read_to_string(&mut out).await.unwrap();
        out
    };
    let anon = request("", "", "text/html").await;
    assert!(anon.starts_with("HTTP/1.1 302") && anon.contains("location: /admin"));
    assert!(request("", "user-test", "application/json")
        .await
        .starts_with("HTTP/1.1 401"));
    let html = request(
        "?check=example.org&edgeMessage=%3Cok%3E&edgeError=bad",
        "admin-test",
        "text/html",
    )
    .await;
    for needle in [
        "HTTP/1.1 200",
        "text/html; charset=utf-8",
        "restricted-services",
        "first probe",
        "Registry SNI · Remote Edge",
        "service-catalog-editor",
        "Save service",
        "geo-catalog",
        "1.0 KiB",
        "&lt;ok&gt;",
        "&lt;escaped&gt;",
        "Already primary",
        "select-primary",
        "smart-edge/deploy",
        "smart-edge/validate",
        "Yes — in the local network only.",
        "policy-delivery",
        "routing-rules-form",
        "192.0.2.1/32",
        "Expected DNS routes",
    ] {
        assert!(
            html.contains(needle),
            "missing {needle}: {}",
            &html[..html.len().min(160)]
        );
    }
    assert!(!html.contains("never-render") && !html.contains("${"));
    fs::write("data/restricted-services-status.json", "{").unwrap();
    let invalid = request("?check=%20%2F", "admin-test", "text/html").await;
    assert!(invalid.contains("cannot parse host") && invalid.contains("status file error"));
    assert!(request("?check=a&check=b", "admin-test", "text/html")
        .await
        .starts_with("HTTP/1.1 400"));
    fs::write("data/service-catalog.json", "{}").unwrap();
    assert!(request("", "admin-test", "text/html")
        .await
        .starts_with("HTTP/1.1 500"));
    server.abort();
}
