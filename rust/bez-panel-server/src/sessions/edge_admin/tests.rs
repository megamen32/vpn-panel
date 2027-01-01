use super::*;
#[test]
fn override_replaces_preset_and_stale_primary_falls_back() {
    let infra = serde_json::json!({"smartEdgePresets":{"z":{"id":"z","label":"Z"}},"vpsRegistry":[{"id":"z","sshHost":"fixture"}]});
    let custom = serde_json::json!({"targets":[{"id":" a ","sshHost":"fake","publicIp":"192.0.2.1"},{"id":"z","sshHost":"other","publicIp":"192.0.2.2"}]});
    let ts = targets(&infra, None, &custom, false).unwrap();
    assert_eq!(ts[0]["id"], "a");
    assert_eq!(ts[1]["label"], "z");
    assert_eq!(
        state(&ts, serde_json::json!({"activeEdgeId":"missing"}))["activeEdgeId"],
        "a"
    );
}
#[test]
fn secure_alias_and_custom_capabilities() {
    let infra = json!({"smartEdgePresets":{"x":{"id":"x","publicIp":"192.0.2.3"}},"vpsRegistry":[{"id":"x","aliases":["my-edge"]}]});
    let secure = json!({"vps_list":[{"id":"my_edge","host":"fixture","username":"user","port":2222,"password":"never-return"}]});
    let ts=targets(&infra,Some(&secure),&json!([{"id":"y","sshHost":"fake","publicIp":"192.0.2.2","capabilities":{"publicDnsEdge":true,"lanEgress":"false","dedicatedPublicDnsProfile":"other"}}]),false).unwrap();
    assert_eq!(ts[0]["sshPort"], 2222);
    assert_eq!(ts[0]["id"], "x");
    assert!(!json!(ts).to_string().contains("never-return"));
    assert_eq!(
        ts[1]["capabilities"],
        json!({"publicDnsEdge":true,"lanEgress":false})
    );
}

#[tokio::test]
async fn loopback_actions() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Isolate cwd and PATH from concurrent test threads.
    if std::env::var_os("EDGE_TEST_CHILD").is_none() {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/edge-{}", rand::random::<u64>()));
        std::fs::create_dir_all(root.join("scripts/smartedge-go")).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .env_clear()
            .env("EDGE_TEST_CHILD", "1")
            .env("PATH", &root)
            .env("TMPDIR", &root)
            .env("VPN_PANEL_SECURE_CONFIG", root.join("fake.json"))
            .current_dir(&root)
            .arg("edge_admin::tests::loopback_actions")
            .arg("--nocapture")
            .status()
            .unwrap();
        std::fs::remove_dir_all(root).unwrap();
        assert!(status.success());
        return;
    }
    let root = std::env::current_dir().unwrap();
    for name in ["go", "scp", "ssh", "bash", "curl"] {
        fs::write(
            name,
            r#"#!/bin/sh
echo "${0##*/} $*" >> "$TMPDIR/calls"
case "${0##*/}" in
curl) if [ -e "$TMPDIR/fail" ]; then echo wrong; else echo 192.0.2.2; fi;;
ssh) if [ -e "$TMPDIR/fail" ]; then echo refused >&2; exit 1; fi;;
scp) case "$7" in */stream.conf) /bin/cp "$7" "$TMPDIR/rendered";; esac;;
esac
"#,
        )
        .await
        .unwrap();
        fs::set_permissions(name, std::fs::Permissions::from_mode(0o700))
            .await
            .unwrap();
    }
    fs::create_dir("private").await.unwrap();
    fs::write("private/infrastructure.json",json!({"smartEdgePresets":{"vusa":{"id":"vusa"}},"vpsRegistry":[{"id":"vusa","sshHost":"fake","label":"Fake"}]}).to_string()).await.unwrap();
    fs::set_permissions(
        "private/infrastructure.json",
        std::fs::Permissions::from_mode(0o600),
    )
    .await
    .unwrap();
    fs::write(
        "fake.json",
        r#"{"vps_list":[{"id":"lab","host":"192.0.2.2"}]}"#,
    )
    .await
    .unwrap();
    fs::create_dir("data").await.unwrap();
    fs::write(
        "data/smart-edge-targets.json",
        r#"[{"id":"lab","sshHost":"fake","publicIp":"192.0.2.2","ownSni":["*.example.org"]}]"#,
    )
    .await
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app: axum::Router = routes();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let request = |action: &'static str, body: &'static str| async move {
        let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let method = if action.is_empty() { "GET" } else { "POST" };
        let mime = if body.starts_with('{') {
            "application/json"
        } else {
            "application/x-www-form-urlencoded"
        };
        sock.write_all(format!("{method} /api/admin/smart-edge{action} HTTP/1.1\r\nHost: localhost\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
        let mut out = String::new();
        sock.read_to_string(&mut out).await.unwrap();
        println!("{}", out.lines().next().unwrap());
        out
    };
    let get = request("", "").await;
    assert!(get.contains("content-type: application/json; charset=utf-8"));
    let (page, _) = page_config().await.unwrap();
    assert_eq!(page["targets"].as_array().unwrap().len(), 1);
    assert!(get.contains("\"activeEdgeId\":\"vusa\""));
    for (a, b) in [
        ("/invalid", "targetId=lab"),
        ("/validate", "{}"),
        ("/deploy", "targetId="),
    ] {
        assert!(request(a, b).await.starts_with("HTTP/1.1 400"));
    }
    assert!(request("/select-primary", "targetId=vusa")
        .await
        .contains("edgeMessage="));
    assert!(!root.join("calls").exists() && !root.join("data/smart-edge-state.json").exists());
    fs::write("fail", "").await.unwrap();
    assert!(request("/select-primary", "targetId=lab")
        .await
        .contains("edgeError="));
    let calls = fs::read_to_string("calls").await.unwrap();
    assert_eq!(calls.matches("curl ").count(), 2);
    assert!(!calls.contains("bash"));
    assert!(request("/validate", "targetId=lab")
        .await
        .contains("edgeError="));
    let file = Path::new("data/smart-edge-state.json");
    let failed = read(file).await.unwrap();
    assert_eq!(failed["lastActionStatus"], "error");
    assert!(s(&failed, "lastActionOutput").contains("refused"));
    fs::remove_file("fail").await.unwrap();
    for a in ["/validate", "/deploy", "/select-primary"] {
        let out = request(a, r#"{"targetId":"lab"}"#).await;
        assert!(
            out.starts_with("HTTP/1.1 302")
                && out.contains(&format!(
                    "location: /admin/smart-dns?edgeMessage={}%20lab%3A%20OK",
                    &a[1..]
                )),
            "{out}"
        );
    }
    let calls = fs::read_to_string("calls").await.unwrap();
    assert!(
        calls.contains("nginx -t")
            && calls.contains("go build")
            && calls.contains("sudo systemctl restart smart-dns.service")
    );
    assert!(fs::read_to_string("rendered")
        .await
        .unwrap()
        .contains("hostnames;"));
    let saved = read(file).await.unwrap();
    assert_eq!(saved["activeEdgeId"], "lab");
    assert_eq!(saved["lastCanary"], "192.0.2.2");
    assert_eq!(saved["lastActionStatus"], "ok");
    fs::write(file, "{").await.unwrap();
    assert!(request("", "").await.starts_with("HTTP/1.1 500"));
    server.abort();
}

#[tokio::test]
async fn anonymous_requests_use_panel_auth_before_actions() {
    use super::super::{accounts, PgPoolOptions, Store};
    use tower::ServiceExt;
    let store = Store {
        traffic: Default::default(),
        checks: Default::default(),
        probe: Default::default(),
        base: "".into(),
        site: Default::default(),
        results: Default::default(),
        mac_key: None,
        policy: Default::default(),
        db: PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1:1/fixture")
            .unwrap(),
        health_key: None,
        workers: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
    };
    let app = routes().route_layer(axum::middleware::from_fn_with_state(store, accounts::admin));
    for (method, path) in [
        ("GET", "/api/admin/smart-edge"),
        ("POST", "/api/admin/smart-edge/deploy"),
    ] {
        for (accept, status) in [("application/json", 401), ("text/html", 302)] {
            let req = Request::builder()
                .method(method)
                .uri(path)
                .header(header::ACCEPT, accept)
                .body(axum::body::Body::empty())
                .unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            assert_eq!(res.status(), status);
            if status == 302 {
                assert_eq!(res.headers()[header::LOCATION], "/admin")
            }
        }
    }
}
#[test]
fn a_short_alias_does_not_claim_another_server() {
    let infra = json!({"smartEdgePresets":{"x":{"id":"x","specialRoutes":[1]}},"vpsRegistry":[{"id":"x","aliases":["de","192-0-2-3"]}]});
    let secure =
        json!({"vps_list":[{"id":"192.0.2.3","host":"a"},{"id":"de-e1-relay","host":"b"}]});
    let ts = targets(&infra, Some(&secure), &json!([]), true).unwrap();
    let found: Vec<_> = ts
        .iter()
        .map(|t| {
            (
                s(t, "id"),
                s(t, "sshHost"),
                t["specialRoutes"] == json!([1]),
            )
        })
        .collect();
    assert_eq!(found.len(), 2);
    assert!(found.contains(&("x", "a", true)));
    assert!(found.contains(&("de-e1-relay", "b", false)));
}
#[test]
fn command_output_tail_is_bounded() {
    let mut log = actions::Transcript::default();
    log.line(&"a".repeat(13000));
    let out = log.finish();
    assert_eq!(out.len(), 12000);
    assert!(out.ends_with('\n'));
}
