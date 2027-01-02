use super::*;
use bez_domain::{CandidateState, NetworkContext, NetworkKind, SelectorState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(target_os = "linux")]
use tokio::time::{sleep, Duration};

#[test]
fn keeps_legacy_get_routes_and_query() {
    let request = WebRequest {
        method: HttpMethod::Get,
        host: "localhost".into(),
        target: "/api/server-policy?refresh=1".into(),
        csrf_token: None,
    };
    let routed = route_request(&request, "csrf").expect("route");
    match routed {
        RoutedRequest::Get { route, target } => {
            assert_eq!(route, GetRoute::ServerPolicy);
            assert_eq!(target.path, "/api/server-policy");
        }
        RoutedRequest::Post { .. } => panic!("expected GET"),
    }
}

#[test]
fn protects_post_routes_with_host_and_csrf_contract() {
    let request = WebRequest {
        method: HttpMethod::Post,
        host: "127.0.0.1".into(),
        target: "/api/connection".into(),
        csrf_token: Some("csrf".into()),
    };
    assert!(matches!(
        route_request(&request, "csrf"),
        Ok(RoutedRequest::Post {
            route: PostRoute::Connection,
            ..
        })
    ));
    let mut bad = request;
    bad.csrf_token = None;
    assert_eq!(route_request(&bad, "csrf"), Err(WebError::CsrfRequired));
    let response = render_error(&WebError::CsrfRequired);
    assert_eq!(response.status, StatusCode::Forbidden);
    assert!(response.body.contains("Команда отклонена"));
}

#[test]
fn renders_view_models_without_exposing_markup() {
    let view = DashboardViewModel {
        version: "1.0\"<".into(),
        connection: "smart-dns".into(),
        profile: "smart".into(),
        endpoint: "de".into(),
        endpoints: vec![EndpointViewModel {
            tag: "edge<&".into(),
            transport: "xhttp".into(),
            healthy: true,
            latency_ms: Some(12),
        }],
        notice: None,
    };
    let html = render_dashboard(&view);
    assert!(html.contains("1.0&quot;&lt;"));
    assert!(html.contains("edge&lt;&amp;"));
    assert!(!html.contains("edge<&"));
}

#[test]
fn renders_pac_with_typed_ports_and_escaped_domains() {
    let pac = PacViewModel {
        direct_domains: vec!["example.org".into()],
        proxy_domains: vec!["proxy.example.org".into()],
        blocked_domains: vec!["bad\"host".into()],
        http_port: 28109,
        socks_port: 28108,
    };
    let rendered = render_pac(&pac);
    assert!(rendered.contains("127.0.0.1:28109"));
    assert!(rendered.contains("bad\\\"host"));
}

fn test_state() -> State {
    State::new(
        NetworkContext {
            kind: NetworkKind::Unknown,
            interface: "test".into(),
            fingerprint: "test".into(),
            mtu: None,
            ipv6: false,
        },
        SelectorState {
            capabilities: Vec::new(),
            selected: Some("initial".into()),
            generation: 1,
            pending_generation: None,
        },
        false,
    )
}

#[test]
fn v1_contract_matches_shared_metadata_shape() {
    let contract = v1_contract();
    assert_eq!(contract["schema"], "bez.desktop.contract.v1");
    assert_eq!(contract["hostsGroups"][0]["id"], "all");
    assert_eq!(contract["hostActions"]["sync"], "Синхронизировать hosts");
    assert_eq!(
        contract["statusLabels"]["degraded"],
        "BezVPN: проверьте соединение"
    );
    assert_eq!(
        contract["confirmationUi"]["proceed"],
        "Продолжить всё равно"
    );
    assert_eq!(
        contract["confirmations"]["hosts-unverified"]["action"],
        "hosts-target"
    );
    assert!(contract["profiles"][2]["aliases"]
        .as_array()
        .expect("profile aliases")
        .iter()
        .any(|alias| alias == "accept-rule"));
    for action in [
        "profile",
        "connection",
        "endpoint",
        "endpoint-auto-ping",
        "endpoint-auto-speed",
        "endpoint-auto-balanced",
        "update",
        "upgrade",
        "auto-update",
        "check",
        "route-check",
        "hosts-target",
        "wsl-integration",
        "hosts-group",
        "stop-active-tunnel",
        "stop-all-bez-tunnels",
        "off",
    ] {
        assert!(
            contract["actions"].get(action).is_some(),
            "missing {action}"
        );
    }
    assert_eq!(contract["menu"][0]["id"], "status");
    assert_eq!(contract["menu"][10]["id"], "hosts");
}

#[test]
fn real_desktop_state_overrides_probe_lease_without_fabricating_vpn() {
    let state = test_state();
    let desktop = DesktopSnapshot {
        profile: "smart".into(),
        selected_endpoint: "auto-maxspeed".into(),
        proxy_mode: "socks".into(),
        http_port: 28109,
        socks_port: 28108,
        socks_listening: true,
        smart_dns_configured: false,
        global_proxy_requested: false,
        vpn_configured: false,
    };
    let payload = v1_with_desktop_snapshot(v1_state(&state, "csrf"), &desktop);
    assert_eq!(payload["connection"], "local");
    assert_eq!(payload["running"], true);
    assert_eq!(payload["endpoint"]["selected"], "auto-maxspeed");
    assert!(payload["endpoint"]["active"].is_null());
    assert_eq!(payload["endpoint"]["strategy"], "maxspeed");
    assert_eq!(payload["smartDns"]["running"], false);
    assert_eq!(payload["proxy"]["socks"], 28108);
    let mut uncertain = desktop.clone();
    uncertain.global_proxy_requested = true;
    let payload = v1_with_desktop_snapshot(v1_state(&state, "csrf"), &uncertain);
    assert_eq!(payload["connection"], "unknown");
}

#[test]
fn v1_state_contains_cross_platform_placeholders_and_capability_menu() {
    let state = test_state();
    let rendered = v1_state(&state, "csrf");
    assert_eq!(
        rendered["capabilities"]["actions"],
        serde_json::json!(["endpoint"])
    );
    assert!(rendered["menu"].is_array());
    assert!(rendered["proxyDiagnostics"].is_object());
    assert!(rendered["support"].is_object());
    assert_eq!(rendered["wsl"]["status"], "unsupported");
    assert_eq!(rendered["smartDns"]["state"], "unknown");
    assert_eq!(rendered["network"]["label"], "");
    assert_eq!(rendered["csrfToken"], "csrf");
    assert_eq!(rendered["endpoint"]["statusLabel"], "Выход: initial");
    assert_eq!(rendered["capabilities"]["profiles"], serde_json::json!([]));
    assert_eq!(
        rendered["capabilities"]["connections"],
        serde_json::json!([])
    );
    assert_eq!(
        rendered["capabilities"]["transports"],
        serde_json::json!([])
    );
}

#[test]
fn release_version_is_compiled_with_the_runtime() {
    assert_eq!(
        runtime_release_version(),
        option_env!("BEZ_RELEASE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn v1_action_validation_matches_dispatch_boundary() {
    let state = test_state();
    assert_eq!(
        validate_v1_action(&serde_json::json!(null), &state),
        Err("invalid_action")
    );
    assert_eq!(
        validate_v1_action(
            &serde_json::json!({"action":"endpoint", "value":"candidate", "extra":true}),
            &state
        ),
        Err("invalid_action")
    );
    assert_eq!(
        validate_v1_action(
            &serde_json::json!({"action":"does-not-exist", "value":"candidate"}),
            &state
        ),
        Err("unknown_action")
    );
    assert_eq!(
        validate_v1_action(
            &serde_json::json!({"action":"profile", "value":"smart"}),
            &state
        ),
        Err("unsupported_action")
    );

    let mut eligible = CandidateState::new("candidate");
    eligible.eligible = true;
    let mut state = state;
    state.candidates.insert("candidate".into(), eligible);
    assert_eq!(
        validate_v1_action(
            &serde_json::json!({"action":"endpoint", "value":"candidate", "enabled":true}),
            &state
        ),
        Err("invalid_action")
    );
    assert_eq!(
        validate_v1_action(
            &serde_json::json!({"action":"endpoint", "value":""}),
            &state
        ),
        Err("invalid_value")
    );
    assert_eq!(
        validate_v1_action(
            &serde_json::json!({"action":"endpoint", "value":"candidate"}),
            &state
        ),
        Ok("candidate".into())
    );
}

#[test]
fn unsupported_action_is_typed_and_never_applied() {
    let response = unsupported_action_response();
    assert_eq!(response.status, StatusCode::BadRequest);
    assert!(response.body.contains("\"code\":\"unsupported_action\""));
    assert!(!response.body.contains("accepted"));
}

#[cfg(target_os = "linux")]
async fn request(address: std::net::SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(address).await.expect("connect");
    let request = request.replace("127.0.0.1:28110", &format!("127.0.0.1:{}", address.port()));
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.expect("read");
    String::from_utf8(response).expect("utf8")
}

#[cfg(target_os = "linux")]
async fn post_json(
    address: std::net::SocketAddr,
    target: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> String {
    let mut raw_request = format!(
            "POST {target} HTTP/1.1\r\nHost: 127.0.0.1:28110\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
    for (name, value) in headers {
        raw_request.push_str(&format!("{name}: {value}\r\n"));
    }
    raw_request.push_str("\r\n");
    raw_request.push_str(body);
    request(address, &raw_request).await
}

#[tokio::test]
async fn serves_one_interactive_page_at_both_paths() {
    let mut bodies = Vec::new();
    for target in ["/", "/advanced"] {
        let (commands, _) = mpsc::channel(1);
        let state = Arc::new(RwLock::new(test_state()));
        let response = handle_http_request(
            RawHttpRequest {
                local_port: DEFAULT_WEB_PORT,
                method: HttpMethod::Get,
                target: target.into(),
                host: "127.0.0.1:28110".into(),
                origin: None,
                csrf_token: None,
                bez_csrf: None,
                cookies: None,
                body: Vec::new(),
            },
            state,
            commands,
            "safe-token",
        )
        .await;
        assert_eq!(response.status, StatusCode::Ok);
        assert!(
            response.body.contains("/api/v1/state"),
            "page must refresh real state"
        );
        assert!(
            response.body.contains("/api/v1/actions"),
            "page must dispatch user actions"
        );
        for id in ["transition-steps", "wsl-section", "fact-pac", "site-groups"] {
            assert!(response.body.contains(id), "page must keep {id}");
        }
        assert!(response.body.contains("safe-token"));
        assert!(!response.body.contains("__BEZ_CSRF__"));
        assert!(response
            .body
            .contains("href=\"data:image/svg+xml,%3Csvg xmlns=%22http://"));
        bodies.push(response.body);
    }
    assert_eq!(bodies[0], bodies[1], "there is one web page, not two");
}

// On macOS and Windows the installed client answers these requests instead of
// the controller, so there is nothing to look at there.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn serves_state_and_dispatches_one_typed_action() {
    let (commands, mut received) = mpsc::channel(1);
    let state = Arc::new(RwLock::new(test_state()));
    let server = WebServer::bind("127.0.0.1:0", state, commands, "csrf")
        .await
        .expect("bind");
    let address = server.local_addr().expect("local address");
    let (shutdown, signal) = oneshot::channel();
    let task = tokio::spawn(server.run(signal));
    sleep(Duration::from_millis(5)).await;

    let status = request(
        address,
        "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(status.starts_with("HTTP/1.1 200"));
    assert!(status.contains("\"interface\":\"test\""));

    let bad_host = request(
        address,
        "GET /api/status HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(bad_host.starts_with("HTTP/1.1 403"));

    let missing_csrf = request(
            address,
            "POST /api/endpoint HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 24\r\nConnection: close\r\n\r\n{\"endpoint\":\"candidate\"}",
        )
        .await;
    assert!(missing_csrf.starts_with("HTTP/1.1 403"));

    let accepted = request(
            address,
            "POST /api/endpoint HTTP/1.1\r\nHost: 127.0.0.1\r\nX-CSRF-Token: csrf\r\nContent-Length: 24\r\nConnection: close\r\n\r\n{\"endpoint\":\"candidate\"}",
        )
        .await;
    assert!(accepted.starts_with("HTTP/1.1 202"));
    assert_eq!(
        received.recv().await,
        Some(Command::ManualSwitch {
            candidate: "candidate".into()
        })
    );

    let invalid = request(
            address,
            "POST /api/endpoint HTTP/1.1\r\nHost: 127.0.0.1\r\nX-CSRF-Token: csrf\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        .await;
    assert!(invalid.starts_with("HTTP/1.1 400"));

    let _ = shutdown.send(());
    task.await.expect("server task").expect("server result");
}

// On macOS and Windows the installed client answers these requests instead of
// the controller, so there is nothing to look at there.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn serves_v1_contract_state_session_and_guarded_action() {
    let (commands, mut received) = mpsc::channel(1);
    let state = Arc::new(RwLock::new(test_state()));
    let mut candidate = CandidateState::new("candidate");
    candidate.eligible = true;
    state
        .write()
        .await
        .candidates
        .insert("candidate".into(), candidate);
    let server = WebServer::bind("127.0.0.1:0", Arc::clone(&state), commands, "csrf")
        .await
        .expect("bind");
    let address = server.local_addr().expect("local address");
    let (shutdown, signal) = oneshot::channel();
    let task = tokio::spawn(server.run(signal));
    sleep(Duration::from_millis(5)).await;

    let contract = request(
        address,
        "GET /api/v1/contract HTTP/1.1\r\nHost: 127.0.0.1:28110\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(contract.starts_with("HTTP/1.1 200"));
    assert!(contract.contains("bez.desktop.contract.v1"));
    let body: serde_json::Value =
        serde_json::from_str(contract.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(
        body["page"],
        page_capabilities(cfg!(target_os = "android"), cfg!(target_os = "macos"))
    );

    let state_response = request(
        address,
        "GET /api/v1/state HTTP/1.1\r\nHost: 127.0.0.1:28110\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(state_response.starts_with("HTTP/1.1 200"));
    assert!(state_response.contains("bez.desktop.state.v1"));

    let session = request(
        address,
        "GET /api/v1/session HTTP/1.1\r\nHost: 127.0.0.1:28110\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(session.starts_with("HTTP/1.1 200"));
    assert!(session.contains("csrfToken"));

    let bad_origin = request(
            address,
            "GET /api/v1/state HTTP/1.1\r\nHost: 127.0.0.1:28110\r\nOrigin: http://evil.test:28110\r\nConnection: close\r\n\r\n",
        )
        .await;
    assert!(bad_origin.starts_with("HTTP/1.1 403"));

    let bad_host = request(
        address,
        "GET /api/v1/state HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(bad_host.starts_with("HTTP/1.1 403"));

    let wrong_method = post_json(
        address,
        "/api/v1/contract",
        &[("Origin", "http://127.0.0.1:28110"), ("X-Bez-CSRF", "csrf")],
        "{}",
    )
    .await;
    assert!(wrong_method.starts_with("HTTP/1.1 405"));

    let missing_csrf =
        post_json(address, "/api/v1/actions", &[], "{\"action\":\"endpoint\"}").await;
    assert!(missing_csrf.starts_with("HTTP/1.1 403"));

    let accepted = post_json(
        address,
        "/api/v1/actions",
        &[("Origin", "http://127.0.0.1:28110"), ("X-Bez-CSRF", "csrf")],
        "{\"action\":\"endpoint\",\"value\":\"candidate\"}",
    )
    .await;
    assert!(accepted.starts_with("HTTP/1.1 202"));
    assert_eq!(
        received.recv().await,
        Some(Command::ManualSwitch {
            candidate: "candidate".into()
        })
    );

    let _ = shutdown.send(());
    task.await.expect("server task").expect("server result");
}

/// A change holds the lock here. The action with a needless value goes no
/// further than the validation, so nothing happens on this machine.
#[tokio::test]
async fn a_check_of_the_exits_does_not_wait_for_a_change() {
    let _change = NATIVE_ACTION_LOCK.lock().await;
    let code = |action: &str| {
        let payload = serde_json::json!({"action": action, "value": "needless"});
        async move {
            let state = Arc::new(RwLock::new(test_state()));
            json_output(&perform_desktop_action(payload, state, "csrf").await.body)["code"].clone()
        }
    };
    assert_ne!(code("check").await, "operation_busy");
    assert_eq!(code("off").await, "operation_busy");
}

#[test]
fn the_page_contract_keeps_desktop_features_and_declares_device_differences() {
    let mac = page_capabilities(false, true);
    let android = page_capabilities(true, false);
    let rendered = bez_page::render("safe-token", false);
    for (field, attribute) in [
        ("sections", "data-bez-section=\""),
        ("controls", "data-bez-control=\""),
    ] {
        let advertised = mac[field].as_array().unwrap();
        let mut markup: Vec<_> = rendered
            .split(attribute)
            .skip(1)
            .map(|tail| tail.split_once('"').unwrap().0)
            .collect();
        markup.sort_unstable();
        markup.dedup();
        let mut declared: Vec<_> = advertised.iter().map(|id| id.as_str().unwrap()).collect();
        declared.sort_unstable();
        assert_eq!(declared, markup);
    }
    assert!(mac["sections"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("telegram")));
    assert!(!android["sections"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("telegram")));
    assert!(!android["controls"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("smart-dns-health-settings")));
}
