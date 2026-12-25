#![cfg(all(
    target_os = "linux",
    feature = "native-login-runtime",
    feature = "native-install-grants"
))]
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use bez_panel_server::{
    admin_users_http::AdminUsersService,
    probe_runner_fixture::FixtureScenario,
    probe_runner_fixture_http::mount_probe_fixture,
    session_admission::{Role, SessionPrincipal, COOKIE_NAME},
};
use serde_json::{json, Value};
use tower::ServiceExt;
#[derive(Clone)]
struct Sessions;
impl AdminUsersService for Sessions {
    async fn eligible_session(&self, cookie: &str) -> Result<Option<SessionPrincipal>, ()> {
        Ok(match cookie {
            "admin" => Some(SessionPrincipal {
                account_id: "admin".into(),
                role: Role::Admin,
            }),
            "user" => Some(SessionPrincipal {
                account_id: "user".into(),
                role: Role::User,
            }),
            _ => None,
        })
    }
    async fn list_users(&self) -> Result<Vec<Value>, ()> {
        panic!("probe should not access users")
    }
}
fn request(method: &str, path: &str, cookie: Option<&str>, origin: Option<&str>) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(path)
        .header("accept", "application/json");
    if let Some(cookie) = cookie {
        b = b.header("cookie", format!("{COOKIE_NAME}={cookie}"))
    }
    if let Some(origin) = origin {
        b = b.header("origin", origin)
    }
    b.body(Body::empty()).unwrap()
}
async fn json_body(response: axum::response::Response) -> Value {
    serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap()).unwrap()
}
#[tokio::test]
async fn authenticated_actual_child_status_conflict_sse_and_finish() {
    let app = mount_probe_fixture(
        Router::new(),
        Sessions,
        "https://fixture.invalid",
        FixtureScenario::Hold,
    )
    .unwrap();
    let run = "/api/admin/probe/run?node=mac&engine=both";
    let status = "/api/admin/probe/status";
    let logs = "/api/admin/probe/logs";
    for path in [status, logs] {
        assert_eq!(
            app.clone()
                .oneshot(request("GET", path, None, None))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            app.clone()
                .oneshot(request("GET", path, Some("user"), None))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        app.clone()
            .oneshot(request(
                "POST",
                run,
                Some("admin"),
                Some("https://evil.invalid")
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.clone()
            .oneshot(request(
                "POST",
                "/api/admin/probe/run?node=bad",
                Some("admin"),
                Some("https://fixture.invalid")
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        json_body(
            app.clone()
                .oneshot(request("GET", status, Some("admin"), None))
                .await
                .unwrap()
        )
        .await,
        json!({"status":"idle"})
    );
    let started = app
        .clone()
        .oneshot(request(
            "POST",
            run,
            Some("admin"),
            Some("https://fixture.invalid"),
        ))
        .await
        .unwrap();
    assert_eq!(started.status(), StatusCode::OK);
    let started = json_body(started).await;
    assert_eq!(started["status"], "running");
    let pid = started["pid"].as_u64().unwrap();
    assert!(pid > 0);
    let running = json_body(
        app.clone()
            .oneshot(request("GET", status, Some("admin"), None))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(running["status"], "running");
    assert_eq!(running["pid"], pid);
    assert!(running["started_at"].as_str().unwrap().ends_with('Z'));
    let duplicate = app
        .clone()
        .oneshot(request(
            "POST",
            run,
            Some("admin"),
            Some("https://fixture.invalid"),
        ))
        .await
        .unwrap();
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);
    assert_eq!(json_body(duplicate).await["pid"], pid);
    let response = app
        .clone()
        .oneshot(request("GET", logs, Some("admin"), None))
        .await
        .unwrap();
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        to_bytes(response.into_body(), 65536),
    )
    .await
    .unwrap()
    .unwrap();
    let stream = String::from_utf8(stream.to_vec()).unwrap();
    assert!(stream.contains("[OUT] --node=mac --engine=both"));
    assert!(stream.contains("[DONE] Probe process exited with code 0"));
    assert!(stream.contains("\"type\":\"done\""));
    assert_eq!(
        json_body(
            app.clone()
                .oneshot(request("GET", status, Some("admin"), None))
                .await
                .unwrap()
        )
        .await,
        json!({"status":"idle"})
    );
}

#[tokio::test]
async fn failed_spawn_does_not_expose_idle_or_replay() {
    let app = mount_probe_fixture(
        Router::new(),
        Sessions,
        "https://fixture.invalid",
        FixtureScenario::SpawnFailure,
    )
    .unwrap();
    let run = "/api/admin/probe/run";
    let aborted = app
        .clone()
        .oneshot(request(
            "POST",
            run,
            Some("admin"),
            Some("https://fixture.invalid"),
        ))
        .await
        .unwrap();
    assert_eq!(aborted.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        app.clone()
            .oneshot(request(
                "GET",
                "/api/admin/probe/status",
                Some("admin"),
                None
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        app.clone()
            .oneshot(request(
                "POST",
                run,
                Some("admin"),
                Some("https://fixture.invalid")
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn actual_loopback_http_stream_flushes_child_and_done() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };
    let app = mount_probe_fixture(
        Router::new(),
        Sessions,
        "https://fixture.invalid",
        FixtureScenario::Hold,
    )
    .unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    async fn call(address: std::net::SocketAddr, method: &str, path: &str) -> String {
        let mut stream = TcpStream::connect(address).await.unwrap();
        let request=format!("{method} {path} HTTP/1.1\r\nHost: fixture.invalid\r\nAccept: application/json\r\nCookie: {COOKIE_NAME}=admin\r\nOrigin: https://fixture.invalid\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        String::from_utf8(response).unwrap()
    }
    let started = call(
        address,
        "POST",
        "/api/admin/probe/run?node=server-88&engine=singbox",
    )
    .await;
    assert!(started.starts_with("HTTP/1.1 200 OK"));
    assert!(started.contains("\"status\":\"running\""));
    let streamed = call(address, "GET", "/api/admin/probe/logs").await;
    assert!(streamed.starts_with("HTTP/1.1 200 OK"));
    assert!(streamed.contains("content-type: text/event-stream"));
    let last = streamed
        .find("[DONE] Probe process exited with code 0")
        .unwrap();
    let done = streamed.find("\"type\":\"done\"").unwrap();
    assert!(last < done);
    assert!(streamed.contains("[OUT] --node=server-88 --engine=singbox"));
    let status = call(address, "GET", "/api/admin/probe/status").await;
    assert!(status.contains("{\"status\":\"idle\"}"));
    server.abort();
}
