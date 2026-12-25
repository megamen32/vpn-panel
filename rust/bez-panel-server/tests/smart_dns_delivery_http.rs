#![cfg(feature = "subscription-pg-sqlx")]

use axum::Router;
use bez_domain::smart_dns_policy_normalize::{normalize_saved, PolicyNormalizationInputs};
use bez_panel_server::{
    admin_users_http::AdminUsersService,
    session_admission::{Role, SessionPrincipal},
    smart_dns_delivery_http::{smart_dns_delivery_candidate_router, SmartDnsDeliveryConfig},
    smart_dns_page_native_read::NativeSmartDnsPolicyInputs,
    smart_dns_policy_reader::{read_smart_dns_policy, TrustedPolicyInputs},
};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::{fs, path::PathBuf};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

const NOW: &str = "2024-02-29T11:22:33.123Z";
const N: PolicyNormalizationInputs<'static> = PolicyNormalizationInputs {
    protected_proxy_suffixes: &["protected.test"],
    openai_lan_suffixes: &["ai.test"],
    openai_lan_domains: &[],
};

#[derive(Clone)]
struct Sessions;
impl AdminUsersService for Sessions {
    async fn eligible_session(&self, cookie: &str) -> Result<Option<SessionPrincipal>, ()> {
        Ok(match cookie {
            "fixture-admin" => Some(SessionPrincipal {
                account_id: "admin".into(),
                role: Role::Admin,
            }),
            "fixture-user" => Some(SessionPrincipal {
                account_id: "user".into(),
                role: Role::User,
            }),
            _ => None,
        })
    }
    async fn list_users(&self) -> Result<Vec<Value>, ()> {
        panic!("this endpoint does not list users")
    }
}

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("bezvpn-delivery-http-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn get(address: std::net::SocketAddr, cookies: &str, accept: &str) -> (String, String) {
    let mut client = TcpStream::connect(address).await.unwrap();
    let request=format!("GET /api/admin/smart-dns/delivery HTTP/1.1\r\nHost: localhost\r\nCookie: {cookies}\r\nAccept: {accept}\r\nConnection: close\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let mut received = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        client.read_to_end(&mut received),
    )
    .await
    .unwrap()
    .unwrap();
    let response = String::from_utf8(received).unwrap();
    let (headers, body) = response.split_once("\r\n\r\n").unwrap();
    (headers.to_owned(), body.to_owned())
}

#[tokio::test]
async fn explicit_http_keeps_admission_and_current_receipt_semantics() {
    let f = Fixture::new();
    let path = f.0.join("smart-dns.json");
    let receipt = f.0.join("smart-dns.json.delivery.json");
    let (defaults, _) = normalize_saved(json!({"rules":[]}), N).unwrap();
    let policy = read_smart_dns_policy(
        &path,
        TrustedPolicyInputs {
            default_rules: &defaults,
            protected_proxy_suffixes: N.protected_proxy_suffixes,
            openai_lan_suffixes: N.openai_lan_suffixes,
            openai_lan_domains: N.openai_lan_domains,
        },
    )
    .await
    .unwrap();
    let current = policy
        .prepare_canonical_revision()
        .unwrap()
        .revision()
        .to_owned();
    // Basic fixture policy file is present but broken until an authorized case.
    fs::write(&path, "{").unwrap();
    let options = NativeSmartDnsPolicyInputs {
        default_rules: defaults,
        protected_proxy_suffixes: vec!["protected.test".into()],
        openai_lan_suffixes: vec!["ai.test".into()],
        openai_lan_domains: vec![],
        control_direct_cidrs: vec![],
    };
    let config = SmartDnsDeliveryConfig::new(path.clone(), None, true, options).unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let clock_hits = hits.clone();
    let app = Router::new().merge(smart_dns_delivery_candidate_router(
        Sessions,
        config,
        move || {
            clock_hits.fetch_add(1, Ordering::Relaxed);
            NOW.to_owned()
        },
    ));
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
    let (h, b) = get(addr, "", "application/json").await;
    assert!(h.starts_with("HTTP/1.1 401"));
    assert_eq!(b, r#"{"error":"unauthorized"}"#);
    let (h, _) = get(addr, "vpn_panel_sid=fixture-user", "text/html").await;
    assert!(h.starts_with("HTTP/1.1 302"));
    assert!(h.contains("\r\nlocation: /admin"));
    assert_eq!(hits.load(Ordering::Relaxed), 0);
    let (h, b) = get(addr, "vpn_panel_sid=fixture-admin", "application/json").await;
    assert!(h.starts_with("HTTP/1.1 500"));
    assert!(h.contains("\r\ncache-control: no-store"));
    assert!(!b.contains(path.to_str().unwrap()));
    fs::write(&path, r#"{"rules":[]}"#).unwrap();
    let request_admin = "vpn_panel_sid=fixture-admin";
    let stale = json!({"desiredRevision":"old","state":"applied"});
    fs::write(&receipt, stale.to_string()).unwrap();
    let (h, b) = get(addr, request_admin, "application/json").await;
    assert!(h.starts_with("HTTP/1.1 200"));
    assert!(h.contains("\r\ncache-control: no-store"));
    assert_eq!(
        serde_json::from_str::<Value>(&b).unwrap(),
        json!({"desiredRevision":current,"state":"pending","requestedAt":NOW,"updatedAt":NOW})
    );
    let applied = json!({"desiredRevision":current,"state":"applied","targets":{"haos":{"appliedPolicyRevision":current},"standby":{"appliedPolicyRevision":current}}});
    fs::write(&receipt, applied.to_string()).unwrap();
    let (h, b) = get(addr, request_admin, "application/json").await;
    assert!(h.contains("\r\ncache-control: no-store"));
    assert_eq!(serde_json::from_str::<Value>(&b).unwrap(), applied);
    fs::write(&receipt, "{").unwrap();
    let (h, b) = get(addr, request_admin, "application/json").await;
    assert!(h.starts_with("HTTP/1.1 200"));
    assert!(h.contains("\r\ncache-control: no-store"));
    let degraded = serde_json::from_str::<Value>(&b).unwrap();
    assert_eq!(degraded["state"], "failed");
    assert_eq!(
        degraded["error"],
        "Could not verify the saved delivery receipt"
    );
    server.abort();
}
