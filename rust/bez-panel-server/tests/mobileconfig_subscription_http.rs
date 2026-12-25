use axum::{
    body::{to_bytes, Body},
    http::{HeaderMap, Request},
};
use bez_panel_server::subscription_mobileconfig::http::{
    mobileconfig_subscription_router, AccountIdentity, MobileconfigHttpPorts, SmartDnsClient,
};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

type Trace = Arc<Mutex<Vec<&'static str>>>;

struct Ports {
    trace: Trace,
    enabled: Option<bool>,
}

impl MobileconfigHttpPorts for Ports {
    async fn find_account(&self, token: &str) -> Result<Option<AccountIdentity>, ()> {
        self.trace.lock().unwrap().push("admit");
        Ok((token == "fixture").then(|| AccountIdentity {
            account_id: "synthetic-account".into(),
            login: "Оператор & \"A\"".into(),
        }))
    }
    async fn find_smart_dns(&self, account_id: &str) -> Result<Option<SmartDnsClient>, ()> {
        self.trace.lock().unwrap().push("smart_dns");
        assert_eq!(account_id, "synthetic-account");
        Ok(self.enabled.map(|enabled| SmartDnsClient {
            client_id: "\u{feff}Fi/A&B🧪\u{feff}".into(),
            enabled,
        }))
    }
}

async fn get(uri: &str, enabled: Option<bool>) -> (u16, HeaderMap, String, Vec<&'static str>) {
    let trace = Trace::default();
    let app = mobileconfig_subscription_router(Ports {
        trace: trace.clone(),
        enabled,
    });
    let r = app
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = r.status().as_u16();
    let headers = r.headers().clone();
    assert_eq!(headers["cache-control"], "no-store");
    let body = String::from_utf8(to_bytes(r.into_body(), 100_000).await.unwrap().to_vec()).unwrap();
    let trace = trace.lock().unwrap().clone();
    (status, headers, body, trace)
}

#[tokio::test]
async fn real_http_preserves_legacy_profile_bytes_and_download_headers() {
    // Captured with Fastify inject against the repository's original handler,
    // with an in-memory account/DNS lookup and the exact installed TS renderer.
    let full = include_str!("fixtures/mobileconfig/full.xml");
    let smart = include_str!("fixtures/mobileconfig/smart.xml");
    assert_ne!(smart, full);
    for (query, expected) in [("", full), ("?mode=full", full), ("?%6Dode=%73mart", smart)] {
        let uri = format!("/sub/fixture/smart-dns.mobileconfig{query}");
        let (status, headers, body, effects) = get(&uri, Some(true)).await;
        assert_eq!(status, 200);
        assert_eq!(headers["content-type"], "application/x-apple-aspen-config");
        assert_eq!(
            headers["content-disposition"],
            "attachment; filename=\"bezvpn-smart-dns--A-.mobileconfig\""
        );
        assert_eq!(body, expected);
        assert_eq!(effects, ["admit", "smart_dns"]);
    }
}

#[tokio::test]
async fn invalid_missing_and_disabled_never_return_profile_or_attachment() {
    for query in ["?mode=", "?mode=unknown", "?mode=smart&mode=smart"] {
        let uri = format!("/sub/fixture/smart-dns.mobileconfig{query}");
        let (status, headers, _, effects) = get(&uri, Some(true)).await;
        assert_eq!(status, 400);
        assert!(!headers.contains_key("content-disposition"));
        assert!(effects.is_empty());
    }
    for (account, enabled, expected, effects) in [
        (
            "missing",
            Some(true),
            "subscription not found",
            &["admit"][..],
        ),
        (
            "fixture",
            None,
            "smart dns profile not found",
            &["admit", "smart_dns"][..],
        ),
        (
            "fixture",
            Some(false),
            "smart dns profile not found",
            &["admit", "smart_dns"][..],
        ),
    ] {
        let uri = format!("/sub/{account}/smart-dns.mobileconfig");
        let (status, headers, body, actual_effects) = get(&uri, enabled).await;
        assert_eq!(status, 404);
        assert_eq!(headers["content-type"], "text/plain; charset=utf-8");
        assert!(!headers.contains_key("content-disposition"));
        assert_eq!(body, expected);
        assert_eq!(actual_effects, effects);
    }
}
