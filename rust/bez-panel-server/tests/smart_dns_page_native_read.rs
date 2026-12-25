#![cfg(feature = "subscription-pg-sqlx")]

use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
    Router,
};
use bez_panel_server::{
    admin_users_http::AdminUsersService,
    session_admission::{Role, SessionPrincipal},
    smart_dns_page_http::{smart_dns_candidate_router, SmartDnsPageLoadError},
    smart_dns_page_native_read::{
        NativeSmartDnsContextPort, NativeSmartDnsDraft, NativeSmartDnsPageContext,
        NativeSmartDnsPageFiles, NativeSmartDnsPageRead, NativeSmartDnsPolicyInputs,
        NativeSmartDnsRestricted,
    },
    smart_dns_policy_reader::{read_smart_dns_policy, PreparedSmartDnsPolicy, TrustedPolicyInputs},
};
use serde_json::{json, Value};
use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use tower::ServiceExt;

struct TempFixture(PathBuf);
impl TempFixture {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("bez-native-page-{}-{nonce}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for TempFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const AT: &str = "2026-01-03T22:04:05.001Z";
const OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

#[derive(Clone, Default)]
struct Auth(Arc<Mutex<Vec<&'static str>>>);
impl AdminUsersService for Auth {
    async fn eligible_session(&self, cookie: &str) -> Result<Option<SessionPrincipal>, ()> {
        self.0.lock().unwrap().push("auth");
        Ok((cookie == "fixture-admin").then(|| SessionPrincipal {
            account_id: "fixture".into(),
            role: Role::Admin,
        }))
    }
    async fn list_users(&self) -> Result<Vec<Value>, ()> {
        panic!("this page has no user-list read");
    }
}

#[derive(Clone)]
struct Supplied(Arc<Mutex<Vec<&'static str>>>, bool);
impl NativeSmartDnsContextPort for Supplied {
    type Query = ();
    fn validate_query(&self, query: Option<&str>) -> Result<Self::Query, SmartDnsPageLoadError> {
        self.0.lock().unwrap().push("query");
        if query == Some("check=%") {
            Err(SmartDnsPageLoadError::InvalidQuery)
        } else {
            Ok(())
        }
    }
    async fn prepare_context(
        &self,
        _: (),
        policy: &PreparedSmartDnsPolicy<'_>,
    ) -> Result<NativeSmartDnsPageContext, SmartDnsPageLoadError> {
        self.0.lock().unwrap().push("context");
        assert!(policy
            .rules()
            .iter()
            .any(|rule| rule.text == "geosite:fixture"));
        Ok(NativeSmartDnsPageContext {
            control_direct_cidrs:None,
            observed_at: AT.into(),
            draft: NativeSmartDnsDraft {
                catalog: json!({"updatedAt":"fixture-draft","services":[]}),
                targets: json!([]),
            },
            smart_edge: json!({"targets":[],"targetsPath":"fixture-edges","state":{"activeEdgeId":"fixture-edge"}}),
            restricted: NativeSmartDnsRestricted {
                view: if self.1 {
                    Value::Null
                } else {
                    json!({"status":null,"catalog":{
                        "services":[],"sources":[],"publicEdges":[],"lanProxies":[],"lanEdgeIp":"192.0.2.1"
                    }})
                },
                status_error: Some("fixture status read failed".into()),
                now_ms: 0,
                generated_ms: None,
            },
            check: None,
            route_error: None,
            edge_message: None,
            edge_error: None,
        })
    }
}

async fn get(router: Router, path: &str, user: &str) -> (StatusCode, String) {
    let resp = router
        .oneshot(
            Request::builder()
                .uri(path)
                .header(header::ACCEPT, "text/html")
                .header(header::COOKIE, format!("vpn_panel_sid={user}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let html = String::from_utf8(
        to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    (status, html)
}

#[tokio::test]
async fn read_fixture_policy_geo_and_delivery_after_admin_admission_without_admitting_missing_sources(
) {
    let fixture = TempFixture::new();
    let policy = fixture.0.join("policy.json");
    let geo = fixture.0.join("geo");
    let delivery = fixture.0.join("delivery.json");
    let files =
        NativeSmartDnsPageFiles::new(policy.clone(), geo.clone(), delivery.clone(), true).unwrap();
    let options = NativeSmartDnsPolicyInputs {
        default_rules: vec![],
        protected_proxy_suffixes: vec!["guard.example.test".into()],
        openai_lan_suffixes: vec!["ai.example.test".into()],
        openai_lan_domains: vec![],
        control_direct_cidrs: vec![],
    };
    let auth = Auth::default();
    let make = |broken| {
        NativeSmartDnsPageRead::new(
            auth.clone(),
            Supplied(auth.0.clone(), broken),
            files.clone(),
            options.clone(),
        )
    };
    let router = smart_dns_candidate_router(make(false));
    let path = "/admin/smart-dns";
    assert_eq!(
        get(router.clone(), "/admin/smart-dns?check=%", "fixture-other")
            .await
            .0,
        StatusCode::FOUND
    );
    assert_eq!(auth.0.lock().unwrap().as_slice(), &["auth"]);
    assert_eq!(
        get(router.clone(), "/admin/smart-dns?check=%", "fixture-admin")
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        auth.0.lock().unwrap().as_slice(),
        &["auth", "auth", "query"]
    );

    fs::create_dir(&geo).unwrap();
    fs::write(geo.join("geoip.dat"), b"fixture-metadata").unwrap();
    fs::write(
        &policy,
        json!({"updatedAt":AT,"revision": OTHER,"rules":[{"id":"fixture",
        "text":"geosite:fixture","match":"set","through":["vpn2"],"conditions":["vpn"]}]})
        .to_string(),
    )
    .unwrap();
    let observed = read_smart_dns_policy(
        &policy,
        TrustedPolicyInputs {
            default_rules: &[],
            protected_proxy_suffixes: &["guard.example.test"],
            openai_lan_suffixes: &["ai.example.test"],
            openai_lan_domains: &[],
        },
    )
    .await
    .unwrap();
    let token = observed.prepare_canonical_revision().unwrap();
    let digest = token.revision();
    assert_ne!(digest, OTHER);
    fs::write(&delivery, json!({"desiredRevision":digest,"state":"applied","updatedAt":AT,
        "targets":{"haos":{"appliedPolicyRevision":digest},"standby":{"appliedPolicyRevision":digest}}}).to_string()).unwrap();

    let (ok, html) = get(router.clone(), path, "fixture-admin").await;
    assert_eq!(ok, StatusCode::OK);
    for marker in [
        "geosite:fixture",
        "geoip.dat",
        "16 B",
        "Applied on HAOS and standby",
        "HAOS: confirmed · Standby: confirmed",
        "fixture status read failed",
        "Service routes (draft)",
        "fixture-edge",
    ] {
        assert!(html.contains(marker), "missing {marker}");
    }
    assert!(html.contains(&format!("name=\"revision\" value=\"{digest}\"")));
    assert_eq!(
        auth.0.lock().unwrap().as_slice(),
        &["auth", "auth", "query", "auth", "query", "context"]
    );

    let (bad, body) = get(
        smart_dns_candidate_router(make(true)),
        path,
        "fixture-admin",
    )
    .await;
    assert_eq!(bad, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!body.contains("<!doctype html>"));
    fs::write(
        &delivery,
        json!({"desiredRevision":OTHER,"state":"applied","updatedAt":AT}).to_string(),
    )
    .unwrap();
    let (ok, html) = get(router.clone(), path, "fixture-admin").await;
    assert_eq!(ok, StatusCode::OK);
    assert!(html.contains("HAOS: unconfirmed · Standby: unconfirmed"));
    assert!(!html.contains("Applied on HAOS and standby</span>"));
    fs::write(&delivery, b"{malformed").unwrap();
    let (ok, html) = get(router.clone(), path, "fixture-admin").await;
    assert_eq!(ok, StatusCode::OK);
    assert!(html.contains("Could not verify the saved delivery receipt"));
    fs::write(&policy, b"{malformed").unwrap();
    let (bad, body) = get(router, path, "fixture-admin").await;
    assert_eq!(bad, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!body.contains("<!doctype html>"));
}

#[derive(Clone)]
struct StatusSyntax(Arc<Mutex<Vec<&'static str>>>);
impl bez_panel_server::smart_dns_restricted_status::RestrictedStatusSyntax for StatusSyntax {
    fn timestamp_ms(&self, value: &str) -> Option<i64> {
        self.0.lock().unwrap().push("status");
        (value == AT).then_some(1000)
    }
    fn is_https_url(&self, _: &str) -> bool {
        false
    }
}

#[tokio::test]
async fn native_saved_context_reads_both_files_after_admission() {
    use bez_panel_server::{
        smart_dns_page_native_read::{NativeSmartDnsSavedContext, NativeSmartDnsSavedFacts},
        smart_dns_restricted_status::STATUS_READ_WARNING,
    };
    let f = TempFixture::new();
    let policy = f.0.join("policy.json");
    let geo = f.0.join("geo");
    let draft = f.0.join("draft.json");
    let status = f.0.join("status.json");
    let auth = Auth::default();
    let context = NativeSmartDnsSavedContext::new(draft.clone(), status.clone(), NativeSmartDnsSavedFacts {
        observed_at: AT.into(), now_ms: 1000,
        approved_legacy_catalog: Some(json!({
            "schemaVersion":1,"updatedAt":"2024-02-29","description":"legacy fixture",
            "services":[{"id":"monitor","label":"Legacy fixture monitor","probeUrl":"https://example.test/m",
            "restriction":"M","route":"monitor","domains":["watch.test"]}]
        })),
        default_pool_ids: vec![], local_pool_ids: vec![], vusa_pool_ids: vec![],
        draft_targets: json!([]),
        restricted_catalog: json!({"updatedAt":AT,"lanEdgeIp":"192.0.2.90","publicEdges":[],"lanProxies":[],
            "sources":[],"services":[{"id":"monitor","label":"Restricted catalog monitor","route":"monitor",
            "restriction":"R","domains":["restricted.test"]}]}),
        redacted_smart_edge: json!({"targets":[],"targetsPath":"redacted-fixture","state":{"activeEdgeId":"fixture-edge"}}),
    }, StatusSyntax(auth.0.clone())).unwrap();
    let files = NativeSmartDnsPageFiles::new(
        policy.clone(),
        geo.clone(),
        f.0.join("delivery.json"),
        false,
    )
    .unwrap();
    let router = smart_dns_candidate_router(NativeSmartDnsPageRead::new(
        auth.clone(),
        context,
        files,
        NativeSmartDnsPolicyInputs {
            default_rules: vec![],
            protected_proxy_suffixes: vec!["guard.example.test".into()],
            openai_lan_suffixes: vec!["ai.example.test".into()],
            openai_lan_domains: vec![],
            control_direct_cidrs: vec![],
        },
    ));
    fs::create_dir(&geo).unwrap();
    fs::write(
        &policy,
        json!({"updatedAt":AT,"revision":OTHER,"rules":[{"id":"fixture","text":"geosite:fixture","match":"set","through":["vpn2"],"conditions":["vpn"]}]}).to_string(),
    )
    .unwrap();
    fs::write(&status, json!({"schemaVersion":2,"generatedAt":AT,"catalogUpdatedAt":AT,"durationMs":0,
        "observationalOnly":true,"run":{"probes":true,"externalFeeds":false,"attempts":1,"laneConcurrency":1},
        "sourceSummary":{"configured":0,"fetched":0,"failed":0,"skipped":0,"rules":0},"feeds":[],
        "laneDefinitions":[{"id":"direct_ru","label":"Fixture lane","kind":"direct"}],"rows":[],
        "summary":{"direct_ru":{"reachable":0,"stable":0,"flaky":0,"down":0,"skipped":0,"total":0,"attempts":0,"successes":0}}
    }).to_string()).unwrap();
    let path = "/admin/smart-dns";
    assert_eq!(
        get(router.clone(), path, "fixture-other").await.0,
        StatusCode::FOUND
    );
    assert_eq!(auth.0.lock().unwrap().as_slice(), &["auth"]);
    assert_eq!(
        get(router.clone(), "/admin/smart-dns?check=%", "fixture-admin")
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(auth.0.lock().unwrap().as_slice(), &["auth", "auth"]);
    assert!(
        read_smart_dns_policy(
            &policy,
            TrustedPolicyInputs {
                default_rules: &[],
                protected_proxy_suffixes: &["guard.example.test"],
                openai_lan_suffixes: &["ai.example.test"],
                openai_lan_domains: &[],
            }
        )
        .await
        .is_ok(),
        "policy fixture"
    );
    let (ok, html) = get(router.clone(), path, "fixture-admin").await;
    assert_eq!(
        ok,
        StatusCode::OK,
        "{html}; trace {:?}",
        auth.0.lock().unwrap()
    );
    assert!(html.contains("Legacy fixture monitor"));
    assert!(html.contains("Restricted catalog monitor"));
    assert!(!html.contains(STATUS_READ_WARNING));
    assert!(auth.0.lock().unwrap().contains(&"status"));

    fs::write(&draft, json!({"schemaVersion":2,"updatedAt":AT,"description":"saved fixture",
        "services":[{"id":"monitor","label":"Saved fixture monitor","probeUrl":"https://example.test/m",
        "enabled":true,"domains":[{"match":"suffix","value":"watch.test"}],"workIn":"lan-only",
        "routeTo":{"kind":"direct"}}]}).to_string()).unwrap();
    fs::write(&status, b"{bad").unwrap();
    let (ok, html) = get(router.clone(), path, "fixture-admin").await;
    assert_eq!(
        ok,
        StatusCode::OK,
        "{html}; trace {:?}",
        auth.0.lock().unwrap()
    );
    assert!(html.contains("Saved fixture monitor"));
    assert!(!html.contains("Legacy fixture monitor"));
    assert!(html.contains("Restricted catalog monitor"));
    assert!(html.contains(STATUS_READ_WARNING));

    fs::remove_file(&status).unwrap();
    let (ok, html) = get(router.clone(), path, "fixture-admin").await;
    assert_eq!(
        ok,
        StatusCode::OK,
        "{html}; trace {:?}",
        auth.0.lock().unwrap()
    );
    assert!(html.contains("Restricted catalog monitor"));
    assert!(!html.contains(STATUS_READ_WARNING));

    fs::write(&draft, b"{bad").unwrap();
    let (bad, body) = get(router, path, "fixture-admin").await;
    assert_eq!(bad, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!body.contains("Legacy fixture monitor"));
}
