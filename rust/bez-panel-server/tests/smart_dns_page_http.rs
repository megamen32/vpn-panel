use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
    response::Response,
    Router,
};
use bez_panel_server::{
    admin_users_http::AdminUsersService,
    presentation::{
        smart_dns_page_html, SmartDnsDraft, SmartDnsNotices, SmartDnsPageInput,
        SmartDnsPageSectionsInput, SmartDnsRestricted,
    },
    session_admission::{Role, SessionPrincipal},
    smart_dns_page_http::{
        smart_dns_candidate_router, PreparedSmartDnsPage, SmartDnsPageLoadError,
        SmartDnsPageService,
    },
};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const REVISION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[derive(Clone, Default)]
struct Fixture {
    events: Arc<Mutex<Vec<&'static str>>>,
}

struct Prepared {
    rules: Value,
    check: Option<Value>,
}

impl Prepared {
    fn new(revision: &str) -> Self {
        Self {
            rules: json!({"revision":revision,"rules":[],"protectedSuffixes":[],"controlCidrs":[]}),
            check: Some(
                json!({"input":"fixture.test","host":"fixture.test","route":"direct",
                "localRoute":"direct","publicRoute":"direct","reason":"synthetic"}),
            ),
        }
    }
}

impl PreparedSmartDnsPage for Prepared {
    fn sections(&self) -> SmartDnsPageSectionsInput<'_> {
        SmartDnsPageSectionsInput {
            draft: SmartDnsDraft::Absent,
            delivery: None,
            check: self.check.as_ref(),
            revision: Some(REVISION),
            restricted: SmartDnsRestricted::default(),
            smart_edge: None,
            rules_editor: Some(&self.rules),
            geo_catalog: None,
            notices: SmartDnsNotices::default(),
        }
    }
}

impl AdminUsersService for Fixture {
    async fn eligible_session(&self, cookie: &str) -> Result<Option<SessionPrincipal>, ()> {
        self.events.lock().unwrap().push("admit");
        let role = match cookie {
            "fixture-admin" => Role::Admin,
            "fixture-user" => Role::User,
            "fixture-store-error" => return Err(()),
            _ => return Ok(None),
        };
        Ok(Some(SessionPrincipal {
            account_id: "fixture".into(),
            role,
        }))
    }

    async fn list_users(&self) -> Result<Vec<Value>, ()> {
        panic!("this read-only page never loads the admin users list");
    }
}

impl SmartDnsPageService for Fixture {
    type Prepared = Prepared;
    async fn load_smart_dns_page(
        &self,
        query: Option<&str>,
    ) -> Result<Self::Prepared, SmartDnsPageLoadError> {
        self.events.lock().unwrap().push("load");
        match query {
            Some("check=fixture.test") => Ok(Prepared::new(REVISION)),
            Some("fixture=stale") => Err(SmartDnsPageLoadError::Stale),
            Some("fixture=unavailable") => Err(SmartDnsPageLoadError::Unavailable),
            Some("fixture=malformed-projection") => Ok(Prepared::new("other-revision")),
            _ => Err(SmartDnsPageLoadError::InvalidQuery),
        }
    }
}

async fn get(router: Router, path: &str, cookie: Option<&str>, accept: &str) -> Response {
    let mut request = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(header::ACCEPT, accept)
        .header("x-role", "admin"); // must never grant access
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, format!("vpn_panel_sid={cookie}"));
    }
    router
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn body(response: Response) -> Vec<u8> {
    to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec()
}

#[tokio::test]
async fn trusted_boundary_precedes_query_interpretation_and_prepared_reads() {
    for (cookie, accept, outcome, expected_events) in [
        (None, "text/html", StatusCode::FOUND, &[][..]),
        (
            Some("fixture-user"),
            "text/html",
            StatusCode::FOUND,
            &["admit"][..],
        ),
        (
            Some("fixture-expired"),
            "application/json",
            StatusCode::UNAUTHORIZED,
            &["admit"][..],
        ),
        (
            Some("fixture-store-error"),
            "text/html",
            StatusCode::INTERNAL_SERVER_ERROR,
            &["admit"][..],
        ),
    ] {
        let fixture = Fixture::default();
        let response = get(
            smart_dns_candidate_router(fixture.clone()),
            "/admin/smart-dns?check=%",
            cookie,
            accept,
        )
        .await;
        assert_eq!(response.status(), outcome);
        if outcome == StatusCode::FOUND {
            assert_eq!(response.headers()[header::LOCATION], "/admin");
        }
        let bytes = body(response).await;
        assert!(!String::from_utf8_lossy(&bytes).contains("<!doctype html>"));
        assert_eq!(fixture.events.lock().unwrap().as_slice(), expected_events);
    }
}

#[tokio::test]
async fn an_admin_receives_exact_complete_rust_html_with_one_prepared_read() {
    let fixture = Fixture::default();
    let response = get(
        smart_dns_candidate_router(fixture.clone()),
        "/admin/smart-dns?check=fixture.test",
        Some("fixture%2Dadmin"),
        "text/html",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/html; charset=utf-8"
    );
    let expected = smart_dns_page_html(
        SmartDnsPageInput::from_prepared_sections(Prepared::new(REVISION).sections()).unwrap(),
    )
    .unwrap();
    assert_eq!(body(response).await, expected.into_bytes());
    assert_eq!(
        fixture.events.lock().unwrap().as_slice(),
        &["admit", "load"]
    );
}

#[tokio::test]
async fn no_partial_html_after_stale_source_invalid_projection_or_query() {
    for (query, expected) in [
        ("fixture=stale", StatusCode::INTERNAL_SERVER_ERROR),
        ("fixture=unavailable", StatusCode::INTERNAL_SERVER_ERROR),
        (
            "fixture=malformed-projection",
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        ("check=%", StatusCode::BAD_REQUEST),
    ] {
        let fixture = Fixture::default();
        let response = get(
            smart_dns_candidate_router(fixture.clone()),
            &format!("/admin/smart-dns?{query}"),
            Some("fixture-admin"),
            "text/html",
        )
        .await;
        assert_eq!(response.status(), expected);
        let bytes = body(response).await;
        assert!(!String::from_utf8_lossy(&bytes).contains("<!doctype html>"));
        assert_eq!(
            fixture.events.lock().unwrap().as_slice(),
            &["admit", "load"]
        );
    }
}

#[tokio::test]
async fn standalone_candidate_exposes_no_writes_and_default_router_stays_unmounted() {
    let fixture = Fixture::default();
    let router = smart_dns_candidate_router(fixture.clone());
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/smart-dns")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        get(router, "/api/admin/smart-dns/policy", None, "text/html")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert!(fixture.events.lock().unwrap().is_empty());
    let public = bez_panel_server::router("/inert-fixture".into(), "https://panel.test").unwrap();
    assert_eq!(
        get(public, "/admin/smart-dns", None, "text/html")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
}
