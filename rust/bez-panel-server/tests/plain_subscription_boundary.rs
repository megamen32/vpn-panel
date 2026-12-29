use axum::{
    body::{to_bytes, Body},
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, Request, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use bez_panel_server::subscription_hysteria2::{hysteria2_link, Hysteria2Endpoint};
use bez_panel_server::subscription_plain::{
    read_plain_subscription, PlainReply, PlainSubscriptionPorts, CONTENT_TYPE, NOT_FOUND,
};
use bez_panel_server::subscription_token::{
    resolve_serving_bundle, BoundTokenQuery, EligibleBundleRow, EndpointScope, ScopedBundle,
    TokenBundleStore, FIND_ENABLED_BUNDLE_SQL, TOUCH_TOKEN_SQL,
};
use bez_panel_server::subscription_vless::{
    vless_link, VlessDefaults, VlessEndpoint, VlessKind, VlessOptions,
};
use serde_json::Value;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

#[derive(Clone)]
struct Endpoint {
    enabled: bool,
    fields: Value,
}

#[derive(Clone)]
struct Details {
    uuid: String,
    defaults: Value,
    fail_metadata: bool,
    fail_capture: bool,
}

type Bundle = ScopedBundle<Details, Endpoint>;

#[derive(Clone)]
struct Fixture {
    uuid: String,
    defaults: Value,
    endpoints: Vec<Endpoint>,
    calls: Arc<Mutex<Vec<String>>>,
}

impl Fixture {
    fn record(&self, effect: impl Into<String>) {
        self.calls.lock().unwrap().push(effect.into());
    }
}

impl TokenBundleStore for Fixture {
    type Details = Details;
    type Endpoint = Endpoint;
    type Error = ();

    async fn select_enabled(
        &self,
        query: BoundTokenQuery<'_>,
    ) -> Result<Option<EligibleBundleRow<Details>>, ()> {
        assert_eq!(query.sql(), FIND_ENABLED_BUNDLE_SQL);
        assert!(query.sql().contains(
            "where st.token = $1 and st.enabled = true and vc.enabled = true and a.enabled = true"
        ));
        let [key] = query.parameters();
        self.record("lookup");
        match key {
            "fixture-lookup-fails" => Err(()),
            "fixture-missing"
            | "fixture-disabled-token"
            | "fixture-disabled-client"
            | "fixture-disabled-account" => Ok(None),
            "fixture-known"
            | "fixture-empty"
            | "fixture-metadata-fails"
            | "fixture-capture-fails"
            | "fixture-touch-fails"
            | "fixture-scope-fails" => Ok(Some(EligibleBundleRow {
                client_id: match key {
                    "fixture-empty" => "client-empty",
                    "fixture-scope-fails" => "client-scope-fails",
                    _ => "client",
                }
                .into(),
                scope: if key == "fixture-known" {
                    EndpointScope::Working
                } else {
                    EndpointScope::All
                },
                details: Details {
                    uuid: self.uuid.clone(),
                    defaults: self.defaults.clone(),
                    fail_metadata: key == "fixture-metadata-fails",
                    fail_capture: key == "fixture-capture-fails",
                },
            })),
            _ => panic!("fixture only"),
        }
    }

    async fn touch_last_used(&self, query: BoundTokenQuery<'_>) -> Result<(), ()> {
        assert_eq!(query.sql(), TOUCH_TOKEN_SQL);
        self.record("touch:begin");
        tokio::task::yield_now().await;
        if query.parameters() == ["fixture-touch-fails"] {
            return Err(());
        }
        self.record("touch:done");
        Ok(())
    }

    async fn list_scoped_endpoints(
        &self,
        client_id: &str,
        scope: EndpointScope,
    ) -> Result<Vec<Endpoint>, ()> {
        self.record(match scope {
            EndpointScope::All => "scope:all",
            EndpointScope::Working => "scope:working",
        });
        match client_id {
            "client-empty" => Ok(vec![]),
            "client-scope-fails" => Err(()),
            "client" => Ok(self.endpoints.clone()),
            _ => panic!("fixture only"),
        }
    }
}

impl PlainSubscriptionPorts for Fixture {
    type Bundle = Bundle;
    type Endpoint = Endpoint;
    type Metadata = HeaderMap;
    type Error = ();

    async fn find_bundle(&self, key: &str) -> Result<Option<Bundle>, ()> {
        resolve_serving_bundle(self, key).await
    }

    async fn build_metadata(&self, bundle: &Bundle) -> Result<HeaderMap, ()> {
        self.record("metadata");
        if bundle.details.fail_metadata {
            return Err(());
        }
        let mut headers = HeaderMap::new();
        headers.insert("profile-title", HeaderValue::from_static("BezVPN"));
        Ok(headers)
    }

    async fn capture_hwid_best_effort(&self, bundle: &Bundle) -> Result<(), ()> {
        self.record("capture");
        if bundle.details.fail_capture {
            Err(())
        } else {
            Ok(())
        }
    }

    fn endpoints<'a>(&self, bundle: &'a Bundle) -> &'a [Endpoint] {
        &bundle.endpoints
    }

    fn endpoint_enabled(&self, endpoint: &Endpoint) -> bool {
        endpoint.enabled
    }

    fn format_endpoint_links(&self, bundle: &Bundle, endpoint: &Endpoint) -> Vec<String> {
        let v = &endpoint.fields;
        let id = v["id"].as_str().unwrap();
        self.record(format!("format:{id}"));
        let kind = v["kind"].as_str().unwrap();
        if kind != "hysteria2" {
            let config = &v["config"];
            let query = v["queryEntries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| (row[0].as_str().unwrap(), row[1].as_str().unwrap()))
                .collect::<Vec<_>>();
            let defaults = &bundle.details.defaults;
            return vless_link(
                &VlessEndpoint {
                    id,
                    enabled: endpoint.enabled,
                    label: v["label"].as_str().unwrap(),
                    address: v["address"].as_str().unwrap(),
                    port: u16::try_from(v["port"].as_u64().unwrap()).unwrap(),
                    kind: if kind.is_empty() || kind == "vless-reality" {
                        VlessKind::Reality
                    } else {
                        VlessKind::Transport
                    },
                    query: &query,
                    public_key: config["public_key"].as_str(),
                    short_id: config["short_id"].as_str(),
                    flow: config["flow"].as_str(),
                    sni: config["sni"].as_str(),
                    fingerprint: config["fingerprint"].as_str(),
                    fragment: config["fragment"].as_str(),
                },
                &bundle.details.uuid,
                &VlessDefaults {
                    flow: defaults["flow"].as_str().unwrap(),
                    sni: defaults["sni"].as_str().unwrap(),
                    fingerprint: defaults["fingerprint"].as_str().unwrap(),
                    fragment: defaults["fragment"].as_str(),
                },
                &VlessOptions::default(),
            )
            .into_iter()
            .collect();
        }
        hysteria2_link(
            &Hysteria2Endpoint {
                id,
                enabled: endpoint.enabled,
                label: v["label"].as_str().unwrap(),
                address: v["address"].as_str().unwrap(),
                port: u16::try_from(v["port"].as_u64().unwrap()).unwrap(),
                sni: v["config"]["sni"].as_str(),
                query_sni: v["config"]["query"]["sni"].as_str(),
                obfs: v["config"]["obfs"].as_str(),
                obfs_password: v["config"]["obfs_password"].as_str(),
            },
            &bundle.details.uuid,
        )
        .into_iter()
        .collect()
    }
}

async fn fixture_get(Path(key): Path<String>, State(ports): State<Fixture>) -> Response {
    let mut reply = match read_plain_subscription(&ports, &key).await {
        Ok(PlainReply::NotFound) => (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, CONTENT_TYPE)],
            NOT_FOUND,
        )
            .into_response(),
        Ok(PlainReply::Found { metadata, body }) => {
            (metadata, [(header::CONTENT_TYPE, CONTENT_TYPE)], body).into_response()
        }
        Err(()) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    reply
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    reply
}

#[tokio::test]
async fn fixture_get_matches_contract_bytes_and_effect_order() {
    let contract: Value =
        serde_json::from_str(include_str!("plain-subscription-contract.json")).unwrap();
    let endpoints = contract["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| Endpoint {
            enabled: value["enabled"].as_bool().unwrap(),
            fields: value.clone(),
        })
        .collect::<Vec<_>>();
    for case in contract["cases"].as_array().unwrap() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let fixture = Router::new()
            .route("/sub/:key/plain", get(fixture_get))
            .with_state(Fixture {
                uuid: contract["uuid"].as_str().unwrap().to_owned(),
                defaults: contract["defaults"].clone(),
                endpoints: endpoints.clone(),
                calls: calls.clone(),
            });
        let path = format!("/sub/{}/plain", case["key"].as_str().unwrap());
        let response = fixture
            .oneshot(Request::builder().uri(&path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            u64::from(response.status().as_u16()),
            case["status"].as_u64().unwrap(),
            "{path}"
        );
        let (parts, body) = response.into_parts();
        assert_eq!(parts.headers[header::CACHE_CONTROL], "no-store");
        let body = to_bytes(body, 16 * 1024).await.unwrap();
        let key = case["key"].as_str().unwrap();
        assert!(!String::from_utf8_lossy(&body).contains(key));
        if let Some(content_type) = case["contentType"].as_str() {
            assert_eq!(parts.headers[header::CONTENT_TYPE], content_type, "{path}");
        }
        assert_eq!(
            parts
                .headers
                .get("profile-title")
                .map(|value| value.to_str().unwrap()),
            case["profileTitle"].as_str(),
            "{path}"
        );
        if let Some(want) = case["body"].as_str() {
            assert_eq!(body.as_ref(), want.as_bytes(), "{path}");
        }
        let want = case["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(*calls.lock().unwrap(), want, "{path}");
    }
}

#[tokio::test]
async fn runnable_candidate_does_not_mount_subscription() {
    let candidate = bez_panel_server::router(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/panel-geo/assets"),
        "https://panel.fixture.invalid",
    )
    .unwrap();
    let response = candidate
        .oneshot(
            Request::builder()
                .uri("/sub/fixture-known/plain")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}
