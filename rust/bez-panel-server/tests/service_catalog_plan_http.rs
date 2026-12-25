#![cfg(feature = "subscription-pg-sqlx")]

use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use bez_panel_server::{
    admin_users_http::AdminUsersService,
    service_catalog_plan_http::{
        service_catalog_plan_router, SavedServiceCatalogPlanSources, ServiceCatalogPlanInput,
        ServiceCatalogPlanSource,
    },
    session_admission::{Role, SessionPrincipal},
};
use serde_json::{json, Value};
use std::{
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tower::ServiceExt;

const ROUTE: &str = "/api/admin/service-catalog/plan";
const REV: &str = "2026-07-20T13:02:50.000Z";

#[derive(Clone)]
struct Sessions;

impl AdminUsersService for Sessions {
    async fn eligible_session(&self, cookie: &str) -> Result<Option<SessionPrincipal>, ()> {
        Ok(match cookie {
            "admin-fixture" => Some(SessionPrincipal {
                account_id: "admin".into(),
                role: Role::Admin,
            }),
            "user-fixture" => Some(SessionPrincipal {
                account_id: "user".into(),
                role: Role::User,
            }),
            _ => None,
        })
    }

    async fn list_users(&self) -> Result<Vec<Value>, ()> {
        panic!("catalog plan does not read users")
    }
}

#[derive(Clone)]
struct Observed {
    reader: SavedServiceCatalogPlanSources,
    reads: Arc<AtomicUsize>,
}

impl ServiceCatalogPlanSource for Observed {
    async fn read_inputs(&self) -> Result<ServiceCatalogPlanInput, ()> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.reader.read_inputs().await
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let ticks = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("bez-catalog-plan-{}-{ticks}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        Self(directory)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn catalog() -> Value {
    json!({
        "schemaVersion": 2, "description": "Synthetic plan", "updatedAt": REV,
        "services": [{
            "id": "fixture", "label": "Fixture", "workIn": "both",
            "domains": [{"match":"suffix","value":"fixture.example.test"}],
            "routeTo": {"kind":"vps-pool","allowedVpsIds":["vpn2"],"onNoHealthyTarget":"servfail"}
        }]
    })
}

fn targets() -> Value {
    json!([
        {"id":"vpn2","publicDnsEdge":true,"lanEgress":true,"lanBalancerTag":"edge"},
        {"id":"vusa","publicDnsEdge":true,"lanEgress":true,"lanBalancerTag":"us"}
    ])
}

async fn get(
    router: &Router,
    cookie: &str,
    accept: &str,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let request = Request::builder()
        .uri(ROUTE)
        .header("cookie", format!("vpn_panel_sid={cookie}"))
        .header("accept", accept)
        .body(Body::empty())
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let (meta, body) = response.into_parts();
    (
        meta.status,
        meta.headers,
        to_bytes(body, 64 * 1024).await.unwrap().to_vec(),
    )
}

#[tokio::test]
async fn authenticated_preview_reads_saved_sources_and_preserves_legacy_wire() {
    let f = Scratch::new();
    let draft = f.0.join("draft.json");
    let edge = f.0.join("edge.json");
    fs::write(&draft, catalog().to_string()).unwrap();
    fs::write(
        &edge,
        r#"{"activeEdgeId":"vpn2","internal":"never reflected"}"#,
    )
    .unwrap();
    let reads = Arc::new(AtomicUsize::new(0));
    let reader =
        SavedServiceCatalogPlanSources::new(draft.clone(), edge.clone(), None, targets()).unwrap();
    let router = service_catalog_plan_router(
        Sessions,
        Observed {
            reader,
            reads: reads.clone(),
        },
    );

    let (status, _, body) = get(&router, "user-fixture", "application/json").await;
    assert_eq!(status, 401);
    assert_eq!(&body, br#"{"error":"unauthorized"}"#);
    let (status, headers, _) = get(&router, "", "text/html").await;
    assert_eq!(status, 302);
    assert_eq!(headers["location"], "/admin");
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    // Captured from the production Node buildServiceCatalogActivationPlan on
    // the same admitted catalog and target snapshots, not from the Rust engine.
    let ready = json!({"schemaVersion":1,"draftRevision":REV,"activePublicDnsEdgeId":"vpn2","status":"ready","routeCount":1,"diagnostics":[]});
    let blocked = json!({"schemaVersion":1,"draftRevision":REV,"activePublicDnsEdgeId":"vusa","status":"blocked","routeCount":0,
        "diagnostics":[{"serviceId":"fixture","scope":"external","domain":"fixture.example.test","code":"public-target-not-active"}]});
    let (status, headers, body) = get(&router, "admin-fixture", "application/json").await;
    assert_eq!(status, 200);
    assert_eq!(headers["content-type"], "application/json; charset=utf-8");
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), ready);

    fs::write(&edge, r#"{"activeEdgeId":"vusa"}"#).unwrap();
    let (status, _, body) = get(&router, "admin-fixture", "application/json").await;
    assert_eq!(status, 200);
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), blocked);

    fs::write(&edge, "{broken fixture").unwrap();
    let (status, _, body) = get(&router, "admin-fixture", "application/json").await;
    assert_eq!(status, 500);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"error":"service catalog plan unavailable"})
    );
    assert_eq!(reads.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn only_absent_draft_uses_approved_legacy_catalog_and_absent_edge_defaults() {
    let f = Scratch::new();
    let draft = f.0.join("draft-absent.json");
    let edge = f.0.join("edge-absent.json");
    let legacy = json!({
        "schemaVersion": 1, "updatedAt": "2024-02-29", "description": "legacy fixture",
        "services":[{
            "id":"proxy", "label":"Proxy", "probeUrl":"https://example.test/health",
            "restriction":"fixture", "route":"proxy", "domains":["example.test"]
        }]
    });
    let reader =
        SavedServiceCatalogPlanSources::new(draft.clone(), edge.clone(), Some(legacy), targets())
            .unwrap();
    let router = service_catalog_plan_router(Sessions, reader);
    let (status, _, body) = get(&router, "admin-fixture", "application/json").await;
    assert_eq!(status, 200);
    let fallback = serde_json::from_slice::<Value>(&body).unwrap();
    assert_eq!(fallback["draftRevision"], "2024-02-29");
    assert_eq!(fallback["activePublicDnsEdgeId"], "vusa");

    fs::write(&edge, r#"{"activeEdgeId":"vanished"}"#).unwrap();
    let (status, _, body) = get(&router, "admin-fixture", "application/json").await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["activePublicDnsEdgeId"],
        "vpn2"
    );

    fs::write(&draft, r#"{"bad":"draft present but invalid"}"#).unwrap();
    let (status, _, body) = get(&router, "admin-fixture", "application/json").await;
    assert_eq!(status, 500);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"error":"service catalog plan unavailable"})
    );
}

#[cfg(target_os = "linux")]
mod freshly_admitted_files {
    use super::*;
    use bez_panel_server::service_catalog_plan_http::{
        CatalogPlanSnapshotPaths, FreshServiceCatalogPlanSources,
    };
    use std::os::unix::fs::symlink;

    fn files(root: &Scratch) -> CatalogPlanSnapshotPaths {
        CatalogPlanSnapshotPaths {
            draft: root.0.join("draft.json"),
            edge_state: root.0.join("edge.json"),
            restricted_catalog: root.0.join("restricted-routing.json"),
            target_capabilities: root.0.join("capabilities.json"),
        }
    }

    fn legacy(revision: &str) -> Value {
        json!({
            "schemaVersion": 1, "updatedAt": revision, "description": "Restricted routing fixture",
            "services":[{
                "id":"proxy", "label":"Proxy", "probeUrl":"https://example.test/health",
                "restriction":"fixture", "route":"proxy", "domains":["example.test"]
            }]
        })
    }

    fn prepare(paths: &CatalogPlanSnapshotPaths) {
        fs::write(&paths.draft, catalog().to_string()).unwrap();
        fs::write(&paths.edge_state, r#"{"activeEdgeId":"vpn2"}"#).unwrap();
        fs::write(&paths.target_capabilities, targets().to_string()).unwrap();
        fs::write(&paths.restricted_catalog, legacy("2024-02-29").to_string()).unwrap();
    }

    async fn result(router: &Router) -> (StatusCode, Value) {
        let (status, _, body) = get(router, "admin-fixture", "application/json").await;
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn current_artifact_bytes_drive_each_authorized_preview_without_a_static_fallback() {
        let root = Scratch::new();
        let paths = files(&root);
        prepare(&paths);
        let source = FreshServiceCatalogPlanSources::new(root.0.clone(), paths.clone()).unwrap();
        let router = service_catalog_plan_router(Sessions, source);
        let (status, first) = result(&router).await;
        assert_eq!(status, 200);
        assert_eq!(first["status"], "ready");

        let mut changed = targets();
        changed[0]["publicDnsEdge"] = json!(false);
        fs::write(&paths.target_capabilities, changed.to_string()).unwrap();
        let (status, updated) = result(&router).await;
        // The Node compiler rejects an incompatible capability before producing a plan.
        assert_eq!(status, 500);
        assert_eq!(updated, json!({"error":"service catalog plan unavailable"}));

        // Even a valid persisted draft must not mask corrupt required input.
        fs::write(
            &paths.restricted_catalog,
            r#"{"schemaVersion":2,"services":[]}"#,
        )
        .unwrap();
        assert_eq!(result(&router).await.0, 500);
        fs::write(&paths.target_capabilities, targets().to_string()).unwrap();
        fs::write(&paths.restricted_catalog, legacy("2024-02-29").to_string()).unwrap();
        fs::remove_file(&paths.draft).unwrap();
        let (status, fallback) = result(&router).await;
        assert_eq!(status, 200);
        assert_eq!(fallback["draftRevision"], "2024-02-29");

        let next = paths.restricted_catalog.with_extension("next");
        fs::write(&next, legacy("2024-03-01").to_string()).unwrap();
        fs::rename(&next, &paths.restricted_catalog).unwrap();
        let (status, refreshed) = result(&router).await;
        assert_eq!(status, 200);
        assert_eq!(refreshed["draftRevision"], "2024-03-01");

        fs::write(&paths.draft, "{invalid present draft").unwrap();
        assert_eq!(result(&router).await.0, 500);
    }

    #[tokio::test]
    async fn fixed_scoped_files_reject_escape_symlink_and_oversize() {
        let root = Scratch::new();
        let unrelated = Scratch::new();
        let paths = files(&root);
        prepare(&paths);
        let mut outside = paths.clone();
        outside.target_capabilities = unrelated.0.join("unapproved.json");
        fs::write(&outside.target_capabilities, targets().to_string()).unwrap();
        assert!(FreshServiceCatalogPlanSources::new(root.0.clone(), outside.clone()).is_err());
        let mut nested = paths.clone();
        nested.target_capabilities = root.0.join("subdir/capabilities.json");
        assert!(FreshServiceCatalogPlanSources::new(root.0.clone(), nested).is_err());
        let source = FreshServiceCatalogPlanSources::new(root.0.clone(), paths.clone()).unwrap();
        let router = service_catalog_plan_router(Sessions, source);
        fs::remove_file(&paths.target_capabilities).unwrap();
        assert_eq!(result(&router).await.0, 500);
        symlink(&outside.target_capabilities, &paths.target_capabilities).unwrap();
        assert_eq!(result(&router).await.0, 500);
        fs::remove_file(&paths.target_capabilities).unwrap();
        let mut oversized = targets().to_string().into_bytes();
        oversized.resize(1024 * 1024 + 1, b' ');
        fs::write(&paths.target_capabilities, oversized).unwrap();
        assert_eq!(result(&router).await.0, 500);

        let (status, _, _) = get(&router, "user-fixture", "application/json").await;
        assert_eq!(status, 401);
    }
    fn generations() -> [Value; 2] {
        let catalog_a = catalog();
        let catalog_b = Value::Null;
        let mut restricted_b = legacy("2024-03-01");
        restricted_b["services"][0]["route"] = json!("vusa-proxy");
        let choices = targets();
        [
            json!({"schemaVersion":1,"draft":catalog_a,"edgeState":{"activeEdgeId":"vpn2"},
                "restrictedCatalog":legacy("2024-02-29"),"targetCapabilities":[choices[0].clone()]}),
            json!({"schemaVersion":1,"draft":catalog_b,"edgeState":null,
                "restrictedCatalog":restricted_b,"targetCapabilities":[choices[1].clone()]}),
        ]
    }

    fn publish_generation(path: &std::path::Path, value: &Value) {
        let pending = path.with_extension("pending");
        fs::write(&pending, value.to_string()).unwrap();
        fs::rename(pending, path).unwrap();
    }

    #[tokio::test]
    async fn coherent_generation_preview_preserves_absence_but_rejects_an_invalid_saved_draft() {
        use bez_panel_server::service_catalog_plan_http::CatalogPlanGenerationSource;
        let root = Scratch::new();
        let path = root.0.join("catalog-generation.json");
        let source = CatalogPlanGenerationSource::new(root.0.clone(), path.clone()).unwrap();
        let router = service_catalog_plan_router(Sessions, source);
        let [first, second] = generations();

        assert_eq!(result(&router).await.0, 500);
        publish_generation(&path, &first);
        let (status, current) = result(&router).await;
        assert_eq!(status, 200);
        assert_eq!(current["draftRevision"], REV);
        assert_eq!(current["activePublicDnsEdgeId"], "vpn2");
        assert_eq!(current["status"], "ready");

        publish_generation(&path, &second);
        let (status, fallback) = result(&router).await;
        assert_eq!(status, 200);
        assert_eq!(fallback["draftRevision"], "2024-03-01");
        assert_eq!(fallback["activePublicDnsEdgeId"], "vusa");
        assert_eq!(fallback["status"], "ready");

        let mut incompatible = second.clone();
        incompatible["draft"] = first["draft"].clone();
        publish_generation(&path, &incompatible);
        assert_eq!(result(&router).await.0, 500);
        incompatible["draft"] = json!({"malformed":true});
        publish_generation(&path, &incompatible);
        assert_eq!(result(&router).await.0, 500);
        incompatible.as_object_mut().unwrap().remove("draft");
        publish_generation(&path, &incompatible);
        assert_eq!(result(&router).await.0, 500);
        incompatible["draft"] = Value::Null;
        incompatible["schemaVersion"] = json!(2);
        publish_generation(&path, &incompatible);
        assert_eq!(result(&router).await.0, 500);
        incompatible["schemaVersion"] = json!(1);
        incompatible["unknown"] = json!("unsupported entry");
        publish_generation(&path, &incompatible);
        assert_eq!(result(&router).await.0, 500);

        publish_generation(&path, &second);
        assert_eq!(result(&router).await.0, 200);
    }

    #[tokio::test]
    async fn authorized_reads_never_mix_atomic_generations() {
        use bez_panel_server::service_catalog_plan_http::CatalogPlanGenerationSource;
        let root = Scratch::new();
        let path = root.0.join("catalog-generation.json");
        let source = CatalogPlanGenerationSource::new(root.0.clone(), path.clone()).unwrap();
        let [first, second] = generations();
        publish_generation(&path, &first);
        let router = service_catalog_plan_router(Sessions, source);
        let writer = std::thread::spawn(move || {
            for generation in 0..64 {
                publish_generation(&path, if generation % 2 == 0 { &second } else { &first });
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        });
        for _ in 0..32 {
            let (status, body) = result(&router).await;
            assert_eq!(status, 200);
            assert_eq!(body["status"], "ready");
            assert!(matches!(
                (
                    body["draftRevision"].as_str(),
                    body["activePublicDnsEdgeId"].as_str()
                ),
                (Some(REV), Some("vpn2")) | (Some("2024-03-01"), Some("vusa"))
            ));
        }
        writer.join().unwrap();
    }
}
