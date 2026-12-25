#![cfg(all(target_os = "linux", feature = "subscription-pg-sqlx"))]
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use bez_panel_server::{
    admin_users_http::AdminUsersService,
    service_catalog_plan_http::{service_catalog_plan_router, CatalogPlanGenerationSource},
    session_admission::{Role, SessionPrincipal},
};
use serde_json::{json, Value};
use std::{
    fs::{self, DirBuilder},
    io::Write,
    os::unix::fs::{symlink, DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
use tower::ServiceExt;

#[derive(Clone)]
struct Sessions;
impl AdminUsersService for Sessions {
    async fn eligible_session(&self, cookie: &str) -> Result<Option<SessionPrincipal>, ()> {
        Ok((cookie == "admin-fixture").then(|| SessionPrincipal {
            account_id: "fixture".into(),
            role: Role::Admin,
        }))
    }
    async fn list_users(&self) -> Result<Vec<Value>, ()> {
        panic!("preview must not read users")
    }
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let ticks = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "bez-catalog-publisher-{}-{ticks}",
            std::process::id()
        ));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
    fn manifest(&self) -> PathBuf {
        let manifest = self.0.join("manifest.json");
        fs::write(
            &manifest,
            br#"{"schemaVersion":1,"generation":"generation.json"}"#,
        )
        .unwrap();
        manifest
    }
    fn generation(&self) -> PathBuf {
        self.0.join("generation.json")
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn generation(draft: bool) -> Value {
    let legacy = json!({
        "schemaVersion":1, "updatedAt":"2024-02-29", "description":"fixture",
        "services":[{"id":"fixture","label":"Fixture","probeUrl":"https://example.test/health",
            "restriction":"fixture","domains":["example.test"],"route":"proxy"}],
    });
    let selected = if draft {
        json!({
            "schemaVersion":2,"updatedAt":"2026-07-20T13:02:50.000Z","description":"fixture",
            "services":[{"id":"fixture","label":"Fixture","workIn":"both",
                "domains":[{"match":"suffix","value":"example.test"}],
                "routeTo":{"kind":"vps-pool","allowedVpsIds":["vpn2"],"onNoHealthyTarget":"servfail"}}],
        })
    } else {
        Value::Null
    };
    json!({
        "schemaVersion":1,"draft":selected,
        "edgeState":{"activeEdgeId":if draft {"vpn2"} else {"vusa"}},
        "restrictedCatalog":legacy,
        "targetCapabilities":[
            {"id":"vpn2","publicDnsEdge":true,"lanEgress":true,"lanBalancerTag":"edge"},
            {"id":"vusa","publicDnsEdge":true,"lanEgress":true,"lanBalancerTag":"usa"}
        ],
    })
}

fn invoke(manifest: &Path, input: &[u8]) -> Output {
    invoke_command("--publish-catalog-generation", manifest, input)
}

fn invoke_command(command: &str, manifest: &Path, input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bez-panel-server"))
        .arg(command)
        .arg(manifest)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // An unsupported base executable may exit before reading the pipe.
    // Preserve its actual exit code so RED reports the missing CLI.
    let _ = child.stdin.take().unwrap().write_all(input);
    child.wait_with_output().unwrap()
}

fn publish(manifest: &Path, value: &Value) {
    let output = invoke(manifest, value.to_string().as_bytes());
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        json!({"status":"published"})
    );
}

async fn read_plan(router: &Router, cookie: &str) -> (StatusCode, Value) {
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/service-catalog/plan")
                .header("cookie", format!("vpn_panel_sid={cookie}"))
                .header("accept", "application/json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (meta, body) = response.into_parts();
    (
        meta.status,
        serde_json::from_slice(&to_bytes(body, 65536).await.unwrap()).unwrap(),
    )
}

#[tokio::test]
async fn real_publisher_replaces_a_generation_consumed_by_authorized_preview() {
    let root = Scratch::new();
    let manifest = root.manifest();
    let path = root.generation();
    let source = CatalogPlanGenerationSource::new(root.0.clone(), path.clone()).unwrap();
    let router = service_catalog_plan_router(Sessions, source);
    assert_eq!(read_plan(&router, "admin-fixture").await.0, 500);
    let first = generation(true);
    publish(&manifest, &first);
    let old_inode = fs::metadata(&path).unwrap().ino();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap(),
        first
    );
    let (status, plan) = read_plan(&router, "admin-fixture").await;
    assert_eq!(status, 200);
    assert_eq!(plan["draftRevision"], "2026-07-20T13:02:50.000Z");
    assert_eq!(plan["activePublicDnsEdgeId"], "vpn2");
    assert_eq!(read_plan(&router, "not-admin").await.0, 401);
    let second = generation(false);
    publish(&manifest, &second);
    assert_ne!(fs::metadata(&path).unwrap().ino(), old_inode);
    let (status, plan) = read_plan(&router, "admin-fixture").await;
    assert_eq!(status, 200);
    assert_eq!(plan["draftRevision"], "2024-02-29");
    assert_eq!(plan["activePublicDnsEdgeId"], "vusa");
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap(),
        second
    );
    assert_eq!(
        fs::read(&manifest).unwrap(),
        br#"{"schemaVersion":1,"generation":"generation.json"}"#
    );
    assert_eq!(fs::read_dir(&root.0).unwrap().count(), 2);
}

#[test]
fn rejects_unredacted_or_malformed_input_without_replacing_current_generation() {
    let root = Scratch::new();
    let manifest = root.manifest();
    let first = generation(true);
    publish(&manifest, &first);
    let preserved = fs::read(root.generation()).unwrap();
    let mut extra = first.clone();
    extra["edgeState"]["lastActionOutput"] = json!("fixture: raw metadata");
    let mut raw_target = first.clone();
    raw_target["targetCapabilities"][0]["sshHost"] = json!("fixture.invalid");
    let mut raw_legacy = first.clone();
    raw_legacy["restrictedCatalog"]["services"][0]["private"] = json!("fixture");
    let mut raw_draft = first.clone();
    raw_draft["draft"]["services"][0]["domains"][0]["private"] = json!("fixture");
    let mut invalid = first.clone();
    invalid["draft"]["updatedAt"] = json!("bogus");
    for bad in [extra, raw_target, raw_legacy, raw_draft, invalid] {
        let output = invoke(&manifest, bad.to_string().as_bytes());
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert_eq!(fs::read(root.generation()).unwrap(), preserved);
        assert_eq!(fs::read_dir(&root.0).unwrap().count(), 2);
    }
    for bytes in [b"{".to_vec(), vec![b' '; 1024 * 1024 + 1]] {
        assert!(!invoke(&manifest, &bytes).status.success());
        assert_eq!(fs::read(root.generation()).unwrap(), preserved);
    }
}

#[test]
fn rejects_manifest_escape_and_symlink_or_hardlink_destination() {
    let root = Scratch::new();
    let other = Scratch::new();
    let manifest = root.manifest();
    let outside = other.0.join("untouched.json");
    fs::write(&outside, b"untouched").unwrap();
    let input = generation(true).to_string();
    symlink(&outside, root.generation()).unwrap();
    assert!(!invoke(&manifest, input.as_bytes()).status.success());
    assert_eq!(fs::read(&outside).unwrap(), b"untouched");
    fs::remove_file(root.generation()).unwrap();
    fs::hard_link(&outside, root.generation()).unwrap();
    assert!(!invoke(&manifest, input.as_bytes()).status.success());
    assert_eq!(fs::read(&outside).unwrap(), b"untouched");
    fs::remove_file(root.generation()).unwrap();
    fs::write(
        &manifest,
        br#"{"schemaVersion":1,"generation":"../untouched.json"}"#,
    )
    .unwrap();
    assert!(!invoke(&manifest, input.as_bytes()).status.success());
    assert!(!root.generation().exists());
    fs::write(
        &manifest,
        br#"{"schemaVersion":1,"generation":"manifest.json"}"#,
    )
    .unwrap();
    assert!(!invoke(&manifest, input.as_bytes()).status.success());
    assert_eq!(
        fs::read(&manifest).unwrap(),
        br#"{"schemaVersion":1,"generation":"manifest.json"}"#
    );
}

fn save_draft(manifest: &Path, revision: &str, route_kind: &str) -> Output {
    let request = json!({
        "form":{"revision":revision,"serviceId":"fixture","enabled":"on",
            "workInLan":"on","workInExternal":"on","routeKind":route_kind,
            "allowedVpsIds":"vpn2"},
        "now":"2026-07-20T13:02:50.000Z",
    });
    invoke_command(
        "--save-catalog-draft",
        manifest,
        request.to_string().as_bytes(),
    )
}
const CURRENT_REVISION: &str = "2026-07-20T13:02:50.000Z";
const NEXT_REVISION: &str = "2026-07-20T13:02:50.001Z";
fn native_owner(manifest: &Path) {
    fs::write(
        manifest,
        br#"{"schemaVersion":2,"generation":"generation.json","draftOwner":"native"}"#,
    )
    .unwrap();
}
fn result_json(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[tokio::test]
async fn native_writer_owns_draft_and_source_refresh_cannot_overwrite_it() {
    let root = Scratch::new();
    let manifest = root.manifest();
    let path = root.generation();
    let source = CatalogPlanGenerationSource::new(root.0.clone(), path.clone()).unwrap();
    let router = service_catalog_plan_router(Sessions, source);
    let first = generation(true);
    publish(&manifest, &first);

    // Explicit ownership is required; external publication remains preview-only.
    assert!(!save_draft(&manifest, CURRENT_REVISION, "direct")
        .status
        .success());
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap(),
        first
    );
    native_owner(&manifest);

    let result = result_json(save_draft(&manifest, CURRENT_REVISION, "direct"));
    assert_eq!(result, json!({"status":"saved","updatedAt":NEXT_REVISION}));
    let saved = serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(saved["draft"]["updatedAt"], NEXT_REVISION);
    assert_eq!(
        saved["draft"]["services"][0]["routeTo"],
        json!({"kind":"direct"})
    );
    let (status, plan) = read_plan(&router, "admin-fixture").await;
    assert_eq!(status, 200);
    assert_eq!(plan["draftRevision"], NEXT_REVISION);

    // Two writers on the old revision cannot both succeed.
    assert_eq!(
        result_json(save_draft(&manifest, CURRENT_REVISION, "vps-pool")),
        json!({"status":"conflict","currentRevision":NEXT_REVISION})
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap(),
        saved
    );

    // A native-owned draft may not be replaced by a stale complete observation.
    assert!(!invoke(&manifest, first.to_string().as_bytes())
        .status
        .success());
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap(),
        saved
    );
    // Producer refresh changes only source observations (draft must be null).
    publish(&manifest, &generation(false));
    let refreshed = serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(refreshed["draft"], saved["draft"]);
    let (status, plan) = read_plan(&router, "admin-fixture").await;
    assert_eq!(status, 200);
    assert_eq!(plan["draftRevision"], NEXT_REVISION);
    assert_eq!(plan["activePublicDnsEdgeId"], "vusa");
}

#[test]
fn competing_native_first_writes_are_serialized_and_invalid_form_does_not_mutate() {
    let root = Scratch::new();
    let manifest = root.manifest();
    publish(&manifest, &generation(false));
    native_owner(&manifest);
    let first = manifest.clone();
    let second = manifest.clone();
    let a = std::thread::spawn(move || result_json(save_draft(&first, "2024-02-29", "direct")));
    let b = std::thread::spawn(move || result_json(save_draft(&second, "2024-02-29", "vps-pool")));
    let outcomes = [a.join().unwrap(), b.join().unwrap()];
    assert_eq!(
        outcomes.iter().filter(|x| x["status"] == "saved").count(),
        1
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|x| x["status"] == "conflict")
            .count(),
        1
    );
    let preserved = fs::read(root.generation()).unwrap();
    assert!(!save_draft(&manifest, CURRENT_REVISION, "invalid-route")
        .status
        .success());
    assert_eq!(fs::read(root.generation()).unwrap(), preserved);
    let invalid = json!({"form":{"revision":CURRENT_REVISION,"serviceId":"fixture","routeKind":"vps-pool",
        "workInLan":"on","allowedVpsIds":"nonexistent"},"now":CURRENT_REVISION});
    assert!(!invoke_command(
        "--save-catalog-draft",
        &manifest,
        invalid.to_string().as_bytes()
    )
    .status
    .success());
    assert_eq!(fs::read(root.generation()).unwrap(), preserved);
}
