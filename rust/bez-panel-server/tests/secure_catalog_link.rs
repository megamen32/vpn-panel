#![cfg(all(target_os = "linux", feature = "subscription-pg-sqlx"))]
use bez_panel_server::{
    secure_config_transaction::{Error, LinkedFixture},
    service_catalog_plan_http::save_catalog_draft,
    vps_config_owner_decision::Change,
};
use serde_json::{json, Value};
const RAW:&[u8]=br#"{"nodes":[],"vps_list":[{"id":"a","host":"a.invalid","label":"A","password":"fixture-secret"}]}"#;
fn make_fixture() -> LinkedFixture {
    let infra: Value =
        serde_json::from_str(include_str!("../../../config/infrastructure.example.json")).unwrap();
    let restricted = json!({"schemaVersion":1,"updatedAt":"2024-02-29","description":"fixture",
        "services":[{"id":"fixture","label":"Fixture","probeUrl":"https://example.test/health","route":"proxy","restriction":"fixture","domains":["example.test"]}],
        "lanEdgeIp":"203.0.113.8","lanDnsServer":"192.0.2.1",
        "sources":[{"id":"fixture","repository":"fixture/repo","homepage":"https://example.test","role":"evidence-only","refreshHours":24,"feeds":[{"id":"feed","repository":"fixture/repo","url":"https://example.test/feed"}]}],
        "publicEdges":[{"id":"file-only","label":"File edge","ip":"203.0.113.9"}],
        "lanProxies":[{"id":"proxy","label":"Fixture proxy","url":"http://proxy.example.test:8080"}]});
    let overrides = json!({"targets":[{"id":"vpn2","sshHost":"fixture.invalid","publicIp":"203.0.113.1","capabilities":{"publicDnsEdge":true,"lanEgress":true,"lanBalancerTag":"edge"}},
        {"id":"vusa","sshHost":"fixture.invalid","publicIp":"203.0.113.1","capabilities":{"publicDnsEdge":true,"lanEgress":true,"lanBalancerTag":"usa"}}]});
    LinkedFixture::new(
        RAW,
        &infra,
        &restricted,
        &overrides,
        &json!({"activeEdgeId":"vpn2"}),
    )
    .unwrap()
}
fn draft(f: &LinkedFixture, revision: &str, now: &str) -> String {
    let req = json!({"now":now,"form":{"revision":revision,"serviceId":"fixture","enabled":"on","workInLan":"on","workInExternal":"on","routeKind":"direct"}});
    let r = save_catalog_draft(
        &f.catalog_path().join("manifest.json"),
        serde_json::to_vec(&req).unwrap().as_slice(),
    )
    .unwrap();
    assert_eq!(r["status"], "saved");
    r["updatedAt"].as_str().unwrap().into()
}
fn observe(f: &LinkedFixture) -> Value {
    serde_json::from_slice(&std::fs::read(f.catalog_path().join("generation.json")).unwrap())
        .unwrap()
}
#[test]
fn secure_change_and_rollback_require_exact_generation_sync_preserving_latest_draft() {
    let f = make_fixture();
    let a = f.version().unwrap();
    assert!(f.ready().unwrap());
    assert_eq!(
        f.ready_roster()
            .unwrap()
            .roster()
            .select(Some("a"))
            .row
            .unwrap()
            .label(),
        "A"
    );
    let r = draft(&f, "2024-02-29", "2025-01-01T00:00:00.000Z");
    assert!(f.ready().unwrap());
    let b = f
        .apply(a, Change::Update, &json!({"id":"a","label":"B"}))
        .unwrap();
    assert_ne!(a, b);
    assert!(!f.ready().unwrap());
    assert!(f.ready_roster().is_err());
    assert_eq!(f.rollback(b).err(), Some(Error::Stale));
    assert_eq!(f.sync(a).err(), Some(Error::Stale));
    let r = draft(&f, &r, "2025-01-01T00:00:01.000Z");
    let restriction = f.catalog_path().join("restricted.json");
    let original = std::fs::read(&restriction).unwrap();
    std::fs::write(&restriction, b"not json").unwrap();
    assert!(f.sync(b).is_err());
    assert!(!f.ready().unwrap());
    assert_eq!(observe(&f)["draft"]["updatedAt"], r);
    std::fs::write(&restriction, original).unwrap();
    f.sync(b).unwrap();
    assert!(f.ready().unwrap());
    assert_eq!(
        f.ready_roster()
            .unwrap()
            .roster()
            .select(Some("a"))
            .row
            .unwrap()
            .label(),
        "B"
    );
    assert_eq!(observe(&f)["draft"]["updatedAt"], r);
    assert!(!observe(&f).to_string().contains("fixture-secret"));
    let c = f.rollback(b).unwrap();
    assert_ne!(c, b);
    assert_eq!(c.revision(), a.revision());
    assert!(!f.ready().unwrap());
    assert!(f.sync(a).is_err());
    f.sync(c).unwrap();
    assert!(f.ready().unwrap());
    assert_eq!(
        f.ready_roster()
            .unwrap()
            .roster()
            .select(Some("a"))
            .row
            .unwrap()
            .label(),
        "A"
    );
    assert_eq!(observe(&f)["draft"]["updatedAt"], r);
}
#[test]
fn linked_generation_tamper_and_unknown_pending_fail_closed() {
    let f = make_fixture();
    let a = f.version().unwrap();
    let generation = f.catalog_path().join("generation.json");
    let old = std::fs::read(&generation).unwrap();
    let mut value = observe(&f);
    value["vpsRoster"]["rows"][0]["label"] = json!("FORGED");
    std::fs::write(&generation, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(!f.ready().unwrap());
    assert!(f.ready_roster().is_err());
    assert!(f.sync(a).is_err());
    std::fs::write(&generation, old).unwrap();
    assert!(f.ready().unwrap());
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let pending = f.secure_path().join(".secure.generation-proof.pending");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&pending)
        .unwrap();
    file.write_all(b"unknown proof intent").unwrap();
    file.sync_all().unwrap();
    assert!(f.ready().is_err());
    assert!(f.sync(a).is_err());
    assert_eq!(std::fs::read(&pending).unwrap(), b"unknown proof intent");
}
#[test]
fn generation_postimage_reconciles_exact_proof_without_republishing_or_losing_draft() {
    use std::{
        io::Write,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        sync::{Arc, Barrier},
    };
    for with_pending in [false, true] {
        let f = Arc::new(make_fixture());
        let a = f.version().unwrap();
        let proof = f.secure_path().join(".secure.generation-proof");
        let prior = std::fs::read(&proof).unwrap();
        let b = f
            .apply(a, Change::Update, &json!({"id":"a","label":"B"}))
            .unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let other = f.clone();
        let start = barrier.clone();
        let writer = std::thread::spawn(move || {
            start.wait();
            draft(&other, "2024-02-29", "2025-01-01T00:00:00.000Z")
        });
        barrier.wait();
        f.sync(b).unwrap();
        let revision = writer.join().unwrap();
        assert_eq!(observe(&f)["draft"]["updatedAt"], revision);
        let post = std::fs::read(&proof).unwrap();
        assert_ne!(post, prior);
        // Model the exact durable states at the generation/proof boundary,
        // not an actual new process crash. The native publisher has committed.
        std::fs::write(&proof, &prior).unwrap();
        let pending = f.secure_path().join(".secure.generation-proof.pending");
        if with_pending {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&pending)
                .unwrap();
            file.write_all(&post).unwrap();
            file.sync_all().unwrap();
        }
        let generation = f.catalog_path().join("generation.json");
        let before = std::fs::read(&generation).unwrap();
        let inode = std::fs::metadata(&generation).unwrap().ino();
        assert!(f.ready_roster().is_err());
        f.sync(b).unwrap();
        assert!(f.ready().unwrap());
        assert_eq!(std::fs::read(&proof).unwrap(), post);
        assert!(!pending.exists());
        assert_eq!(std::fs::read(&generation).unwrap(), before);
        assert_eq!(std::fs::metadata(&generation).unwrap().ino(), inode);
        assert_eq!(observe(&f)["draft"]["updatedAt"], revision);
    }
}
#[test]
fn previous_proof_must_bind_exact_secure_preimage() {
    let f = make_fixture();
    let a = f.version().unwrap();
    let proof = f.secure_path().join(".secure.generation-proof");
    let original = std::fs::read(&proof).unwrap();
    let b = f
        .apply(a, Change::Update, &json!({"id":"a","label":"B"}))
        .unwrap();
    let mut forged = original.clone();
    forged[28] ^= 1;
    std::fs::write(&proof, &forged).unwrap();
    let before = observe(&f);
    assert!(f.sync(b).is_err());
    assert_eq!(observe(&f), before);
    std::fs::write(&proof, &original).unwrap();
    f.sync(b).unwrap();
    assert!(f.ready().unwrap());
}
