#![cfg(all(
    target_os = "linux",
    feature = "subscription-pg-sqlx",
    feature = "legacy-node-fixture-tests"
))]
use bez_panel_server::{
    secure_config_transaction::{Error, LegacyFenceFixture},
    vps_config_owner_decision::Change,
};
use serde_json::json;
use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, Command, Stdio},
};
const RAW: &[u8] =
    br#"{"vps_list":[{"id":"a","host":"a.invalid","label":"A","password":"synthetic"}]}"#;
const NEXT: &[u8] =
    br#"{"vps_list":[{"id":"a","host":"a.invalid","label":"B","password":"synthetic"}]}"#;
fn hex(b: [u8; 32]) -> String {
    b.iter().map(|n| format!("{n:02x}")).collect()
}
fn child(path: &Path, revision: [u8; 32], scenario: &str) -> Child {
    let tsx = std::env::var_os("BEZ_LEGACY_BRIDGE_TSX")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../node_modules/tsx/dist/loader.mjs")
        });
    assert!(
        tsx.is_file(),
        "explicit cross-runtime fixture requires local installed tsx loader"
    );
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut c = Command::new("node")
        .arg("--import")
        .arg(tsx)
        .arg(checkout.join("tests/secure-owner-fence-probe.ts"))
        .arg(path)
        .arg(hex(revision))
        .arg(scenario)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(NEXT).unwrap();
    c
}
fn boundary(c: &mut Child, expected: &str) {
    let mut r = BufReader::new(c.stdout.take().unwrap());
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), expected);
}
#[test]
fn legacy_and_native_fence_contend_then_native_mutation_denies_legacy_restart() {
    let f = LegacyFenceFixture::new(RAW).unwrap();
    let a = f.revision().unwrap();
    let mut node = child(f.path(), a, "hold-before");
    boundary(&mut node, "before");
    assert_eq!(f.fence(a).err(), Some(Error::Busy));
    assert!(node.wait().unwrap().success());
    let b = f.revision().unwrap();
    assert_ne!(a, b);
    assert_eq!(f.fence(a).err(), Some(Error::Stale));
    let v = f.fence(b).unwrap();
    assert!(!child(f.path(), b, "restart").wait().unwrap().success());
    assert!(!child(f.path(), b, "write").wait().unwrap().success());
    let changed = f
        .apply(v, Change::Update, &json!({"id":"a","label":"C"}))
        .unwrap();
    assert!(f.rollback_fence(changed).is_err());
    assert_eq!(f.revision().unwrap(), changed.revision());
    let clean = LegacyFenceFixture::new(RAW).unwrap();
    let initial = clean.revision().unwrap();
    let v = clean.fence(initial).unwrap();
    clean.rollback_fence(v).unwrap();
    assert!(child(clean.path(), initial, "restart")
        .wait()
        .unwrap()
        .success());
}
#[test]
fn stale_legacy_process_receipt_recovery_is_exact_and_never_age_based() {
    for (mode, stage, post) in [
        ("crash-before", "before", false),
        ("crash-pending", "pending", false),
        ("crash-committed", "committed", true),
    ] {
        let f = LegacyFenceFixture::new(RAW).unwrap();
        let a = f.revision().unwrap();
        let mut node = child(f.path(), a, mode);
        boundary(&mut node, stage);
        assert!(f.inspect_stale_legacy_lease().is_err());
        assert!(f.fence(a).is_err());
        node.kill().unwrap();
        node.wait().unwrap();
        let proof = f.inspect_stale_legacy_lease().unwrap();
        f.recover_stale_legacy_lease(proof).unwrap();
        assert!(!f.path().join(".secure.legacy-lease").exists());
        assert!(!f.path().join(".secure.legacy-candidate").exists());
        let current = f.revision().unwrap();
        assert_eq!(current != a, post);
        assert_eq!(
            std::fs::read(f.path().join("secure.json")).unwrap(),
            if post { NEXT } else { RAW }
        );
        let v = f.fence(current).unwrap();
        assert_eq!(v.revision(), current);
    }
}
#[test]
fn unknown_lease_content_and_substitution_are_held_before_cleanup() {
    use std::{
        fs,
        os::unix::fs::{symlink, OpenOptionsExt},
    };
    let f = LegacyFenceFixture::new(RAW).unwrap();
    let a = f.revision().unwrap();
    let mut node = child(f.path(), a, "crash-pending");
    boundary(&mut node, "pending");
    node.kill().unwrap();
    node.wait().unwrap();
    let lock = f.path().join(".secure.legacy-lease");
    let pending = f.path().join(".secure.legacy-candidate");
    let foreign = lock.join("foreign");
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&foreign)
        .unwrap()
        .write_all(b"unknown")
        .unwrap();
    assert!(f.inspect_stale_legacy_lease().is_err());
    assert_eq!(fs::read(&pending).unwrap(), NEXT);
    assert_eq!(fs::read(&foreign).unwrap(), b"unknown");
    fs::remove_file(&foreign).unwrap();
    fs::write(&pending, b"foreign candidate").unwrap();
    assert!(f.inspect_stale_legacy_lease().is_err());
    assert_eq!(fs::read(&pending).unwrap(), b"foreign candidate");
    fs::write(&pending, NEXT).unwrap();
    let proof = f.inspect_stale_legacy_lease().unwrap();
    let record = lock.join("owner.json");
    let original = fs::read(&record).unwrap();
    let mut changed: serde_json::Value = serde_json::from_slice(&original).unwrap();
    changed["nonce"] = json!("ab".repeat(16));
    fs::write(&record, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert!(f.recover_stale_legacy_lease(proof).is_err());
    assert_eq!(fs::read(&pending).unwrap(), NEXT);
    fs::write(&record, original).unwrap();
    let proof = f.inspect_stale_legacy_lease().unwrap();
    f.recover_stale_legacy_lease(proof).unwrap();
    let marker = f.path().join(".secure.native-owner");
    symlink("secure.json", &marker).unwrap();
    assert!(f.fence(a).is_err());
    assert!(!child(f.path(), a, "restart").wait().unwrap().success());
    assert!(fs::symlink_metadata(&marker)
        .unwrap()
        .file_type()
        .is_symlink());
    fs::remove_file(&marker).unwrap();
    let file = f.path().join("secure.json");
    let renamed = f.path().join("old.json");
    fs::rename(&file, &renamed).unwrap();
    symlink("old.json", &file).unwrap();
    assert!(f.revision().is_err());
    assert!(!child(f.path(), a, "restart").wait().unwrap().success());
    assert!(!child(f.path(), a, "write").wait().unwrap().success());
    assert_eq!(fs::read(&renamed).unwrap(), RAW);
    let unknown = LegacyFenceFixture::new(RAW).unwrap();
    let dir = unknown.path().join(".secure.legacy-lease");
    fs::create_dir(&dir).unwrap();
    assert!(unknown.inspect_stale_legacy_lease().is_err());
    assert_eq!(
        unknown.fence(unknown.revision().unwrap()).err(),
        Some(Error::Busy)
    );
    assert!(dir.exists());
}
