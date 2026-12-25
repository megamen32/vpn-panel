#![cfg(all(target_os = "linux", feature = "subscription-pg-sqlx"))]
use bez_panel_server::probe_persistent_fixture::{
    initialize_fixture, rollback_fixture, PersistentFixture,
};
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
struct Lab(PathBuf);
impl Lab {
    fn new() -> Self {
        let root = PathBuf::from("/var/tmp").join(format!(
            "bezvpn-probe-owner-fixture-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        Self(root)
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
fn actual_persistent_fixture_fence_owner_exclusivity_and_rollback() {
    let lab = Lab::new();
    let root = &lab.0;
    assert!(PersistentFixture::open(root).is_err());
    let legacy = root.join("probe.fixture-legacy-lock");
    fs::create_dir(&legacy).unwrap();
    assert!(initialize_fixture(root).is_err());
    assert!(!root.join("probe.fixture-native-owner").exists());
    assert!(legacy.is_dir());
    fs::remove_dir(&legacy).unwrap();
    initialize_fixture(root).unwrap();
    let original = fs::read(root.join("probe.lease")).unwrap();
    let first = PersistentFixture::open(root).unwrap();
    assert!(PersistentFixture::open(root).is_err());
    assert!(rollback_fixture(root).is_err());
    drop(first);
    assert_eq!(fs::read(root.join("probe.lease")).unwrap(), original);
    let reopened = PersistentFixture::open(root).unwrap();
    drop(reopened);
    let pending = root.join(".probe.lease.pending");
    fs::write(&pending, b"unknown").unwrap();
    assert!(PersistentFixture::open(root).is_err());
    assert!(rollback_fixture(root).is_err());
    assert_eq!(fs::read(&pending).unwrap(), b"unknown");
    fs::remove_file(pending).unwrap();
    rollback_fixture(root).unwrap();
    assert!(!root.join("probe.fixture-native-owner").exists());
    assert_eq!(fs::read(root.join("probe.lease")).unwrap(), original);
    assert!(PersistentFixture::open(root).is_err());
}
