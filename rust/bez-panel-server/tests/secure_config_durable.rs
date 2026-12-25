#![cfg(all(target_os = "linux", feature = "subscription-pg-sqlx"))]
use bez_panel_server::{
    secure_config_transaction::{DurableFixture, Error},
    vps_config_owner_decision::Change,
};
use serde_json::json;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
const RAW:&[u8]=br#"{ "foreign" : {"decimal":1.2300e+4, "escaped":"\u0061"}, "vps_list" : [{"id":"a","host":"a.invalid","label":"A","password":"fixture-secret"}] }"#;
#[test]
fn durable_operation_id_denies_aba_stale_receipt_and_noop_is_unchanged() {
    let f = DurableFixture::new(RAW).unwrap();
    let original = f.version().unwrap();
    assert_eq!(original.operation(), 0);
    let a = f
        .apply(original, Change::Update, &json!({"id":"a","label":"B"}))
        .unwrap();
    assert_eq!(a.operation(), 1);
    assert_ne!(a.revision(), original.revision());
    let journal = std::fs::read(f.path().join(".secure.transaction")).unwrap();
    let no_op = f
        .apply(a, Change::Update, &json!({"id":"a","label":"B"}))
        .unwrap();
    assert_eq!(no_op, a);
    assert_eq!(
        std::fs::read(f.path().join(".secure.transaction")).unwrap(),
        journal
    );
    let restored = f.rollback(a).unwrap();
    assert_eq!(restored.operation(), 2);
    assert_eq!(restored.revision(), original.revision());
    assert_eq!(std::fs::read(f.path().join("secure.json")).unwrap(), RAW);
    assert_eq!(
        f.apply(original, Change::Update, &json!({"id":"a","label":"C"}))
            .err(),
        Some(Error::Stale)
    );
    assert_eq!(f.rollback(a).err(), Some(Error::Stale));
    assert_eq!(f.reconcile().unwrap(), restored);
}
#[test]
fn unknown_pending_and_foreign_drift_are_never_removed_or_replayed() {
    for name in [".secure.json.pending", ".secure.transaction.pending"] {
        let f = DurableFixture::new(RAW).unwrap();
        let v = f.version().unwrap();
        let path = f.path().join(name);
        let mut file = std::fs::OpenOptions::new()
            .mode(0o600)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.write_all(b"unknown").unwrap();
        file.sync_all().unwrap();
        assert!(f
            .apply(v, Change::Update, &json!({"id":"a","label":"bad"}))
            .is_err());
        assert!(f.reconcile().is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"unknown");
        assert_eq!(std::fs::read(f.path().join("secure.json")).unwrap(), RAW);
    }
    let f = DurableFixture::new(RAW).unwrap();
    let v = f.version().unwrap();
    std::fs::write(f.path().join("secure.json"), br#"{"vps_list":[]}"#).unwrap();
    assert!(f.reconcile().is_err());
    assert!(f
        .apply(v, Change::Create, &json!({"host":"x.invalid","label":"X"}))
        .is_err());
    assert_eq!(
        std::fs::read(f.path().join("secure.json")).unwrap(),
        br#"{"vps_list":[]}"#
    );
}
#[test]
fn same_version_concurrent_mutations_and_substituted_directory_fail_closed() {
    let f = DurableFixture::new(RAW).unwrap();
    let expected = f.version().unwrap();
    let (a, b) = std::thread::scope(|s| {
        let a = s.spawn(|| f.apply(expected, Change::Update, &json!({"id":"a","label":"A1"})));
        let b = s.spawn(|| f.apply(expected, Change::Update, &json!({"id":"a","label":"A2"})));
        (a.join().unwrap(), b.join().unwrap())
    });
    let winner = match (a, b) {
        (Ok(r), Err(Error::Stale)) | (Err(Error::Stale), Ok(r)) => r,
        _ => panic!("one exact version winner"),
    };
    assert_eq!(winner.operation(), 1);
    assert_eq!(f.version().unwrap(), winner);
    let path = f.path().to_path_buf();
    let moved = path.with_extension("moved");
    std::fs::rename(&path, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &path).unwrap();
    let rejected = f
        .apply(winner, Change::Update, &json!({"id":"a","label":"bad"}))
        .err();
    std::fs::remove_file(&path).unwrap();
    std::fs::rename(&moved, &path).unwrap();
    assert_eq!(rejected, Some(Error::Unsafe));
    assert_eq!(f.version().unwrap(), winner);
}
