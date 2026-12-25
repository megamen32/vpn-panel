#![cfg(all(target_os = "linux", feature = "subscription-pg-sqlx"))]

use bez_panel_server::secure_config_transaction::{Error, Fixture};
use bez_panel_server::vps_config_owner_decision::Change;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

const RAW: &[u8] = br#"{ "foreign" : {"decimal":1.2300e+4, "escaped":"\u0061"}, "vps_list" : [
 {"id":"a","host":"a","label":"A","password":"fixture-secret","extra":1.000},
 {"id":"b","host":"b","label":"B","private_key":"fixture-key"}
 ], "tail" : true }"#;

fn rev(raw: &[u8]) -> [u8; 32] {
    Sha256::digest(raw).into()
}

#[test]
fn existing_vps_update_preserves_raw_protected_fields_and_guarded_rollback() {
    let f = Fixture::new(RAW).unwrap();
    let receipt = f
        .apply(
            rev(RAW),
            Change::Update,
            &json!({"id":"a","label":"Changed"}),
        )
        .unwrap();
    let after = std::fs::read(f.path().join("secure.json")).unwrap();
    let text = std::str::from_utf8(&after).unwrap();
    assert!(text.contains(r#""foreign" : {"decimal":1.2300e+4, "escaped":"\u0061"}"#));
    assert!(text.contains(r#""password":"fixture-secret","extra":1.000"#));
    assert!(text.contains(r#"{"id":"b","host":"b","label":"B","private_key":"fixture-key"}"#));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&after).unwrap()["vps_list"][0]["label"],
        "Changed"
    );
    assert_eq!(receipt.revision(), rev(&after));
    assert_eq!(
        std::fs::metadata(f.path().join("secure.json"))
            .unwrap()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        f.apply(rev(RAW), Change::Delete, &json!({"id":"b"})).err(),
        Some(Error::Stale)
    );
    f.rollback(receipt).unwrap();
    assert_eq!(std::fs::read(f.path().join("secure.json")).unwrap(), RAW);
}

#[test]
fn two_writers_from_same_revision_only_one_commits_and_stale_rollback_denied() {
    let f = Fixture::new(RAW).unwrap();
    let (a, b) = std::thread::scope(|s| {
        let a = s.spawn(|| f.apply(rev(RAW), Change::Update, &json!({"id":"a","label":"one"})));
        let b = s.spawn(|| f.apply(rev(RAW), Change::Update, &json!({"id":"a","label":"two"})));
        (a.join().unwrap(), b.join().unwrap())
    });
    let old = match (a, b) {
        (Ok(r), Err(Error::Stale)) | (Err(Error::Stale), Ok(r)) => r,
        _ => panic!("expected a single CAS winner"),
    };
    let later = f
        .apply(
            old.revision(),
            Change::Update,
            &json!({"id":"a","label":"three"}),
        )
        .unwrap();
    assert_eq!(f.rollback(old).err(), Some(Error::Stale));
    assert_eq!(
        rev(&std::fs::read(f.path().join("secure.json")).unwrap()),
        later.revision()
    );
}

#[test]
fn unsafe_links_and_permissions_are_rejected_without_writing() {
    for case in 0..3 {
        let f = Fixture::new(RAW).unwrap();
        let target = f.path().join("secure.json");
        let alias = f.path().join("other");
        match case {
            0 => {
                std::fs::rename(&target, &alias).unwrap();
                symlink(&alias, &target).unwrap();
            }
            1 => std::fs::hard_link(&target, &alias).unwrap(),
            _ => std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap(),
        }
        assert_eq!(
            f.apply(rev(RAW), Change::Update, &json!({"id":"a","label":"bad"}))
                .err(),
            Some(Error::Unsafe)
        );
        assert_eq!(std::fs::read(&target).unwrap(), RAW);
    }
}

#[test]
fn legacy_startup_migration_and_duplicate_keys() {
    let raw=br#"{ "foreign":{"key":"fixture-only"}, "vps":{"host":"old","password":"fixture","passphrase":"keep"} }"#;
    let f = Fixture::new(raw).unwrap();
    let receipt = f
        .apply(rev(raw), Change::MigrateLegacy, &json!({}))
        .unwrap();
    let after = std::fs::read(f.path().join("secure.json")).unwrap();
    assert!(std::str::from_utf8(&after).unwrap().contains(r#""foreign":{"key":"fixture-only"}, "vps":{"host":"old","password":"fixture","passphrase":"keep"}"#));
    let value: serde_json::Value = serde_json::from_slice(&after).unwrap();
    assert_eq!(value["vps_list"][0]["host"], "old");
    let noop = f
        .apply(receipt.revision(), Change::MigrateLegacy, &json!({}))
        .unwrap();
    assert_eq!(noop.revision(), receipt.revision());
    assert_eq!(std::fs::read(f.path().join("secure.json")).unwrap(), after);
    for duplicate in [
        br#"{"vps_list":[],"vps_list":[]}"#.as_slice(),
        br#"{"vps_list":[],"unknown":{"a":1,"\u0061":2}}"#.as_slice(),
    ] {
        let f = Fixture::new(duplicate).unwrap();
        assert_eq!(
            f.apply(
                rev(duplicate),
                Change::Create,
                &json!({"host":"x","label":"X"})
            )
            .err(),
            Some(Error::Invalid)
        );
        assert_eq!(
            std::fs::read(f.path().join("secure.json")).unwrap(),
            duplicate
        );
    }
}

#[test]
fn unknown_pending_rejected_and_never_deleted_or_overwritten() {
    let f = Fixture::new(RAW).unwrap();
    let pending = f.path().join(".secure.json.pending");
    std::fs::write(&pending, b"unknown crash preimage").unwrap();
    assert_eq!(
        f.apply(rev(RAW), Change::Update, &json!({"id":"a","label":"bad"}))
            .err(),
        Some(Error::WriteFailed)
    );
    assert_eq!(std::fs::read(&pending).unwrap(), b"unknown crash preimage");
    assert_eq!(std::fs::read(f.path().join("secure.json")).unwrap(), RAW);
}

#[test]
fn rollback_receipt_bound_to_original_directory() {
    let a = Fixture::new(RAW).unwrap();
    let b = Fixture::new(RAW).unwrap();
    let receipt = a
        .apply(rev(RAW), Change::Update, &json!({"id":"a","label":"one"}))
        .unwrap();
    b.apply(rev(RAW), Change::Update, &json!({"id":"a","label":"one"}))
        .unwrap();
    assert_eq!(b.rollback(receipt).err(), Some(Error::Unsafe));
}

#[test]
fn create_delete_and_noop_leave_other_raw_rows_untouched() {
    let f = Fixture::new(RAW).unwrap();
    let r = f
        .apply(
            rev(RAW),
            Change::Create,
            &json!({"host":"C.test","label":"C","password":"fixture-only"}),
        )
        .unwrap();
    let after = std::fs::read(f.path().join("secure.json")).unwrap();
    assert!(std::str::from_utf8(&after)
        .unwrap()
        .contains(r#"{"id":"b","host":"b","label":"B","private_key":"fixture-key"}"#));
    let r2 = f
        .apply(r.revision(), Change::Delete, &json!({"id":"c-test"}))
        .unwrap();
    let after2 = std::fs::read(f.path().join("secure.json")).unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&after2).unwrap();
    assert_eq!(
        parsed,
        serde_json::from_slice::<serde_json::Value>(RAW).unwrap()
    );
    assert!(std::str::from_utf8(&after2)
        .unwrap()
        .contains(r#""foreign" : {"decimal":1.2300e+4, "escaped":"\u0061"}"#));
    let noop = f
        .apply(
            r2.revision(),
            Change::Update,
            &json!({"id":"a","label":"A"}),
        )
        .unwrap();
    assert_eq!(noop.revision(), r2.revision());
    assert_eq!(std::fs::read(f.path().join("secure.json")).unwrap(), after2);
}

#[test]
fn existing_directory_lock_blocks_transaction_without_touching_data() {
    use std::{fs::File, os::fd::AsRawFd};
    let f = Fixture::new(RAW).unwrap();
    // Existing catalog publisher locking convention: independent directory FD.
    let locked = File::open(f.path()).unwrap();
    assert_eq!(
        unsafe { libc::flock(locked.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    assert_eq!(
        f.apply(
            rev(RAW),
            Change::Update,
            &json!({"id":"a","label":"blocked"})
        )
        .err(),
        Some(Error::Busy)
    );
    assert_eq!(std::fs::read(f.path().join("secure.json")).unwrap(), RAW);
    drop(locked);
    assert!(f
        .apply(
            rev(RAW),
            Change::Update,
            &json!({"id":"a","label":"allowed"})
        )
        .is_ok());
}
