#![cfg(all(target_os = "linux", feature = "subscription-pg-sqlx"))]
use bez_panel_server::{
    probe_runner_fixture::{Error, Fixture},
    probe_runner_owner::{LeaseState, ProbeError, ProbeRequest, ProcessIdentity},
};
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    process::Command,
    sync::Arc,
};

fn request() -> ProbeRequest {
    ProbeRequest::from_query(None, None).unwrap()
}

#[test]
fn actual_fixture_durable_prepare_and_child_completion() {
    let owner = Fixture::new().unwrap();
    assert_eq!(owner.state().unwrap(), LeaseState::Idle);
    let prepared = owner.prepare(1, request()).unwrap();
    assert_eq!(owner.state().unwrap(), prepared);
    assert_eq!(
        owner.prepare(2, request()),
        Err(Error::Decision(ProbeError::ReconcileRequired))
    );
    let mut child = Command::new("/bin/sleep").arg("1").spawn().unwrap();
    let pid = child.id();
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let identity = ProcessIdentity::from_proc_stat(pid, &stat, boot.trim()).unwrap();
    let running = owner.record_spawn(1, identity.clone()).unwrap();
    assert_eq!(owner.state().unwrap(), running);
    assert_eq!(
        owner.prepare(2, request()),
        Err(Error::Decision(ProbeError::AlreadyRunning))
    );
    let code = child.wait().unwrap().code().unwrap();
    let completed = owner.record_exit(1, &identity, code).unwrap();
    assert_eq!(owner.state().unwrap(), completed);
    assert_eq!(
        owner.prepare(1, request()),
        Err(Error::Decision(ProbeError::StaleReceipt))
    );
    assert!(owner.prepare(2, request()).is_ok());
}

#[test]
fn missing_corrupt_and_unowned_pending_fail_closed() {
    let owner = Fixture::new().unwrap();
    let state = owner.path().join("probe.lease");
    let pending = owner.path().join(".probe.lease.pending");
    fs::write(&pending, "unknown interrupted bytes").unwrap();
    fs::set_permissions(&pending, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(owner.state().is_err());
    assert!(owner.prepare(1, request()).is_err());
    assert_eq!(
        fs::read_to_string(&pending).unwrap(),
        "unknown interrupted bytes"
    );
    fs::remove_file(&pending).unwrap();
    fs::write(&state, "invalid").unwrap();
    assert!(owner.state().is_err());
    assert!(owner.prepare(1, request()).is_err());
    assert_eq!(fs::read_to_string(&state).unwrap(), "invalid");
    fs::remove_file(&state).unwrap();
    assert!(owner.prepare(1, request()).is_err());
    assert!(!state.exists());
}

#[test]
fn concurrent_prepare_only_one_reserves_the_lease() {
    let owner = Arc::new(Fixture::new().unwrap());
    let a = owner.clone();
    let b = owner.clone();
    let first = std::thread::spawn(move || a.prepare(1, request()));
    let second = std::thread::spawn(move || b.prepare(2, request()));
    let (a, b) = (first.join().unwrap(), second.join().unwrap());
    assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
    assert!(matches!(
        owner.state().unwrap(),
        LeaseState::Prepared { .. }
    ));
}

#[test]
fn symlink_or_hardlink_cannot_be_ledger() {
    let owner = Fixture::new().unwrap();
    let state = owner.path().join("probe.lease");
    let other = owner.path().join("other");
    fs::rename(&state, &other).unwrap();
    symlink(&other, &state).unwrap();
    assert!(owner.prepare(1, request()).is_err());
    assert_eq!(fs::read_to_string(&other).unwrap(), "1|idle");
    fs::remove_file(&state).unwrap();
    fs::hard_link(&other, &state).unwrap();
    assert!(owner.state().is_err());
    assert!(owner.prepare(1, request()).is_err());
    assert_eq!(fs::read_to_string(&other).unwrap(), "1|idle");
}
