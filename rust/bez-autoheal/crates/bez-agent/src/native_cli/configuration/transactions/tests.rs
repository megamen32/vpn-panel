use super::*;

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn fixture() -> Fixture {
    let root = std::env::temp_dir().join(format!(
        "bez-heal-transaction-{}-{}",
        std::process::id(),
        secure_token().unwrap()
    ));
    fs::create_dir(&root).unwrap();
    atomic_write(&root.join("config.json"), b"original config").unwrap();
    atomic_write(
        &root.join("heal-rules.json"),
        br#"{"enabled":true,"rules":[]}"#,
    )
    .unwrap();
    Fixture(root)
}
fn begin(root: &Path) -> HealTransaction {
    HealTransaction::publish(SavedFiles::capture(root, &HEAL_FILES, false).unwrap()).unwrap()
}
#[test]
fn browser_recovery_real_snapshot_stop_rollback_never_restarts_networking() {
    let state = fixture();
    let mut transaction = begin(&state.0);
    transaction
        .write_file("config.json", b"tentative config")
        .unwrap();
    transaction
        .write_file(
            "heal-rules.json",
            br#"{"enabled":true,"rules":[{"proxySuccesses":0}]}"#,
        )
        .unwrap();
    transaction
        .restore_with(true, |_| panic!("STOP must never reconcile/restart"))
        .unwrap();
    assert_eq!(
        fs::read(state.0.join("config.json")).unwrap(),
        b"original config"
    );
    assert_eq!(
        fs::read(state.0.join("heal-rules.json")).unwrap(),
        br#"{"enabled":true,"rules":[]}"#
    );
    assert!(heal_transaction_pending(&state.0));
    let recovered = HealTransaction::load(&state.0).unwrap().unwrap();
    let mut calls = 0;
    recovered
        .restore_with(false, |_| {
            calls += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(calls, 1);
    assert!(!heal_transaction_pending(&state.0));
}
#[test]
fn browser_recovery_interrupted_transaction_recovers_only_recorded_bytes() {
    let state = fixture();
    let mut transaction = begin(&state.0);
    transaction
        .write_file("config.json", b"tentative config")
        .unwrap();
    transaction
        .write_file("heal-rules.json", b"tentative receipt")
        .unwrap();
    transaction
        .write_file("heal-rules.json", b"verified receipt before commit")
        .unwrap();
    drop(transaction); // Simulate termination before the journal commit.
    let recovered = HealTransaction::load(&state.0).unwrap().unwrap();
    recovered.restore_with(false, |_| Ok(())).unwrap();
    assert_eq!(
        fs::read(state.0.join("config.json")).unwrap(),
        b"original config"
    );
    assert!(!heal_transaction_pending(&state.0));
}
#[test]
fn browser_recovery_journal_preserves_newer_divergent_state_atomically() {
    let state = fixture();
    let mut transaction = begin(&state.0);
    transaction
        .write_file("config.json", b"tentative config")
        .unwrap();
    transaction
        .write_file("heal-rules.json", b"tentative receipt")
        .unwrap();
    atomic_write(&state.0.join("config.json"), b"newer user config").unwrap();
    let error = transaction
        .restore_with(false, |_| panic!("divergence must not reconcile"))
        .unwrap_err();
    assert!(error.to_string().contains("newer state preserved"));
    assert_eq!(
        fs::read(state.0.join("config.json")).unwrap(),
        b"newer user config"
    );
    assert_eq!(
        fs::read(state.0.join("heal-rules.json")).unwrap(),
        b"tentative receipt"
    );
    assert!(heal_transaction_pending(&state.0));
}
#[test]
fn browser_recovery_journal_rejects_restore_paths_outside_fixed_root() {
    let state = fixture();
    let transaction = begin(&state.0);
    let mut value = serde_json::to_value(&transaction.journal).unwrap();
    value["backup"] = json!("../elsewhere");
    atomic_write(
        &state.0.join(HEAL_TRANSACTION),
        &serde_json::to_vec(&value).unwrap(),
    )
    .unwrap();
    assert!(HealTransaction::load(&state.0).is_err());
}
#[test]
fn browser_recovery_cleanup_adapter_restores_without_platform_network_calls() {
    let state = fixture();
    let mut transaction = begin(&state.0);
    transaction
        .write_file("config.json", b"tentative config")
        .unwrap();
    drop(transaction);
    recover_heal_transaction(&state.0, false).unwrap();
    assert_eq!(
        fs::read(state.0.join("config.json")).unwrap(),
        b"original config"
    );
    assert!(heal_transaction_pending(&state.0));
}
#[test]
fn browser_recovery_failed_journal_retirement_keeps_snapshot_for_rollback() {
    let state = fixture();
    let mut transaction = begin(&state.0);
    transaction
        .write_file("config.json", b"tentative config")
        .unwrap();
    let error = transaction
        .commit_with(|_| Err("retirement failed".into()))
        .unwrap_err();
    assert!(error.to_string().contains("retirement failed"));
    assert!(heal_transaction_pending(&state.0));
    transaction.restore_with(false, |_| Ok(())).unwrap();
    assert_eq!(
        fs::read(state.0.join("config.json")).unwrap(),
        b"original config"
    );
    assert!(!heal_transaction_pending(&state.0));
}
