#![cfg(feature = "subscription-pg-sqlx")]

#[test]
fn missing_policy_never_exports_a_default_revision() {
    let dir = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_bez-panel-server"))
        .args(["export-smart-dns-policy", "--file"])
        .arg(dir.path().join("missing.json"))
        .arg("--revision")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("NotFound"));
}
