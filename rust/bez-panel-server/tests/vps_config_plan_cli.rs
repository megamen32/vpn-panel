//! Real native executable boundary, synthetic values only.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::process::{Command, Output, Stdio};

const RAW: &str = r#"{"vps_list":[{"id":"one","host":"secret-fixture-host.example","label":"secret-fixture-label","password":"fixture-password","private_key":"fixture-private-key","passphrase":"fixture-passphrase"}],"happ":{"auth_key":"fixture-only-token"},"unknown":{"value":"fixture-protected"}}"#;
fn digest(raw: &str) -> String {
    Sha256::digest(raw.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn input(mode: &str, change: &str, request: Value) -> Value {
    json!({"schemaVersion":1,"ownerMode":mode,"expectedRevision":digest(RAW),
           "change":change,"secureConfigJson":RAW,"request":request})
}
fn call(envelope: &Value, extra: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bez-panel-server"))
        .env_clear()
        .arg("--plan-vps-config")
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("native binary");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(envelope.to_string().as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}
fn report(out: &Output, status: u16, would_change: bool) -> Value {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for marker in [
        "secret-fixture-host",
        "secret-fixture-label",
        "fixture-password",
        "fixture-private-key",
        "fixture-passphrase",
        "fixture-only-token",
        "fixture-protected",
        "fixture-new-password",
        "fixture-new-host",
    ] {
        assert!(
            !stdout.contains(marker) && !stderr.contains(marker),
            "unexpected input in CLI output"
        );
    }
    let value: Value = serde_json::from_slice(&out.stdout).expect("redacted structured report");
    assert_eq!(out.status.success(), status == 200);
    assert_eq!(value["status"], status);
    assert_eq!(value["ok"], status == 200);
    assert_eq!(value["wouldChange"], would_change);
    assert_eq!(value["readOnly"], true);
    assert_eq!(value["ownershipVerified"], false);
    assert!(value.as_object().unwrap().keys().all(|k| [
        "status",
        "ok",
        "wouldChange",
        "readOnly",
        "ownershipVerified",
        "error"
    ]
    .contains(&k.as_str())));
    value
}
#[test]
fn hypothetically_native_plans_change_and_noop_without_disclosure() {
    let out = call(
        &input(
            "hypothetical-native-exclusive",
            "create",
            json!({"host":"fixture-new-host","label":"New","password":"fixture-new-password"}),
        ),
        &[],
    );
    report(&out, 200, true);
    let out = call(
        &input(
            "hypothetical-native-exclusive",
            "update",
            json!({"id":"one"}),
        ),
        &[],
    );
    report(&out, 200, false);
}
#[test]
fn legacy_and_stale_digest_fail_closed() {
    let req = json!({"id":"one","password":"fixture-new-password"});
    let out = call(&input("legacy-or-unknown", "update", req.clone()), &[]);
    report(&out, 409, false);
    let mut stale = input("hypothetical-native-exclusive", "update", req.clone());
    stale["expectedRevision"] = json!("0".repeat(64));
    let out = call(&stale, &[]);
    let v = report(&out, 409, false);
    assert_eq!(v["error"], "Secure config revision changed");
    let out = call(&input("verified-native-exclusive", "update", req), &[]);
    report(&out, 400, false);
}
#[test]
fn typed_rejections_and_malformed_secret_input_are_redacted() {
    let out = call(
        &input(
            "hypothetical-native-exclusive",
            "delete",
            json!({"id":"one"}),
        ),
        &[],
    );
    let v = report(&out, 400, false);
    assert_eq!(v["error"], "Cannot delete the last VPS");
    let mut malformed = input(
        "hypothetical-native-exclusive",
        "update",
        json!({"id":"one"}),
    );
    malformed["secureConfigJson"] = json!("fixture-only-token invalid JSON");
    malformed["expectedRevision"] = json!(digest("fixture-only-token invalid JSON"));
    report(&call(&malformed, &[]), 400, false);
}
