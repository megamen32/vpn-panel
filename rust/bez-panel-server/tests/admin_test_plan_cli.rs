use serde_json::{json, Value};
use std::{
    io::Write,
    process::{Command, Stdio},
};
fn invoke(input: &Value) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bez-panel-server"))
        .arg("--inspect-admin-test-plan")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.to_string().as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}
#[test]
fn candidate_matches_exact_legacy_plan_and_selection_wire() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/admin-test-plan/legacy.json")).unwrap();
    for case in cases {
        let output = invoke(&case["fixture"]);
        assert!(
            output.status.success(),
            "{:?}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result, case["expected"], "fixture {}", case["fixture"]);
    }
}
#[test]
fn malformed_or_oversized_input_fails_without_echo() {
    let output =
        invoke(&json!({"plan":{"httpChecks":"secret-marker","testTargets":[]},"targets":42}));
    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        json!({"invalid":true})
    );
    let output = invoke(&json!({"plan":"x".repeat(1024*1024)}));
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("secret-marker"));
}
