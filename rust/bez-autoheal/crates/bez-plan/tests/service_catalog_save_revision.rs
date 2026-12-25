use serde_json::{json, Value};
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn invoke(input: Value) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bez-plan"))
        .args(["service-catalog-save-revision", "--json"])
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

const NOW: &str = "2026-07-20T13:02:50.000Z";

fn request(current: Value, expected: &str, bootstrap: bool) -> Value {
    json!({
        "currentRevision": current,
        "expectedRevision": expected,
        "allowMissingExpectedRevision": bootstrap,
        "now": NOW,
    })
}

#[test]
fn revision_plan_cli_retains_cas_and_monotonicity() {
    for (input, expected) in [
        (
            request(Value::Null, NOW, true),
            json!({"status":"ready","updatedAt":NOW}),
        ),
        (
            request(Value::Null, NOW, false),
            json!({"status":"conflict","currentRevision":null}),
        ),
        (
            request(json!(NOW), NOW, true),
            json!({"status":"conflict","currentRevision":NOW}),
        ),
        (
            request(json!(NOW), "stale", false),
            json!({"status":"conflict","currentRevision":NOW}),
        ),
        (
            request(json!(NOW), NOW, false),
            json!({"status":"ready","updatedAt":"2026-07-20T13:02:50.001Z"}),
        ),
        (
            request(
                json!("2026-12-31T23:59:59.999Z"),
                "2026-12-31T23:59:59.999Z",
                false,
            ),
            json!({"status":"ready","updatedAt":"2027-01-01T00:00:00.000Z"}),
        ),
    ] {
        let result = invoke(input);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&result.stdout).unwrap(),
            expected
        );
    }
}

#[test]
fn revision_plan_cli_rejects_missing_or_ambiguous_observation() {
    let mut missing = request(Value::Null, NOW, true);
    missing.as_object_mut().unwrap().remove("currentRevision");
    for input in [
        missing,
        request(json!("2026-02-29"), "2026-02-29", false),
        request(
            json!("9999-12-31T23:59:59.999Z"),
            "9999-12-31T23:59:59.999Z",
            false,
        ),
    ] {
        let result = invoke(input);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
    }
}
