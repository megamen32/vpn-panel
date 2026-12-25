use bez_panel_server::vpn_test_ingest_write_plan::{prepare, InvalidWrite, SummaryPlan};
use serde_json::{json, Value};
use std::path::Path;

fn event() -> Value {
    json!({"schemaVersion":1,"eventId":"fixture-1","runId":"fixture / ñ","sequence":1,
    "timestamp":"2026-01-01T10:00:00Z","type":"run_finished","profile":"quick",
    "target":{"id":"fixture","networkClass":"lan","client":"xray","accessMethod":"http-proxy","wireMethod":"wire-internal","hostRole":"mac"},
    "payload":{"engine":"fixture","summary":{"total":2,"eligible":2,"errors":0},"artifactPath":"bench-results/test.json"}})
}
#[test]
fn accepts_owned_target_and_indexable_artifact_without_reading_files() {
    let v = event();
    let plan = prepare(&v, Path::new("/fixture")).unwrap();
    assert_eq!(plan.sequence, 1);
    assert_eq!(plan.payload["target"], v["target"]);
    assert_eq!(
        plan.artifact_url.as_deref(),
        Some("/api/admin/vpn-tests/runs/fixture%20%2F%20%C3%B1/artifact")
    );
    assert_eq!(
        plan.summary,
        SummaryPlan::Supplied(v["payload"]["summary"].clone())
    );
    assert_eq!(plan.engine.as_deref(), Some("fixture"));
}
#[test]
fn rejects_conflicting_payload_identity_and_unrepresentable_storage_sequence() {
    let mut v = event();
    v["payload"]["target"] = json!({"id":"not-validated"});
    assert_eq!(
        prepare(&v, Path::new("/fixture")).unwrap_err(),
        InvalidWrite::TargetOverride
    );
    v = event();
    v["sequence"] = json!(2147483648u64);
    assert_eq!(
        prepare(&v, Path::new("/fixture")).unwrap_err(),
        InvalidWrite::SequenceRange
    );
}
#[test]
fn derives_summary_only_for_finished_event_and_rejects_artifact_escape() {
    let mut v = event();
    v["payload"] = json!({"artifactPath":"bench-results/../private/config.json"});
    let plan = prepare(&v, Path::new("/fixture")).unwrap();
    assert_eq!(plan.summary, SummaryPlan::Aggregate);
    assert_eq!(plan.artifact_url, None);
    v["type"] = json!("stage_finished");
    assert_eq!(
        prepare(&v, Path::new("/fixture")).unwrap().summary,
        SummaryPlan::None
    );
    v["payload"]["artifactUrl"] = json!("https://example.invalid/unsafe");
    assert_eq!(
        prepare(&v, Path::new("/fixture")).unwrap_err(),
        InvalidWrite::ArtifactUrl
    );
}
