use bez_panel_server::endpoint_health_ingest::plan_health;
use serde_json::{json, Value};
#[test]
fn actual_node_fixture_and_atomic_integer_admission() {
    let f: Value = serde_json::from_str(include_str!("endpoint_health_node_fixture.json")).unwrap();
    let p = plan_health(&f["good"]["body"]).unwrap();
    assert_eq!(json!(p.received), f["good"]["result"]["updated"]);
    let traces = f["good"]["trace"].as_array().unwrap();
    assert_eq!(p.rows.len(), traces.len());
    for (row, trace) in p.rows.iter().zip(traces) {
        let args = &trace["args"];
        assert_eq!(json!(row.endpoint), args[0]);
        assert_eq!(json!(row.latency), args[1]);
        assert_eq!(json!(row.speed), args[2]);
        assert_eq!(json!(row.exit_ip), args[3]);
        assert_eq!(json!(row.pass), args[4]);
        assert_eq!(json!(row.fail), args[5]);
        assert_eq!(
            row.sites,
            serde_json::from_str::<Value>(args[6].as_str().unwrap()).unwrap()
        );
    }
    for case in f["invalid"].as_array().unwrap() {
        assert!(plan_health(&case["body"]).is_err())
    }
    let empty = plan_health(&f["empty"]["body"]).unwrap();
    assert_eq!(empty.received, 0);
    assert!(empty.rows.is_empty());
    assert!(plan_health(&f["noninteger"]["body"]).is_err());
    let skipped = plan_health(
        &json!({"results":[{"endpoint":"skip","error":"unavailable","latency_ms":1.5}]}),
    )
    .unwrap();
    assert_eq!(skipped.received, 1);
    assert!(skipped.rows.is_empty());
    assert!(plan_health(&json!({"results":[{"endpoint":"x","pass":2147483648i64}]})).is_err());
}
