use bez_panel_server::vpn_test_contract::{finish_status, parse_event, EventStatus};
use serde_json::{json, Value};
#[test]
fn exact_node_event_recognition_and_projection() {
    let cases: Vec<Value> = include_str!("fixtures/vpn-test-ingest/legacy.ndjson")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    for case in cases {
        let actual = parse_event(&case["input"]);
        if case["expected"].get("invalid").is_some() {
            assert!(actual.is_err(), "{}", case["name"]);
        } else {
            assert_eq!(
                actual.unwrap(),
                case["expected"]["value"],
                "{}",
                case["name"]
            );
        }
    }
}
#[test]
fn finished_status_matches_legacy_precedence() {
    for (summary, expected) in [
        (
            json!({"total":3,"eligible":3,"errors":0}),
            EventStatus::Passed,
        ),
        (json!({"total":3,"eligible":2}), EventStatus::Degraded),
        (
            json!({"total":3,"eligible":3,"errors":1}),
            EventStatus::Error,
        ),
        (json!({"total":0,"eligible":0}), EventStatus::Failed),
        (
            json!({"total":"2","eligible":"2","errors":"0"}),
            EventStatus::Passed,
        ),
        (json!({"total":2,"eligible":true}), EventStatus::Degraded),
    ] {
        assert_eq!(finish_status(&summary), expected);
    }
}
