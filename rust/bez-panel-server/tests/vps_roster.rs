use bez_panel_server::vps_roster::{project_vps_roster, VpsRosterObservation};
use serde_json::{json, Value};
#[test]
fn actual_node_roster_migration_selection_and_redaction() {
    let rows: Vec<Value> =
        serde_json::from_str(include_str!("vps_roster_node_fixture.json")).unwrap();
    for case in rows {
        let result = project_vps_roster(&case["input"]);
        if !case["nativeAllowed"].as_bool().unwrap() {
            assert!(result.is_err(), "{}", case["name"]);
            continue;
        }
        let roster = result.unwrap();
        assert_eq!(roster.to_json(), case["expected"], "{}", case["name"]);
        for selection in case["selection"].as_array().unwrap() {
            let selected = roster.select(selection["query"].as_str());
            assert_eq!(
                json!(selected.row.is_some()),
                selection["expected"]["known"]
            );
            assert_eq!(json!(selected.active_id), selection["expected"]["active"])
        }
        let observed =
            VpsRosterObservation::from_source(&case["input"], case["sha256"].as_str().unwrap())
                .unwrap();
        let projected = observed.to_json();
        assert_eq!(projected["rows"], case["expected"]);
        assert_eq!(projected["secureSha256"], case["sha256"]);
        assert!(!projected
            .to_string()
            .contains("FIXTURE_ONLY_SECRET_NOT_IN_ROSTER"));
        assert_eq!(
            VpsRosterObservation::from_generation(&projected)
                .unwrap()
                .to_json(),
            projected
        );
    }
}
#[test]
fn generation_admission_rejects_secret_unknown_malformed_duplicate_and_missing_digest() {
    let raw =
        json!({"vps_list":[{"id":"a","host":"a.invalid","label":"A","password":"fixture-secret"}]});
    let good = VpsRosterObservation::from_source(&raw, &"ab".repeat(32))
        .unwrap()
        .to_json();
    assert!(VpsRosterObservation::from_source(&raw, "bad").is_err());
    for key in ["password", "private_key", "passphrase", "token", "unknown"] {
        let mut bad = good.clone();
        bad["rows"][0][key] = json!("fixture-secret");
        assert!(VpsRosterObservation::from_generation(&bad).is_err());
    }
    let mut duplicate = good.clone();
    duplicate["rows"]
        .as_array_mut()
        .unwrap()
        .push(good["rows"][0].clone());
    assert!(VpsRosterObservation::from_generation(&duplicate).is_err());
    let mut string_port = good.clone();
    string_port["rows"][0]["port"] = json!("22");
    assert!(VpsRosterObservation::from_generation(&string_port).is_err());
    let mut bad_digest = good.clone();
    bad_digest["secureSha256"] = json!("AB".repeat(32));
    assert!(VpsRosterObservation::from_generation(&bad_digest).is_err());
}
