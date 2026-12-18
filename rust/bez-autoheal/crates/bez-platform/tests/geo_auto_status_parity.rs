use bez_platform::ui::geo_auto_status::{parse_geo_auto_status, project_geo_auto_status, GroupId};
use serde_json::{json, Value};

const FIXTURE: &str = include_str!("../../../../../tests/fixtures/geo-auto-parity.json");

fn overlay(target: &mut Value, replacement: &Value, removed: &Value) {
    let output = target.as_object_mut().unwrap();
    if let Some(fields) = replacement.as_object() {
        output.extend(fields.clone());
    }
    for key in removed
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        output.remove(key);
    }
}

fn base(fixture: &Value) -> Value {
    let empty = json!({"ready":false,"selected":null,"candidates":[]});
    json!({"schemaVersion":1,"mode":"geo-auto","stale":false,
        "updatedAt":fixture["now"].as_f64().unwrap() - 60.0,
        "groups":{"US":{"ready":true,"selected":fixture["candidate"]["id"],"candidates":[fixture["candidate"]]},
            "DE":empty,"FI":empty,"WORLD":empty}})
}

#[test]
fn shared_wire_fixture_matches_the_typescript_contract() {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    let now = fixture["now"].as_f64().unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let mut payload = base(&fixture);
        overlay(
            &mut payload["groups"]["US"]["candidates"][0],
            &case["candidate"],
            &case["removeCandidate"],
        );
        if case["duplicate"] == true {
            let item = payload["groups"]["US"]["candidates"][0].clone();
            payload["groups"]["US"]["candidates"]
                .as_array_mut()
                .unwrap()
                .push(item);
        }
        overlay(&mut payload["groups"]["US"], &case["group"], &Value::Null);
        overlay(&mut payload, &case["top"], &case["removeTop"]);
        let parsed = parse_geo_auto_status(&payload, now);
        let name = case["name"].as_str().unwrap();
        if case["invalid"] == true {
            assert!(parsed.is_none(), "accepted invalid case: {name}");
            continue;
        }
        let status = parsed.unwrap_or_else(|| panic!("rejected valid case: {name}"));
        let view = project_geo_auto_status(&status, now);
        assert_eq!(json!(status.freshness), case["freshness"], "{name}");
        assert_eq!(
            json!(view.groups[0].selected.is_some()),
            case["selected"],
            "{name}"
        );
        assert_eq!(json!(view.groups[0].ready), case["ready"], "{name}");
        assert!(!serde_json::to_string(&status)
            .unwrap()
            .contains("test-internal-id"));
    }
}

#[test]
fn shared_projection_ranks_only_three_and_keeps_stable_ties_and_private_ids() {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    let now = fixture["now"].as_f64().unwrap();
    let mut payload = base(&fixture);
    payload["groups"]["US"] =
        json!({"ready":false,"selected":null,"candidates":fixture["ordering"]["candidates"]});
    let status = parse_geo_auto_status(&payload, now).expect("valid ranking case");
    let display = project_geo_auto_status(&status, now);
    assert_eq!(display.groups.map(|group| group.id), GroupId::ALL);
    let view = project_geo_auto_status(&status, now);
    let row = &view.groups[0];
    assert_eq!(row.counts.vps, 3);
    assert_eq!(row.counts.proxy5, 2);
    assert_eq!(row.counts.eligible, 4);
    assert_eq!(
        json!(row
            .highlighted
            .iter()
            .map(|candidate| candidate.candidate.country.as_deref())
            .collect::<Vec<_>>()),
        fixture["ordering"]["projectedCountries"]
    );
    assert!(row.highlighted[0].last_success_in_future);
    assert!(!row.highlighted[1].last_success_in_future);
    assert!(!serde_json::to_string(&view).unwrap().contains("test-fast"));
}
