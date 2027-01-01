use super::*;
use serde_json::json;

fn policy(legacy: &str, preferred: Option<&[&str]>) -> GroupPolicy {
    let mut group = json!({
        "id":"work","name":"Work","domains":["example.org"],"country":legacy,"strategy":"leastping"
    });
    if let Some(preferred) = preferred {
        group["preferredCountries"] = json!(preferred);
    }
    group_policy(
        &json!({"sites":{"groups":[group]}}),
        "bez-user-work",
        "auto",
    )
    .unwrap()
}

fn route(code: &str, latency: u32) -> Sample {
    Sample {
        endpoint: code.to_owned(),
        reachable: true,
        latency_ms: Some(latency),
        declared_exit_country: Some(code.to_owned()),
        route_catalog_present: true,
        ..Sample::default()
    }
}

#[test]
fn any_listed_country_beats_a_faster_unlisted_route() {
    let policy = policy("de", Some(&["de", "fi"]));
    for (first, second) in [("de", "fi"), ("fi", "de")] {
        let routes = [route("us", 5), route(first, 20), route(second, 80)];
        assert_eq!(initial_target(&routes, &policy, 0).as_deref(), Some(first));
        assert_eq!(
            proposed_target("us", &routes, &policy, 0).as_deref(),
            Some(first)
        );
        assert_eq!(
            proposed_target(second, &routes, &policy, 0).as_deref(),
            Some(first)
        );
        assert_eq!(proposed_target(first, &routes, &policy, 0), None);
    }
}

#[test]
fn one_country_is_backward_compatible_and_an_empty_list_means_any() {
    let routes = [route("us", 5), route("de", 50)];
    let legacy = policy("de", None);
    let single = policy("de", Some(&["de"]));
    assert_eq!(initial_target(&routes, &legacy, 0).as_deref(), Some("de"));
    assert_eq!(
        initial_target(&routes, &legacy, 0),
        initial_target(&routes, &single, 0)
    );
    assert_eq!(
        proposed_target("de", &routes, &legacy, 0),
        proposed_target("de", &routes, &single, 0)
    );
    let old_wire = serde_json::to_value(&legacy).unwrap();
    assert!(old_wire.get("preferredCountries").is_none());
    assert_eq!(
        serde_json::from_value::<GroupPolicy>(old_wire).unwrap(),
        legacy
    );
    assert_eq!(
        initial_target(&routes, &policy("de", Some(&[])), 0).as_deref(),
        Some("us")
    );
}
