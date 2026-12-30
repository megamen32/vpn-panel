//! The exit of a gateway group: the shared gain and the guard by country.
use bez_domain::infrastructure::{plan, InfrastructurePlanRequest};
use serde_json::{json, Value};

const MINUTE: u64 = 60_000;

/// Each lane is (name, answer time or `None` for a failure, seen country).
type Lane = (&'static str, Option<u32>, Option<&'static str>);

fn request(current: &str, now: u64, lanes: &[Lane], policy: Value) -> Value {
    let rows = lanes.iter().map(|(id, ms, country)| {
        json!({"id":id,"ok":ms.is_some(),"checked_at_ms":now,"latency_ms":ms,"country":country})
    });
    json!({"family":"regional","schema_version":1,"now_ms":now,"context":"claude",
        "current":current,"candidates":rows.collect::<Vec<_>>(),"policy":policy})
}
fn run(mut request: Value, before: Option<&Value>) -> Value {
    if let Some(before) = before {
        request["state"] = before["state"].clone();
    }
    let request: InfrastructurePlanRequest = serde_json::from_value(request).unwrap();
    serde_json::to_value(plan(&request).unwrap()).unwrap()
}
/// The targets of consecutive rounds, one minute apart, with the readback of
/// every move.
fn rounds(start: &str, policy: Value, rounds: &[&[Lane]]) -> Vec<Value> {
    let mut current = start.to_owned();
    let mut before = None;
    let mut targets = Vec::new();
    for (index, lanes) in rounds.iter().enumerate() {
        let now = MINUTE * (index as u64 + 1);
        let next = run(
            request(&current, now, lanes, policy.clone()),
            before.as_ref(),
        );
        if let Some(target) = next["target"].as_str() {
            current = target.to_owned();
        }
        targets.push(next["target"].clone());
        before = Some(next);
    }
    targets
}
fn guard() -> Value {
    json!({"guard":{"deny_countries":["RU"],"blocked":"blocked"}})
}

#[test]
fn a_kept_address_leaves_after_two_rounds_three_times_better() {
    let slow: &[Lane] = &[("de", Some(600), None), ("fi", Some(200), None)];
    assert_eq!(
        rounds("de", json!({}), &[slow, slow]),
        [json!(null), json!("fi")]
    );
    let bearable: &[Lane] = &[("de", Some(590), None), ("fi", Some(200), None)];
    let stays = [json!(null), json!(null), json!(null)];
    assert_eq!(
        rounds("de", json!({}), &[bearable, bearable, bearable]),
        stays
    );
}
#[test]
fn a_normal_round_between_two_slow_ones_starts_the_count_again() {
    let slow: &[Lane] = &[("de", Some(600), None), ("fi", Some(200), None)];
    let normal: &[Lane] = &[("de", Some(210), None), ("fi", Some(200), None)];
    let targets = rounds("de", json!({}), &[slow, normal, slow]);
    assert!(targets.iter().all(Value::is_null));
}
#[test]
fn another_winner_starts_the_count_again() {
    let first: &[Lane] = &[
        ("de", Some(900), None),
        ("fi", Some(200), None),
        ("us", Some(250), None),
    ];
    let second: &[Lane] = &[
        ("de", Some(900), None),
        ("fi", Some(250), None),
        ("us", Some(200), None),
    ];
    let targets = rounds("de", json!({}), &[first, second, first, first]);
    assert_eq!(
        targets,
        [json!(null), json!(null), json!(null), json!("fi")]
    );
}
#[test]
fn an_own_gain_replaces_the_implied_one() {
    let lanes: &[Lane] = &[("de", Some(310), None), ("fi", Some(200), None)];
    let policy = json!({"switch_gain_percent":50});
    assert_eq!(
        rounds("de", policy, &[lanes, lanes]),
        [json!(null), json!("fi")]
    );
}
#[test]
fn a_denied_country_is_left_at_once_even_when_it_is_fastest() {
    let lanes: &[Lane] = &[("de", Some(50), Some("RU")), ("fi", Some(900), Some("FI"))];
    assert_eq!(rounds("de", guard(), &[lanes]), [json!("fi")]);
}
#[test]
fn a_guarded_group_never_moves_to_a_denied_or_unknown_exit() {
    for country in [None, Some("RU"), Some("ru"), Some("")] {
        let lanes: &[Lane] = &[("de", None, Some("DE")), ("fi", Some(50), country)];
        let result = run(request("de", MINUTE, lanes, guard()), None);
        assert_ne!(result["target"], "fi", "{country:?}");
    }
}
#[test]
fn without_an_admitted_exit_the_traffic_is_blocked_and_comes_back() {
    let refused: &[Lane] = &[("de", Some(50), Some("RU")), ("fi", Some(60), None)];
    let good: &[Lane] = &[("de", Some(50), Some("RU")), ("fi", Some(60), Some("FI"))];
    let targets = rounds("de", guard(), &[refused, refused, good]);
    assert_eq!(targets, [json!("blocked"), json!(null), json!("fi")]);
}
#[test]
fn a_seen_country_serves_through_a_short_gap_only() {
    let seen: &[Lane] = &[("de", Some(50), Some("DE"))];
    let silent: &[Lane] = &[("de", Some(50), None)];
    let targets = rounds("de", guard(), &[seen, silent, silent, silent, silent]);
    let null = json!(null);
    assert_eq!(
        targets,
        [
            null.clone(),
            null.clone(),
            null.clone(),
            null,
            json!("blocked")
        ]
    );
}
#[test]
fn an_outage_of_admitted_exits_keeps_the_choice() {
    let good: &[Lane] = &[("de", Some(50), Some("DE")), ("fi", Some(60), Some("FI"))];
    let down: &[Lane] = &[("de", None, None), ("fi", None, None)];
    assert_eq!(
        rounds("de", guard(), &[good, down]),
        [json!(null), json!(null)]
    );
}
#[test]
fn a_guard_that_cannot_work_is_refused() {
    let lanes: &[Lane] = &[("de", Some(50), Some("DE"))];
    for broken in [
        json!({"guard":{"deny_countries":[],"blocked":"blocked"}}),
        json!({"guard":{"deny_countries":["Russia"],"blocked":"blocked"}}),
        json!({"guard":{"deny_countries":["RU"],"blocked":""}}),
        json!({"guard":{"deny_countries":["RU"],"blocked":"de"}}),
        json!({"switch_gain_percent":1001}),
    ] {
        let request = request("de", MINUTE, lanes, broken.clone());
        let request: InfrastructurePlanRequest = serde_json::from_value(request).unwrap();
        assert!(plan(&request).is_err(), "{broken}");
    }
}
#[test]
fn a_reserve_serves_only_while_no_preferred_exit_can() {
    let tiers = |us: Option<u32>, now: u64, current: &str, before: Option<&Value>| {
        let lanes = [("us", us, None), ("relay", Some(20), None)];
        let mut request = request(current, now, &lanes, json!({}));
        request["candidates"][1]["tier"] = json!(1);
        run(request, before)
    };
    let kept = tiers(Some(900), MINUTE, "us", None);
    assert_eq!(kept["target"], Value::Null);
    let kept = tiers(Some(900), 2 * MINUTE, "us", Some(&kept));
    assert_eq!(kept["target"], Value::Null);
    let down = tiers(None, 3 * MINUTE, "us", Some(&kept));
    assert_eq!(down["target"], "relay");
    let back = tiers(Some(900), 4 * MINUTE, "relay", Some(&down));
    assert_eq!(back["target"], "us");
}
