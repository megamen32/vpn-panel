use bez_domain::codex::{plan, CodexPlanRequest};
use serde_json::{json, Value};

fn run(input: Value) -> Value {
    let request: CodexPlanRequest = serde_json::from_value(input).unwrap();
    serde_json::to_value(plan(&request).unwrap()).unwrap()
}
fn request(now: u64) -> Value {
    json!({"family":"codex_route","schema_version":1,"operation":"schedule","now_ms":now,
        "round_id":format!("r-{now}"),"generation":"runtime:one","snapshot_valid":true,
        "current":"openai-us-route","parent_current":"cf","refresh":false,
        "candidates":[{"id":"cf","port":19087},{"id":"backup","port":19088}],
        "light":{"available":true,"selection_verified":true,"chosen":"cf","lanes":{
            "cf":{"country":"US","ewma_ms":50,"ok_streak":3},
            "backup":{"country":"DE","ewma_ms":100,"ok_streak":3}}}})
}
fn sample(probe: &Value, at: u64, result: &str) -> Value {
    let (http, bytes, exit) = match result {
        "pass" => (401, 650000, 0),
        "stall" => (0, 212835, 28),
        _ => (429, 650000, 0),
    };
    json!({"id":probe["id"],"sample_id":probe["sample_id"],"checked_at_ms":at,
        "http":http,"bytes":bytes,"exit_code":exit})
}
fn observed(mut input: Value, previous: &Value, now: u64, results: &[&str]) -> Value {
    input["operation"] = json!("observe");
    input["now_ms"] = json!(now);
    input["state"] = previous["state"].clone();
    input["samples"] = json!(previous["probes"]
        .as_array()
        .unwrap()
        .iter()
        .zip(results)
        .map(|(p, r)| sample(p, now, r))
        .collect::<Vec<_>>());
    input
}
fn completed(now: u64, results: &[&str]) -> Value {
    let initial = run(request(now));
    run(observed(request(now), &initial, now + 1, results))
}

#[test]
fn schedule_is_bounded_and_reserves_cadence_before_io() {
    let result = run(request(1_000));
    assert_eq!(result["action"], "probe");
    assert_eq!(result["probes"].as_array().unwrap().len(), 2);
    assert_eq!(result["state"]["lanes"]["cf"]["last_attempt_ms"], 1_000);
    let mut again = request(1_001);
    again["state"] = result["state"].clone();
    assert_eq!(run(again)["action"], "hold");
}
#[test]
fn pass_pins_parent_only_after_heavy_probe_and_keeps_actual_state() {
    let result = completed(1_000, &["pass", "pass"]);
    assert_eq!(result["action"], "select");
    assert_eq!(result["selected"], "cf");
    assert_eq!(result["state"]["selected"], "openai-us-route");
}
#[test]
fn comparative_second_check_is_once_and_same_millisecond_is_distinct() {
    let first = completed(1_000, &["stall", "pass"]);
    assert_eq!(first["action"], "probe");
    assert_eq!(first["probes"].as_array().unwrap().len(), 1);
    assert_eq!(first["probes"][0]["kind"], "confirm");
    let confirmed = run(observed(request(1_000), &first, 1_001, &["stall"]));
    assert_eq!(confirmed["state"]["lanes"]["cf"]["failures"], 2);
    assert_eq!(confirmed["state"]["lanes"]["cf"]["quarantined"], true);
    assert_eq!(confirmed["selected"], "backup");
    assert_eq!(confirmed["action"], "select");
}
#[test]
fn duplicate_reserved_sample_cannot_confirm_failure() {
    let scheduled = run(request(1_000));
    let first_input = observed(request(1_000), &scheduled, 1_001, &["stall", "pass"]);
    let first = run(first_input.clone());
    let mut repeated = first_input;
    repeated["state"] = first["state"].clone();
    let repeat = run(repeated);
    assert_eq!(repeat["state"]["lanes"]["cf"]["failures"], 1);
    assert_eq!(repeat["action"], "hold");
}
#[test]
fn one_recovery_pass_does_not_clear_quarantine_two_do() {
    let first = completed(1_000, &["stall", "pass"]);
    let quarantined = run(observed(request(1_000), &first, 1_001, &["stall"]));
    let mut recovery_request = request(301_002);
    recovery_request["current"] = json!("backup");
    recovery_request["state"] = quarantined["state"].clone();
    let scheduled = run(recovery_request.clone());
    let one = run(observed(
        recovery_request.clone(),
        &scheduled,
        301_003,
        &["pass", "pass"],
    ));
    assert_eq!(one["selected"], "backup");
    assert_eq!(one["state"]["lanes"]["cf"]["quarantined"], true);
    recovery_request["now_ms"] = json!(331_004);
    recovery_request["round_id"] = json!("recovery-two");
    recovery_request["state"] = one["state"].clone();
    let scheduled = run(recovery_request.clone());
    assert_eq!(scheduled["probes"].as_array().unwrap().len(), 1);
    let two = run(observed(recovery_request, &scheduled, 331_005, &["pass"]));
    assert_eq!(two["selected"], "cf");
    assert_eq!(two["state"]["lanes"]["cf"]["quarantined"], false);
}
#[test]
fn newly_selected_parent_does_not_displace_qualified_override_before_upload_pass() {
    let good = completed(1_000, &["pass", "pass"]);
    let mut request = request(31_002);
    request["current"] = json!("cf");
    request["parent_current"] = json!("backup");
    request["light"]["chosen"] = json!("backup");
    request["state"] = good["state"].clone();
    request["state"]["lanes"]["backup"]["result"] = json!("inconclusive");
    request["state"]["lanes"]["backup"]["last_pass"] = json!(0);
    request["state"]["lanes"]["backup"]["last_pass_ms"] = Value::Null;
    let scheduled = run(request.clone());
    let result = run(observed(
        request,
        &scheduled,
        31_003,
        &["inconclusive", "pass"],
    ));
    assert_eq!(result["selected"], "cf");
    assert_eq!(result["action"], "hold");
}
#[test]
fn ordinary_and_refresh_cadences_are_five_minutes_and_thirty_seconds() {
    let done = completed(1_000, &["pass", "pass"]);
    let mut next = request(31_002);
    next["state"] = done["state"].clone();
    assert_ne!(run(next.clone())["action"], "probe");
    next["refresh"] = json!(true);
    assert_eq!(run(next)["action"], "probe");
}
#[test]
fn provider_errors_never_quarantine_or_trigger_comparative_confirmation() {
    let result = completed(1_000, &["inconclusive", "inconclusive"]);
    assert_eq!(result["selected"], "openai-us-route");
    assert_eq!(result["action"], "hold");
    assert_eq!(result["state"]["lanes"]["cf"]["quarantined"], false);
    assert_eq!(result["state"]["lanes"]["cf"]["failures"], 0);
}
#[test]
fn stale_topology_delegates_but_explicit_preserve_leaf_holds_same_generation() {
    let good = completed(1_000, &["pass", "pass"]);
    let mut next = request(2_000);
    next["current"] = json!("cf");
    next["state"] = good["state"].clone();
    next["snapshot_valid"] = json!(false);
    assert_eq!(run(next.clone())["action"], "delegate");
    next["snapshot_valid"] = json!(true);
    next["light"]["selection_verified"] = json!(false);
    next["light"]["preserve_leaf"] = json!({"cf":true});
    assert_eq!(run(next.clone())["action"], "hold");
    next["generation"] = json!("runtime:two");
    assert_eq!(run(next)["action"], "delegate");
}
#[test]
fn changed_private_probe_port_discards_old_transport_qualification() {
    let good = completed(1_000, &["pass", "pass"]);
    let mut next = request(2_000);
    next["current"] = json!("cf");
    next["state"] = good["state"].clone();
    next["candidates"][0]["port"] = json!(19089);
    let scheduled = run(next);
    assert_eq!(scheduled["action"], "probe");
    assert_eq!(scheduled["state"]["lanes"]["cf"]["last_pass"], 0);
    assert_eq!(scheduled["state"]["lanes"]["cf"]["port"], 19089);
}
#[test]
fn unreserved_or_future_samples_are_rejected() {
    let scheduled = run(request(1_000));
    let mut input = observed(request(1_000), &scheduled, 1_001, &["pass", "pass"]);
    input["samples"][0]["sample_id"] = json!("forged");
    let parsed = serde_json::from_value(input).unwrap();
    assert!(plan(&parsed).is_err());
    let mut input = observed(request(1_000), &scheduled, 1_001, &["pass", "pass"]);
    input["samples"][0]["checked_at_ms"] = json!(1_002);
    let parsed = serde_json::from_value(input).unwrap();
    assert!(plan(&parsed).is_err());
}

#[test]
fn upload_classifier_preserves_existing_directional_contract() {
    use bez_domain::codex::{classify_upload, UploadResult};
    for (http, bytes, exit, expected) in [
        (401, 650000, 0, UploadResult::Pass),
        (401, 212835, 0, UploadResult::Inconclusive),
        (0, 212835, 28, UploadResult::Stall),
        (100, 212835, 28, UploadResult::Stall),
        (0, 212835, 55, UploadResult::Stall),
        (0, 212835, 56, UploadResult::Stall),
        (0, 650000, 28, UploadResult::Inconclusive),
        (0, 0, 28, UploadResult::Inconclusive),
        (429, 212835, 0, UploadResult::Inconclusive),
        (503, 650000, 0, UploadResult::Inconclusive),
        (403, 650000, 0, UploadResult::Inconclusive),
        (401, 650000, 28, UploadResult::Inconclusive),
    ] {
        assert_eq!(classify_upload(http, bytes, exit), expected);
    }
}
#[test]
fn faster_qualified_non_us_reserve_is_preferred_without_country_restriction() {
    let mut input = request(1_000);
    input["candidates"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"us-reserve","port":19089}));
    input["light"]["lanes"]["us-reserve"] = json!({"country":"US","ewma_ms":200,"ok_streak":3});
    let scheduled = run(input.clone());
    assert_eq!(scheduled["probes"][1]["id"], "backup");
    let initial = run(observed(
        input.clone(),
        &scheduled,
        1_001,
        &["stall", "pass"],
    ));
    let result = run(observed(input, &initial, 1_001, &["stall"]));
    assert_eq!(result["selected"], "backup");
}
#[test]
fn changed_active_selector_discards_pending_plan_without_overwriting_new_owner() {
    let scheduled = run(request(1_000));
    let mut changed = observed(request(1_000), &scheduled, 1_001, &["stall", "pass"]);
    changed["current"] = json!("backup");
    let result = run(changed);
    assert_eq!(result["action"], "hold");
    assert_eq!(result["selected"], "backup");
    assert_eq!(result["state"]["pending"], Value::Null);
}
#[test]
fn absent_comparative_control_cannot_request_second_timeout() {
    let result = completed(1_000, &["stall", "inconclusive"]);
    assert_eq!(result["action"], "hold");
    assert_eq!(result["selected"], "openai-us-route");
    assert_eq!(result["state"]["lanes"]["cf"]["failures"], 1);
}
#[test]
fn legacy_second_history_is_accepted_and_stale_last_pass_cannot_hold_override() {
    let good = completed(1_000, &["pass", "pass"]);
    let mut state = good["state"].clone();
    for lane in state["lanes"].as_object_mut().unwrap().values_mut() {
        let lane = lane.as_object_mut().unwrap();
        for key in [
            "checked_at_ms",
            "last_pass_ms",
            "last_attempt_ms",
            "last_sample_id",
        ] {
            lane.remove(key);
        }
    }
    state.as_object_mut().unwrap().remove("last_round_id");
    state.as_object_mut().unwrap().remove("pending");
    let mut input = request(901_001);
    input["state"] = state;
    input["current"] = json!("backup");
    let scheduled = run(input.clone());
    let result = run(observed(
        input,
        &scheduled,
        901_002,
        &["inconclusive", "inconclusive"],
    ));
    assert_eq!(result["selected"], "openai-us-route");
    assert_eq!(result["action"], "delegate");
}
