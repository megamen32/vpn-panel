use bez_domain::infrastructure::{plan, InfrastructurePlanRequest};
use serde_json::{json, Value};

fn run(input: Value) -> Value {
    let request: InfrastructurePlanRequest = serde_json::from_value(input).unwrap();
    serde_json::to_value(plan(&request).unwrap()).unwrap()
}
fn obs(ok: Option<bool>, at: u64) -> Value {
    json!({"ok":ok,"checked_at_ms":at})
}
fn regional(current: Option<&str>, a: bool, b: bool, now: u64) -> Value {
    json!({"family":"regional","schema_version":1,"now_ms":now,"context":"tg-udp:one",
        "current":current,"candidates":[
            {"id":"de","ok":a,"checked_at_ms":now,"latency_ms":100},
            {"id":"fi","ok":b,"checked_at_ms":now,"latency_ms":50}]})
}
fn local(target: &str, ok: Option<bool>, now: u64) -> Value {
    json!({"family":"local_repair","schema_version":1,"now_ms":now,"context":"haos:one",
        "target":target,"desired_enabled":true,"prerequisite":obs(Some(true),now),
        "local":obs(ok,now),"upstream":obs(Some(false),now)})
}
fn dual(current: &str, primary: bool, backup: bool, now: u64) -> Value {
    json!({"family":"dual_edge","schema_version":1,"now_ms":now,"context":"lan:one",
        "current":current,"primary":{"local":obs(Some(primary),now),"egress":obs(Some(true),now)},
        "backup":{"local":obs(Some(backup),now),"egress":obs(Some(true),now)},
        "configuration":obs(Some(true),now)})
}
fn carry(mut next: Value, previous: &Value) -> Value {
    next["state"] = previous["state"].clone();
    next
}

#[test]
fn regional_sticky_healthy_route_does_not_follow_latency() {
    let result = run(regional(Some("de"), true, true, 1_000));
    assert_eq!(result["action"], "hold");
    assert_eq!(result["target"], Value::Null);
}
#[test]
fn regional_failed_active_uses_measured_reserve_without_restart() {
    let result = run(regional(Some("de"), false, true, 1_000));
    assert_eq!(result["action"], "select");
    assert_eq!(result["target"], "fi");
}
#[test]
fn regional_all_fail_preserves_selector() {
    let result = run(regional(Some("de"), false, false, 1_000));
    assert_eq!(result["action"], "hold");
    assert_eq!(result["state"]["all_fail_rounds"], 1);
    let again = run(carry(regional(Some("de"), false, false, 1_000), &result));
    assert_eq!(again["state"]["all_fail_rounds"], 1);
}
#[test]
fn regional_speed_switch_requires_two_distinct_successes_and_margin() {
    let mut request = regional(Some("de"), true, true, 1_000);
    request["policy"] = json!({"sticky":false});
    let first = run(request.clone());
    assert_eq!(first["action"], "hold");
    assert_eq!(run(carry(request.clone(), &first))["action"], "hold");
    request["now_ms"] = json!(2_000);
    for candidate in request["candidates"].as_array_mut().unwrap() {
        candidate["checked_at_ms"] = json!(2_000);
    }
    let second = run(carry(request, &first));
    assert_eq!(second["action"], "select");
    assert_eq!(second["target"], "fi");
}
fn home_speed(now: u64, old: Option<f64>, new: Option<f64>, sticky: bool) -> Value {
    let mut request = regional(Some("de"), true, true, now);
    request["policy"] = json!({"sticky":sticky,"prefer_speed":true});
    request["candidates"][0]["latency_ms"] = json!(50);
    request["candidates"][1]["latency_ms"] = json!(400);
    request["candidates"][0]["speed_mbps"] = json!(old);
    request["candidates"][1]["speed_mbps"] = json!(new);
    request
}

#[test]
fn home_speed_favors_faster_download_not_faster_handshake() {
    for (sticky, gain) in [(false, 13.0), (true, 30.0)] {
        let first = run(home_speed(1_000, Some(10.0), Some(gain), sticky));
        assert_eq!(first["reason"], "improvement_awaits_next_round");
        let replay = run(carry(
            home_speed(1_000, Some(10.0), Some(gain), sticky),
            &first,
        ));
        assert_eq!(replay["action"], "hold");
        let next = run(carry(
            home_speed(2_000, Some(10.0), Some(gain), sticky),
            &replay,
        ));
        assert_eq!(next["target"], "fi");

        let mut no_speed = home_speed(2_000, Some(10.0), None, sticky);
        no_speed["candidates"][1]["latency_ms"] = json!(1);
        assert_eq!(run(carry(no_speed, &first))["action"], "hold");

        let mut stale = home_speed(200_001, Some(10.0), Some(gain), sticky);
        stale["candidates"][1]["checked_at_ms"] = json!(1_000);
        assert_eq!(run(carry(stale, &first))["action"], "hold");
    }
}

#[test]
fn home_speed_ceiling_can_demote_but_never_promote_a_timed_out_download() {
    let with_ceiling = |now, old, new, index| {
        let mut request = home_speed(now, old, new, false);
        request["candidates"][index]["speed_ceiling_mbps"] = json!(0.7);
        request
    };
    let first = run(with_ceiling(1_000, None, Some(13.0), 0_usize));
    assert_eq!(first["reason"], "improvement_awaits_next_round");
    let next = run(carry(with_ceiling(2_000, None, Some(13.0), 0), &first));
    assert_eq!(next["target"], "fi");

    let capped_only = run(with_ceiling(1_000, None, None, 1));
    assert_eq!(capped_only["action"], "hold");
}

#[test]
fn home_speed_still_heals_a_failed_route_without_a_download_sample() {
    let mut request = home_speed(1_000, None, None, false);
    request["candidates"][0]["ok"] = json!(false);
    assert_eq!(run(request)["target"], "fi");
}

#[test]
fn regional_never_selects_unknown_stale_or_future_candidate() {
    for value in [Value::Null, json!(true)] {
        for at in [0, 100, 1_000_001] {
            let mut request = regional(None, false, false, 1_000_000);
            request["candidates"][0]["ok"] = value.clone();
            request["candidates"][0]["checked_at_ms"] = json!(at);
            assert_eq!(run(request)["action"], "hold");
        }
    }
}
#[test]
fn regional_ties_are_stable_across_input_order() {
    let mut request = regional(None, true, true, 1_000);
    request["candidates"][1]["latency_ms"] = json!(100);
    assert_eq!(run(request.clone())["target"], "de");
    request["candidates"].as_array_mut().unwrap().reverse();
    assert_eq!(run(request)["target"], "de");
}
#[test]
fn regional_context_change_discards_streaks() {
    let mut request = regional(None, true, true, 1_000);
    request["policy"] = json!({"min_success_streak":2});
    let first = run(request.clone());
    request["context"] = json!("tg-udp:two");
    request["now_ms"] = json!(2_000);
    for candidate in request["candidates"].as_array_mut().unwrap() {
        candidate["checked_at_ms"] = json!(2_000);
    }
    assert_eq!(run(carry(request, &first))["action"], "hold");
}
#[test]
fn local_stack_repair_requires_two_failures_and_reserves_cooldown() {
    let first = run(local("haos_stack", Some(false), 1_000));
    assert_eq!(first["action"], "hold");
    let second = run(carry(local("haos_stack", Some(false), 2_000), &first));
    assert_eq!(second["action"], "restart");
    assert_eq!(second["state"]["last_attempt_ms"], 2_000);
    assert_eq!(
        run(carry(local("haos_stack", Some(false), 3_000), &second))["action"],
        "hold"
    );
    assert_eq!(
        run(carry(local("haos_stack", Some(false), 902_000), &second))["action"],
        "restart"
    );
}
#[test]
fn local_upstream_failure_never_restarts_healthy_stack() {
    let result = run(local("haos_stack", Some(true), 1_000));
    assert_eq!(result["action"], "hold");
    assert_eq!(result["reason"], "upstream_unavailable_local_healthy");
}
#[test]
fn codex_proxy_restart_requires_confirmed_local_failure_and_reserves_cooldown() {
    let healthy = run(local("codex_proxy", Some(true), 1_000));
    assert_eq!(healthy["action"], "hold");
    let mut unavailable = local("codex_proxy", Some(false), 1_000);
    unavailable["prerequisite"] = obs(None, 1_000);
    assert_eq!(run(unavailable)["action"], "hold");
    let broken = run(local("codex_proxy", Some(false), 1_000));
    assert_eq!(broken["action"], "restart");
    assert_eq!(
        run(carry(local("codex_proxy", Some(false), 2_000), &broken))["action"],
        "hold"
    );
    assert_eq!(
        run(carry(local("codex_proxy", Some(false), 901_000), &broken))["action"],
        "restart"
    );
}
#[test]
fn local_unknown_is_not_a_failure_and_breaks_consecutive_failures() {
    let first = run(local("haos_stack", Some(false), 1_000));
    let unknown = run(carry(local("haos_stack", None, 2_000), &first));
    let next = run(carry(local("haos_stack", Some(false), 3_000), &unknown));
    assert_eq!(next["action"], "hold");
}
#[test]
fn local_prerequisite_failure_holds_steering_without_rollback() {
    for target in ["haos_stack", "haos_tproxy_policy", "router_telegram_lane"] {
        let mut request = local(target, Some(false), 1_000);
        request["prerequisite"] = obs(Some(false), 1_000);
        assert_eq!(run(request)["action"], "hold");
    }
}
#[test]
fn local_policy_repair_is_idempotent_per_observation() {
    let first = run(local("router_telegram_lane", Some(false), 1_000));
    assert_eq!(first["action"], "repair");
    let repeat = run(carry(
        local("router_telegram_lane", Some(false), 1_000),
        &first,
    ));
    assert_eq!(repeat["action"], "hold");
    let next = run(carry(
        local("router_telegram_lane", Some(false), 2_000),
        &repeat,
    ));
    assert_eq!(next["action"], "repair");
}
#[test]
fn local_disabled_owner_cannot_emit_effect() {
    let mut request = local("router_telegram_lane", Some(false), 1_000);
    request["desired_enabled"] = json!(false);
    assert_eq!(run(request)["action"], "hold");
}
#[test]
fn dual_primary_failure_requires_two_unique_rounds() {
    let first = run(dual("primary", false, true, 1_000));
    assert_eq!(first["action"], "hold");
    let duplicate = run(carry(dual("primary", false, true, 1_000), &first));
    assert_eq!(duplicate["action"], "hold");
    let second = run(carry(dual("primary", false, true, 2_000), &duplicate));
    assert_eq!(second["action"], "switch");
    assert_eq!(second["target"], "backup");
}
#[test]
fn dual_dead_active_backup_escapes_in_two_rounds_not_twelve() {
    let first = run(dual("backup", true, false, 1_000));
    let second = run(carry(dual("backup", true, false, 2_000), &first));
    assert_eq!(second["action"], "switch");
    assert_eq!(second["target"], "primary");
}
#[test]
fn dual_healthy_backup_waits_for_twelve_primary_recovery_rounds() {
    let mut previous = run(dual("backup", true, true, 1_000));
    for n in 2..12 {
        previous = run(carry(dual("backup", true, true, n * 1_000), &previous));
        assert_eq!(previous["action"], "hold");
    }
    let result = run(carry(dual("backup", true, true, 12_000), &previous));
    assert_eq!(result["target"], "primary");
}
#[test]
fn dual_common_upstream_outage_never_causes_failback() {
    let mut previous = Value::Null;
    for n in 1..16 {
        let mut request = dual("backup", true, true, n * 1_000);
        request["primary"]["egress"] = obs(Some(false), n * 1_000);
        request["backup"]["egress"] = obs(Some(false), n * 1_000);
        if !previous.is_null() {
            request = carry(request, &previous);
        }
        previous = run(request);
        assert_eq!(previous["action"], "hold");
        assert_eq!(previous["state"]["recoveries"], 0);
    }
}
#[test]
fn dual_all_local_failed_and_unknown_egress_hold() {
    assert_eq!(run(dual("backup", false, false, 1_000))["action"], "hold");
    let mut request = dual("backup", true, true, 1_000);
    request["primary"]["egress"] = obs(None, 1_000);
    request["policy"] = json!({"recovery_threshold":1});
    assert_eq!(run(request)["action"], "hold");
}
#[test]
fn dual_known_local_drift_repaired_even_during_shared_upstream_failure() {
    let mut request = dual("backup", true, true, 1_000);
    request["primary"]["egress"] = obs(Some(false), 1_000);
    request["backup"]["egress"] = obs(Some(false), 1_000);
    request["configuration"] = obs(Some(false), 1_000);
    let result = run(request.clone());
    assert_eq!(result["action"], "repair");
    assert_eq!(result["target"], "backup");
    assert_eq!(run(carry(request, &result))["action"], "hold");
}
#[test]
fn dual_manual_target_requires_positive_health() {
    let mut request = dual("primary", true, false, 1_000);
    request["manual_target"] = json!("backup");
    assert_eq!(run(request)["action"], "reject");
}
#[test]
fn malformed_schema_duplicate_ids_and_oversized_state_are_rejected() {
    let mut request = regional(None, true, true, 1_000);
    request["schema_version"] = json!(2);
    let parsed = serde_json::from_value(request.clone()).unwrap();
    assert!(plan(&parsed).is_err());
    request["schema_version"] = json!(1);
    request["candidates"][1]["id"] = json!("de");
    let parsed = serde_json::from_value(request).unwrap();
    assert!(plan(&parsed).is_err());
    let mut invalid = regional(None, true, true, 1_000);
    invalid["surprise"] = json!(true);
    assert!(serde_json::from_value::<InfrastructurePlanRequest>(invalid).is_err());
}

fn ordered(current: Option<&str>, a: Option<bool>, b: Option<bool>, now: u64) -> Value {
    json!({"family":"ordered_lane","schema_version":1,"now_ms":now,"context":"lane:topology1",
        "current":current,"current_is_override":true,"candidates":[
            {"id":"direct","observation":obs(a,now)},
            {"id":"relay","observation":obs(b,now)}]})
}

#[test]
fn ordered_lane_requires_two_distinct_failures_and_never_claims_effect_success() {
    let request = ordered(Some("direct"), Some(false), Some(true), 1_000);
    let first = run(request.clone());
    assert_eq!(first["action"], "hold");
    let replay = run(carry(request, &first));
    assert_eq!(replay["state"]["lanes"]["direct"]["failure_streak"], 1);
    assert_eq!(replay["action"], "hold");
    let next = ordered(Some("direct"), Some(false), Some(true), 11_000);
    let second = run(carry(next.clone(), &first));
    assert_eq!(second["action"], "select");
    assert_eq!(second["target"], "relay");
    assert_eq!(second["state"]["observed_current"], "direct");
    assert_eq!(run(carry(next, &second))["action"], "hold");
}

#[test]
fn ordered_lane_unknown_interrupts_failure_streak_and_holds_active() {
    let first = run(ordered(Some("direct"), Some(false), Some(true), 1_000));
    let unknown = run(carry(
        ordered(Some("direct"), None, Some(true), 11_000),
        &first,
    ));
    assert_eq!(unknown["action"], "hold");
    assert_eq!(unknown["state"]["lanes"]["direct"]["failure_streak"], 0);
    let again = run(carry(
        ordered(Some("direct"), Some(false), Some(true), 21_000),
        &unknown,
    ));
    assert_eq!(again["action"], "hold");
}

#[test]
fn ordered_lane_prefers_declared_order_and_reasserts_only_verified_current() {
    let recovered = run(ordered(Some("relay"), Some(true), Some(true), 1_000));
    assert_eq!(recovered["target"], "direct");
    let mut request = ordered(Some("relay"), Some(true), Some(true), 1_000);
    request["candidates"].as_array_mut().unwrap().reverse();
    assert_eq!(run(request)["action"], "hold");
    let mut request = ordered(Some("direct"), Some(true), Some(false), 1_000);
    request["current_is_override"] = json!(false);
    assert_eq!(run(request.clone())["target"], "direct");
    request["candidates"][0]["observation"]["ok"] = Value::Null;
    assert_eq!(run(request)["action"], "hold");
}

#[test]
fn ordered_lane_all_failed_or_unrecognized_selection_is_preserved() {
    let first = run(ordered(Some("direct"), Some(false), Some(false), 1_000));
    let second = run(carry(
        ordered(Some("direct"), Some(false), Some(false), 11_000),
        &first,
    ));
    assert_eq!(second["action"], "hold");
    assert_eq!(second["target"], Value::Null);
    for current in [None, Some("unknown")] {
        assert_eq!(
            run(ordered(current, Some(true), Some(true), 1_000))["action"],
            "hold"
        );
    }
}

#[test]
fn ordered_lane_rejects_stale_future_conflicting_and_previous_context_evidence() {
    for at in [0, 100, 1_000_001] {
        let mut request = ordered(Some("relay"), Some(true), Some(true), 1_000_000);
        request["candidates"][0]["observation"]["checked_at_ms"] = json!(at);
        assert_eq!(run(request)["action"], "hold");
    }
    let first = run(ordered(Some("direct"), Some(false), Some(true), 1_000));
    let mut next = ordered(Some("direct"), Some(false), Some(true), 11_000);
    next["context"] = json!("lane:topology2");
    assert_eq!(run(carry(next, &first))["action"], "hold");
    let mut conflicting = ordered(Some("direct"), Some(true), Some(true), 1_000);
    conflicting["current_is_override"] = json!(false);
    assert_eq!(run(carry(conflicting, &first))["action"], "hold");
}

#[test]
fn ordered_lane_rejects_duplicate_candidate_ids_and_future_state() {
    let mut request = ordered(Some("direct"), Some(true), Some(true), 1_000);
    request["candidates"][1]["id"] = json!("direct");
    let parsed: InfrastructurePlanRequest = serde_json::from_value(request).unwrap();
    assert!(plan(&parsed).is_err());
    let future = run(ordered(Some("direct"), Some(false), Some(true), 2_000));
    let parsed = serde_json::from_value(carry(
        ordered(Some("direct"), Some(false), Some(true), 1_000),
        &future,
    ))
    .unwrap();
    assert!(plan(&parsed).is_err());
}

#[test]
fn ordered_lane_stale_or_invalid_round_interrupts_consecutive_failures() {
    let first = run(ordered(Some("direct"), Some(false), Some(true), 1_000));
    let gap = run(carry(
        ordered(Some("direct"), Some(false), Some(true), 41_000),
        &first,
    ));
    assert_eq!(gap["action"], "hold");
    assert_eq!(gap["state"]["lanes"]["direct"]["failure_streak"], 1);
    let mut invalid = ordered(Some("direct"), Some(false), Some(true), 11_000);
    invalid["candidates"][0]["observation"]["checked_at_ms"] = json!(0);
    let interrupted = run(carry(invalid, &first));
    let next = run(carry(
        ordered(Some("direct"), Some(false), Some(true), 21_000),
        &interrupted,
    ));
    assert_eq!(next["action"], "hold");
}
