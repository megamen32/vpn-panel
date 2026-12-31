use super::*;

const NOW: u64 = 2_000_000_000_000;
const MINUTE: u64 = 60_000;

fn request() -> OpenAiPlanRequest {
    OpenAiPlanRequest {
        family: OpenAiFamily::OpenAiRoute,
        schema_version: 1,
        now_ms: NOW,
        context: "fixture-generation".to_owned(),
        current: Some("current".to_owned()),
        state: None,
        effect_result: None,
        candidates: vec![
            candidate("current", true, 500),
            candidate("reserve", true, 600),
        ],
        topology_valid: true,
    }
}
fn candidate(id: &str, ok: bool, latency: u32) -> OpenAiCandidate {
    OpenAiCandidate {
        id: id.to_owned(),
        ok: Some(ok),
        checked_at_ms: Some(NOW),
        latency_ms: if ok { Some(latency) } else { None },
        confirmed: false,
        country: "DE".to_owned(),
        country_checked_at_ms: None,
    }
}
/// The next round, `later_ms` after the plan of the one before; the caller
/// saved its state and every lane was measured again.
fn again(request: &mut OpenAiPlanRequest, plan: OpenAiPlan, later_ms: u64) {
    request.state = Some(plan.state);
    request.now_ms += later_ms;
    for candidate in &mut request.candidates {
        candidate.checked_at_ms = Some(request.now_ms);
    }
}
fn failed(candidate: &mut OpenAiCandidate) {
    candidate.ok = Some(false);
    candidate.latency_ms = None;
}

#[test]
fn a_failed_route_is_left_at_once() {
    let mut r = request();
    r.candidates[0].confirmed = true;
    failed(&mut r.candidates[0]);
    let p = plan(&r).unwrap();
    assert_eq!(
        (p.action, p.target.as_deref()),
        (OpenAiAction::Select, Some("reserve"))
    );
    assert_eq!(p.reason, "active_failed_verified_reserve");
    // Without the second probe too: nothing waits for a failure to be confirmed.
    let mut r = request();
    failed(&mut r.candidates[0]);
    assert_eq!(plan(&r).unwrap().target.as_deref(), Some("reserve"));
}

#[test]
fn a_kept_route_moves_after_two_rounds_of_a_three_times_faster_lane() {
    let mut r = request();
    r.candidates[1].latency_ms = Some(50);
    let first = plan(&r).unwrap();
    assert_eq!(first.action, OpenAiAction::Hold);
    assert_eq!(first.reason, "improvement_awaits_next_round");
    assert_eq!(
        first.state.better.as_ref().map(|better| better.rounds),
        Some(1)
    );
    again(&mut r, first, MINUTE);
    let second = plan(&r).unwrap();
    assert_eq!(
        (second.action, second.target.as_deref()),
        (OpenAiAction::Select, Some("reserve"))
    );
    assert_eq!(second.reason, "confirmed_material_improvement");
    assert!(second.state.better.is_none());
}

#[test]
fn a_somewhat_faster_lane_never_moves_a_kept_route() {
    let mut r = request();
    r.candidates[1].latency_ms = Some(400);
    let first = plan(&r).unwrap();
    assert_eq!(first.action, OpenAiAction::Hold);
    assert_eq!(first.reason, "healthy_active_kept");
    again(&mut r, first, MINUTE);
    let second = plan(&r).unwrap();
    assert_eq!(second.action, OpenAiAction::Hold);
    assert_eq!(second.reason, "healthy_active_kept");
}

#[test]
fn a_round_without_the_gain_starts_the_count_again() {
    let mut r = request();
    r.candidates[1].latency_ms = Some(50);
    let first = plan(&r).unwrap();
    again(&mut r, first, MINUTE);
    r.candidates[1].latency_ms = Some(400);
    let calm = plan(&r).unwrap();
    assert!(calm.state.better.is_none());
    again(&mut r, calm, MINUTE);
    r.candidates[1].latency_ms = Some(50);
    assert_eq!(plan(&r).unwrap().reason, "improvement_awaits_next_round");
}

#[test]
fn a_round_without_a_route_in_use_takes_the_fastest_lane_at_once() {
    let mut r = request();
    r.current = None;
    r.candidates[1].latency_ms = Some(100);
    let p = plan(&r).unwrap();
    assert_eq!(
        (p.action, p.target.as_deref(), p.reason.as_str()),
        (
            OpenAiAction::Select,
            Some("reserve"),
            "initial_verified_selection"
        )
    );
    let mut blocked = request();
    blocked.current = Some(BLOCK.to_owned());
    let p = plan(&blocked).unwrap();
    assert_eq!(
        (p.target.as_deref(), p.reason.as_str()),
        (Some("current"), "initial_verified_selection")
    );
}

#[test]
fn unknown_and_stale_observations_never_block_or_select() {
    let mut r = request();
    r.candidates[0].ok = None;
    assert_eq!(plan(&r).unwrap().reason, "active-route-unknown");
    failed(&mut r.candidates[0]);
    r.candidates[0].checked_at_ms = Some(r.now_ms - MAX_AGE_MS - 1);
    assert_eq!(plan(&r).unwrap().action, OpenAiAction::Hold);
}

#[test]
fn definite_all_failed_selects_block() {
    let mut r = request();
    for candidate in &mut r.candidates {
        failed(candidate);
    }
    let p = plan(&r).unwrap();
    assert_eq!(p.target.as_deref(), Some(BLOCK));
    assert!(!p.report.available);
}

#[test]
fn promotion_failure_rolls_back_only_to_verified_previous_path() {
    let mut r = request();
    r.candidates[0].latency_ms = Some(2000);
    r.candidates[1].latency_ms = Some(100);
    let first = plan(&r).unwrap();
    again(&mut r, first, MINUTE);
    let promotion = plan(&r).unwrap();
    assert_eq!(promotion.action, OpenAiAction::Select);
    r.state = Some(promotion.state);
    r.effect_result = Some(OpenAiEffectResult {
        target: "reserve".to_owned(),
        actual: Some("reserve".to_owned()),
        generation_matches: true,
        ok: Some(false),
        confirmed: true,
        checked_at_ms: Some(r.now_ms),
    });
    let rollback = plan(&r).unwrap();
    assert_eq!(rollback.action, OpenAiAction::Rollback);
    assert_eq!(rollback.target.as_deref(), Some("current"));
    r.effect_result.as_mut().unwrap().generation_matches = false;
    assert_eq!(plan(&r).unwrap().action, OpenAiAction::Hold);
}
#[test]
fn unknown_after_readback_preserves_qualified_promotion() {
    let mut r = request();
    failed(&mut r.candidates[0]);
    r.candidates[0].confirmed = true;
    r.state = Some(plan(&r).unwrap().state);
    r.effect_result = Some(OpenAiEffectResult {
        target: "reserve".to_owned(),
        actual: Some("reserve".to_owned()),
        generation_matches: true,
        ok: None,
        confirmed: false,
        checked_at_ms: Some(r.now_ms),
    });
    let p = plan(&r).unwrap();
    assert_eq!(p.action, OpenAiAction::Hold);
    assert!(p.report.available);
    assert_eq!(p.report.action, "switched-awaiting-service");
}
#[test]
fn context_change_discards_old_votes_and_duplicate_round_is_noop() {
    let mut r = request();
    r.candidates[1].latency_ms = Some(50);
    let p = plan(&r).unwrap();
    assert!(p.state.better.is_some());
    let mut repeat = r.clone();
    repeat.state = Some(p.state);
    assert_eq!(plan(&repeat).unwrap().reason, "duplicate-or-older-round");
    repeat.context = "new-generation".to_owned();
    repeat.now_ms += MINUTE;
    for candidate in &mut repeat.candidates {
        candidate.checked_at_ms = Some(repeat.now_ms);
    }
    let p = plan(&repeat).unwrap();
    assert_eq!(p.reason, "improvement_awaits_next_round");
    assert_eq!(p.state.better.as_ref().map(|better| better.rounds), Some(1));
}

/// The former planner saved a day of observations and its own vote. They still
/// load, and the state that replaces them is small.
#[test]
fn a_state_of_the_former_planner_still_loads() {
    let mut r = request();
    r.state = Some(
        serde_json::from_value(serde_json::json!({
            "at": 1_999_999_940.0,
            "rows": {"current": [[1_999_999_900.0, true, 500.0, 1_999_999_900.0, null, "unmeasured", null, null, null, true]]},
            "failed": null,
            "active": "current",
            "target": "reserve",
            "vote_at": 1_999_999_940.0,
            "context": "fixture-generation",
            "lanes": {},
            "pending": null,
            "all_fail_rounds": 0
        }))
        .unwrap(),
    );
    r.candidates[1].latency_ms = Some(50);
    let p = plan(&r).unwrap();
    assert_eq!(p.reason, "improvement_awaits_next_round");
    let saved = serde_json::to_value(&p.state).unwrap();
    for former in ["rows", "target", "vote_at", "failed"] {
        assert!(saved.get(former).is_none(), "{former} is written again");
    }
}

#[test]
fn live_slow_burst_overrides_a_good_history_only_with_a_fresh_fast_reserve() {
    let mut r = request();
    let first = plan(&r).unwrap();
    assert_eq!(first.action, OpenAiAction::Hold);
    again(&mut r, first, MINUTE);
    r.candidates[0].latency_ms = Some(12_500);
    r.candidates[1].latency_ms = Some(2_700);
    let p = plan(&r).unwrap();
    assert_eq!(p.target.as_deref(), Some("reserve"));
    assert_eq!(p.reason, "active_slow_verified_fast_reserve");
    r.candidates[1].latency_ms = Some(3_001);
    assert_eq!(plan(&r).unwrap().action, OpenAiAction::Hold);
    r.candidates[1].latency_ms = Some(2_700);
    r.candidates[1].checked_at_ms = Some(r.now_ms - MAX_AGE_MS - 1);
    assert_eq!(plan(&r).unwrap().action, OpenAiAction::Hold);
}
