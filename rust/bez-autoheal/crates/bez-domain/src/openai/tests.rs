use super::*;
fn request() -> OpenAiPlanRequest {
    OpenAiPlanRequest {
        family: OpenAiFamily::OpenAiRoute,
        schema_version: 1,
        now_ms: 2_000_000_000_000,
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
        checked_at_ms: Some(2_000_000_000_000),
        latency_ms: if ok { Some(latency) } else { None },
        confirmed: false,
        country: "DE".to_owned(),
        country_checked_at_ms: None,
    }
}
fn mature(request: &OpenAiPlanRequest) -> OpenAiState {
    let now = request.now_ms as f64 / 1000.0;
    OpenAiState {
        at: now - 60.0,
        rows: request
            .candidates
            .iter()
            .map(|c| {
                (
                    c.id.clone(),
                    (0..100)
                        .map(|i| {
                            let at = now - 60.0 * f64::from(101 - i);
                            (
                                at,
                                Some(true),
                                Some(f64::from(c.latency_ms.unwrap_or(500))),
                                at,
                                None,
                                "unmeasured".to_owned(),
                                None,
                                None,
                                None,
                                true,
                            )
                        })
                        .collect(),
                )
            })
            .collect(),
        ..OpenAiState::default()
    }
}
#[test]
fn confirmed_outage_beats_mature_stability() {
    let mut r = request();
    r.state = Some(mature(&r));
    r.candidates[0].ok = Some(false);
    r.candidates[0].latency_ms = None;
    r.candidates[0].confirmed = true;
    let p = plan(&r).unwrap();
    assert_eq!(p.action, OpenAiAction::Select);
    assert_eq!(p.target.as_deref(), Some("reserve"));
}
#[test]
fn healthy_sufficient_path_stays_pinned() {
    let mut r = request();
    r.state = Some(mature(&r));
    r.candidates[1].latency_ms = Some(50);
    let p = plan(&r).unwrap();
    assert_eq!(p.action, OpenAiAction::Hold);
    assert_eq!(p.reason, "stable-sufficient-route");
}
#[test]
fn unknown_and_stale_observations_never_block_or_select() {
    let mut r = request();
    r.candidates[0].ok = None;
    assert_eq!(plan(&r).unwrap().reason, "active-route-unknown");
    r.candidates[0].ok = Some(false);
    r.candidates[0].checked_at_ms = Some(r.now_ms - MAX_AGE_MS - 1);
    assert_eq!(plan(&r).unwrap().action, OpenAiAction::Hold);
}
#[test]
fn definite_all_failed_selects_block() {
    let mut r = request();
    for c in &mut r.candidates {
        c.ok = Some(false);
        c.latency_ms = None;
    }
    let p = plan(&r).unwrap();
    assert_eq!(p.target.as_deref(), Some(BLOCK));
    assert!(!p.report.available);
}
#[test]
fn dense_retries_do_not_supply_two_performance_votes() {
    let mut r = request();
    r.candidates[0].latency_ms = Some(2000);
    r.candidates[1].latency_ms = Some(100);
    let first = plan(&r).unwrap();
    assert_eq!(first.reason, "confirm-next-round");
    r.state = Some(first.state);
    r.now_ms += 1_000;
    for c in &mut r.candidates {
        c.checked_at_ms = Some(r.now_ms);
    }
    let second = plan(&r).unwrap();
    assert_eq!(second.action, OpenAiAction::Hold);
    r.state = Some(second.state);
    r.now_ms += 60_000;
    for c in &mut r.candidates {
        c.checked_at_ms = Some(r.now_ms);
    }
    assert_eq!(plan(&r).unwrap().target.as_deref(), Some("reserve"));
}
#[test]
fn promotion_failure_rolls_back_only_to_verified_previous_path() {
    let mut r = request();
    r.candidates[0].latency_ms = Some(2000);
    r.candidates[1].latency_ms = Some(100);
    let first = plan(&r).unwrap();
    r.state = Some(first.state);
    r.now_ms += 61_000;
    for c in &mut r.candidates {
        c.checked_at_ms = Some(r.now_ms);
    }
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
    r.candidates[0].ok = Some(false);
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
    let r = request();
    let p = plan(&r).unwrap();
    let mut repeat = r.clone();
    repeat.state = Some(p.state);
    assert_eq!(plan(&repeat).unwrap().reason, "duplicate-or-older-round");
    repeat.context = "new-generation".to_owned();
    assert_ne!(plan(&repeat).unwrap().reason, "duplicate-or-older-round");
}
