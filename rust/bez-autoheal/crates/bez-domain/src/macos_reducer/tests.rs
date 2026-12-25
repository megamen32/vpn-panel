use super::*;

fn state() -> ReducerState {
    ReducerState::new(Generation(7), 100, 1_000)
}

fn group(candidate: Option<&str>) -> RoundGroup {
    RoundGroup {
        group: "main".into(),
        active: Some("old".into()),
        active_reachable: true,
        candidate: candidate.map(str::to_owned),
        recovery_candidates: Vec::new(),
        urgent: false,
        strategy: Strategy::LeastPing,
        reason: "test".into(),
    }
}

#[test]
fn stale_round_is_rejected_without_effects() {
    let error = round(
        state(),
        RoundInput {
            generation: Generation(6),
            now_ms: 1,
            groups: vec![group(Some("new"))],
        },
    )
    .expect_err("stale generation");
    assert!(matches!(error, ReducerError::StaleGeneration { .. }));
}

#[test]
fn candidate_needs_two_rounds_before_confirmation() {
    let first = round(
        state(),
        RoundInput {
            generation: Generation(7),
            now_ms: 10,
            groups: vec![group(Some("new"))],
        },
    )
    .expect("first round");
    assert_eq!(first.decisions[0].status, PromotionStatus::ConfirmNext);
    let second = round(
        first.state,
        RoundInput {
            generation: Generation(7),
            now_ms: 20,
            groups: vec![group(Some("new"))],
        },
    )
    .expect("second round");
    assert!(matches!(second.effects[0], Effect::ConfirmRoute { .. }));
}

#[test]
fn failed_confirmation_starts_cooldown_and_rollback_plan() {
    let mut current = state();
    current.groups.insert(
        "main".into(),
        GroupState {
            active: Some("old".into()),
            pending: Some(PendingPromotion {
                target: "new".into(),
                previous: Some("old".into()),
                generation: Generation(7),
            }),
            ..GroupState::default()
        },
    );
    let transition = confirm_route(
        current,
        ConfirmInput {
            generation: Generation(7),
            now_ms: 50,
            group: "main".into(),
            target: "new".into(),
            previous: Some("old".into()),
            observed_before: Some("old".into()),
            target_reachable: true,
            apply_succeeded: true,
            observed_after: Some("new".into()),
            post_check_succeeded: false,
            policy_context_valid: true,
        },
    )
    .expect("confirmation transition");
    assert!(transition
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::RollbackRoute { .. })));
    assert_eq!(transition.decisions[0].status, PromotionStatus::Rollback);
    assert!(transition
        .state
        .cooldowns
        .contains_key(&("main".into(), "new".into())));
}

#[test]
fn recovery_reconnects_and_selects_best_available_reserve() {
    let transition = recover_failed_routes(
        state(),
        RecoveryInput {
            generation: Generation(7),
            now_ms: 1,
            groups: vec![RecoveryGroup {
                group: "main".into(),
                active: "old".into(),
                active_reachable: false,
                candidates: vec![
                    RouteObservation {
                        route: "slow".into(),
                        reachable: true,
                        rank: 20,
                    },
                    RouteObservation {
                        route: "fast".into(),
                        reachable: true,
                        rank: 1,
                    },
                ],
            }],
        },
    )
    .expect("recovery transition");
    assert!(matches!(transition.effects[0], Effect::Reconnect { .. }));
    assert!(transition.effects.iter().any(|effect| matches!(
        effect,
        Effect::ConfirmRoute { target, .. } if target == "fast"
    )));
}
#[test]
fn complete_empty_selector_can_initialize_from_a_measured_candidate() {
    let transition = round(
        ReducerState::new(Generation(7), 60_000, 60_000),
        RoundInput {
            generation: Generation(7),
            now_ms: 1000,
            groups: vec![RoundGroup {
                group: "main".into(),
                active: None,
                active_reachable: false,
                candidate: Some("de-a".into()),
                recovery_candidates: vec![RouteObservation {
                    route: "de-a".into(),
                    reachable: true,
                    rank: 0,
                }],
                urgent: false,
                strategy: Strategy::MaxSpeed,
                reason: "freshly measured initialization".into(),
            }],
        },
    )
    .expect("a confirmed empty selector must be able to acquire its first measured route");
    assert_eq!(
        transition.effects,
        vec![Effect::ConfirmRoute {
            group: "main".into(),
            target: "de-a".into(),
            previous: None,
            generation: Generation(7),
        }]
    );
    assert_eq!(transition.decisions[0].active, None);
    assert_eq!(
        transition.state.groups["main"]
            .pending
            .as_ref()
            .unwrap()
            .previous,
        None
    );
}
#[test]
fn confirmed_empty_rollback_keeps_failure_cooldown_without_inventing_route() {
    let input = RestoreInput {
        generation: Generation(7),
        current_generation: Generation(7),
        now_ms: 1000,
        group: "main".into(),
        target: "de-a".into(),
        previous: None,
        running: true,
        observed_route: None,
        observation: RestoreObservation::AlreadyPrevious,
        interrupted: false,
    };
    let transition = restore_promotion(
        ReducerState::new(Generation(7), 60_000, 60_000),
        input.clone(),
    )
    .unwrap();
    assert_eq!(transition.decisions[0].status, PromotionStatus::Rollback);
    assert_eq!(transition.decisions[0].active, None);
    assert!(matches!(
        transition.effects.as_slice(),
        [Effect::CooldownStarted { .. }]
    ));
    assert!(transition
        .state
        .cooldowns
        .contains_key(&("main".into(), "de-a".into())));
    // An unknown empty readback is not proof that we still own an override.
    let unknown = restore_promotion(
        ReducerState::new(Generation(7), 60_000, 60_000),
        RestoreInput {
            observation: RestoreObservation::NeedsRestore,
            ..input
        },
    )
    .unwrap();
    assert_eq!(unknown.decisions[0].status, PromotionStatus::Superseded);
    assert!(unknown.effects.is_empty());
}
