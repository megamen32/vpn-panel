//! Pure state transitions for the macOS autoheal owner.
//!
//! The adapter owns probing, route mutation and readback.  This module only
//! validates typed observations and returns the next state plus effect intent.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

pub type GroupId = String;
pub type RouteId = String;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct Generation(pub u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Strategy {
    LeastPing,
    MaxSpeed,
    /// Expected wait for a reference fetch: latency plus transfer time.
    Balanced,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PromotionStatus {
    Hold,
    ConfirmNext,
    Checking,
    Cooldown,
    Recovered,
    Confirmed,
    PreflightFailed,
    Superseded,
    Interrupted,
    Rollback,
    RollbackFailed,
    Unavailable,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Cooldown {
    pub retry_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Vote {
    pub target: RouteId,
    pub at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingPromotion {
    pub target: RouteId,
    pub previous: Option<RouteId>,
    pub generation: Generation,
}

#[derive(Clone, Debug, Eq, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupState {
    pub active: Option<RouteId>,
    pub vote: Option<Vote>,
    pub pending: Option<PendingPromotion>,
    pub last_status: Option<PromotionStatus>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReducerState {
    pub generation: Generation,
    pub now_ms: u64,
    pub cooldown_ms: u64,
    pub vote_ttl_ms: u64,
    pub groups: BTreeMap<GroupId, GroupState>,
    #[serde(with = "cooldown_rows")]
    pub cooldowns: BTreeMap<(GroupId, RouteId), Cooldown>,
    pub rollback_failed: bool,
}

/// A pair cannot be a key in JSON, so the cooldowns travel as rows.
mod cooldown_rows {
    use super::{BTreeMap, Cooldown, GroupId, RouteId};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(
        value: &BTreeMap<(GroupId, RouteId), Cooldown>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value.iter().collect::<Vec<_>>().serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<(GroupId, RouteId), Cooldown>, D::Error> {
        Vec::<((GroupId, RouteId), Cooldown)>::deserialize(deserializer)
            .map(|rows| rows.into_iter().collect())
    }
}

impl ReducerState {
    pub fn new(generation: Generation, cooldown_ms: u64, vote_ttl_ms: u64) -> Self {
        Self {
            generation,
            now_ms: 0,
            cooldown_ms,
            vote_ttl_ms,
            groups: BTreeMap::new(),
            cooldowns: BTreeMap::new(),
            rollback_failed: false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteObservation {
    pub route: RouteId,
    pub reachable: bool,
    pub rank: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoundGroup {
    pub group: GroupId,
    pub active: Option<RouteId>,
    pub active_reachable: bool,
    pub candidate: Option<RouteId>,
    pub recovery_candidates: Vec<RouteObservation>,
    pub urgent: bool,
    pub strategy: Strategy,
    pub reason: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoundInput {
    pub generation: Generation,
    pub now_ms: u64,
    pub groups: Vec<RoundGroup>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryGroup {
    pub group: GroupId,
    pub active: RouteId,
    pub active_reachable: bool,
    pub candidates: Vec<RouteObservation>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryInput {
    pub generation: Generation,
    pub now_ms: u64,
    pub groups: Vec<RecoveryGroup>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfirmInput {
    pub generation: Generation,
    pub now_ms: u64,
    pub group: GroupId,
    pub target: RouteId,
    pub previous: Option<RouteId>,
    pub observed_before: Option<RouteId>,
    pub target_reachable: bool,
    pub apply_succeeded: bool,
    pub observed_after: Option<RouteId>,
    pub post_check_succeeded: bool,
    pub policy_context_valid: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestoreObservation {
    AlreadyPrevious,
    NeedsRestore,
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestoreInput {
    pub generation: Generation,
    pub current_generation: Generation,
    pub now_ms: u64,
    pub group: GroupId,
    pub target: RouteId,
    pub previous: Option<RouteId>,
    pub running: bool,
    pub observed_route: Option<RouteId>,
    pub observation: RestoreObservation,
    pub interrupted: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Effect {
    Reconnect {
        group: GroupId,
        candidate: RouteId,
        generation: Generation,
    },
    ConfirmRoute {
        group: GroupId,
        target: RouteId,
        previous: Option<RouteId>,
        generation: Generation,
    },
    RollbackRoute {
        group: GroupId,
        target: Option<RouteId>,
        generation: Generation,
    },
    CooldownStarted {
        group: GroupId,
        target: RouteId,
        retry_at_ms: u64,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupDecision {
    pub group: GroupId,
    pub active: Option<RouteId>,
    pub candidate: Option<RouteId>,
    pub status: PromotionStatus,
    pub strategy: Option<Strategy>,
    pub reason: String,
    pub retry_at_ms: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transition {
    pub state: ReducerState,
    pub effects: Vec<Effect>,
    pub decisions: Vec<GroupDecision>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReducerError {
    StaleGeneration {
        expected: Generation,
        actual: Generation,
    },
    InvalidInput(&'static str),
    PromotionInProgress,
}

impl fmt::Display for ReducerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StaleGeneration { expected, actual } => write!(
                formatter,
                "stale generation: expected {}, got {}",
                expected.0, actual.0
            ),
            Self::InvalidInput(message) => formatter.write_str(message),
            Self::PromotionInProgress => formatter.write_str("promotion is already in progress"),
        }
    }
}

impl std::error::Error for ReducerError {}

pub fn round(state: ReducerState, input: RoundInput) -> Result<Transition, ReducerError> {
    ensure_generation(&state, input.generation)?;
    if input.groups.is_empty() {
        return Err(ReducerError::InvalidInput("round must contain a group"));
    }

    let mut next = state;
    next.now_ms = next.now_ms.max(input.now_ms);
    expire_cooldowns(&mut next);
    let mut effects = Vec::new();
    let mut decisions = Vec::new();

    for group in input.groups {
        validate_group(&group.group)?;
        let previous_active = next
            .groups
            .get(&group.group)
            .and_then(|state| state.active.clone());
        let route_changed = previous_active != group.active;
        let entry = next.groups.entry(group.group.clone()).or_default();
        entry.active = group.active.clone();
        if route_changed {
            entry.vote = None;
            entry.pending = None;
        }

        if entry.pending.is_some() {
            decisions.push(decision(
                &group,
                None,
                PromotionStatus::Checking,
                "подтверждение маршрута уже запланировано",
                None,
            ));
            continue;
        }

        if group.active.is_none() {
            // A complete empty selector observation permits initialization only
            // from the caller's qualified, measured candidate. Nothing is active
            // until the adapter confirms the override and a group traffic check.
            let target = group
                .candidate
                .as_ref()
                .filter(|target| {
                    group
                        .recovery_candidates
                        .iter()
                        .any(|row| row.reachable && &row.route == *target)
                })
                .cloned();
            let Some(target) = target else {
                set_status(&mut next, &group.group, PromotionStatus::Unavailable);
                decisions.push(decision(
                    &group,
                    None,
                    PromotionStatus::Unavailable,
                    "первый маршрут не подтверждён измерениями",
                    None,
                ));
                continue;
            };
            validate_route(&target)?;
            if let Some(retry_at) = cooldown_at(&next, &group.group, &target) {
                set_status(&mut next, &group.group, PromotionStatus::Cooldown);
                decisions.push(decision(
                    &group,
                    Some(target),
                    PromotionStatus::Cooldown,
                    "пауза после неудачной проверки первого маршрута",
                    Some(retry_at),
                ));
                continue;
            }
            next.groups
                .get_mut(&group.group)
                .expect("group inserted above")
                .pending = Some(PendingPromotion {
                target: target.clone(),
                previous: None,
                generation: input.generation,
            });
            set_status(&mut next, &group.group, PromotionStatus::Checking);
            effects.push(Effect::ConfirmRoute {
                group: group.group.clone(),
                target: target.clone(),
                previous: None,
                generation: input.generation,
            });
            decisions.push(decision(
                &group,
                Some(target),
                PromotionStatus::Checking,
                &group.reason,
                None,
            ));
            continue;
        }

        if !group.active_reachable {
            recover_group(
                &mut next,
                &mut effects,
                &mut decisions,
                RecoveryGroup {
                    group: group.group,
                    active: group.active.unwrap_or_default(),
                    active_reachable: false,
                    candidates: group.recovery_candidates,
                },
                input.generation,
                group.strategy,
                &group.reason,
            )?;
            continue;
        }

        let Some(target) = group.candidate.clone() else {
            set_status(&mut next, &group.group, PromotionStatus::Hold);
            decisions.push(decision(
                &group,
                None,
                PromotionStatus::Hold,
                &group.reason,
                None,
            ));
            continue;
        };
        if group.active.as_ref() == Some(&target) {
            set_status(&mut next, &group.group, PromotionStatus::Recovered);
            decisions.push(decision(
                &group,
                Some(target),
                PromotionStatus::Recovered,
                &group.reason,
                None,
            ));
            continue;
        }
        if let Some(retry_at_ms) = cooldown_at(&next, &group.group, &target) {
            set_status(&mut next, &group.group, PromotionStatus::Cooldown);
            decisions.push(decision(
                &group,
                Some(target),
                PromotionStatus::Cooldown,
                "пауза после неудачной проверки кандидата",
                Some(retry_at_ms),
            ));
            continue;
        }

        let confirmed_vote = next
            .groups
            .get(&group.group)
            .and_then(|state| state.vote.as_ref())
            .filter(|vote| {
                vote.target == target && input.now_ms.saturating_sub(vote.at_ms) <= next.vote_ttl_ms
            })
            .is_some();
        if !group.urgent && !confirmed_vote {
            let entry = next
                .groups
                .get_mut(&group.group)
                .expect("group inserted above");
            entry.vote = Some(Vote {
                target: target.clone(),
                at_ms: next.now_ms,
            });
            set_status(&mut next, &group.group, PromotionStatus::ConfirmNext);
            decisions.push(decision(
                &group,
                Some(target),
                PromotionStatus::ConfirmNext,
                "кандидат сохранён для подтверждения в следующем раунде",
                None,
            ));
            continue;
        }

        let previous = group.active.clone();
        next.groups
            .get_mut(&group.group)
            .expect("group inserted above")
            .pending = Some(PendingPromotion {
            target: target.clone(),
            previous: previous.clone(),
            generation: input.generation,
        });
        set_status(&mut next, &group.group, PromotionStatus::Checking);
        effects.push(Effect::ConfirmRoute {
            group: group.group.clone(),
            target: target.clone(),
            previous,
            generation: input.generation,
        });
        decisions.push(decision(
            &group,
            Some(target),
            PromotionStatus::Checking,
            &group.reason,
            None,
        ));
    }

    Ok(Transition {
        state: next,
        effects,
        decisions,
    })
}

pub fn recover_failed_routes(
    state: ReducerState,
    input: RecoveryInput,
) -> Result<Transition, ReducerError> {
    ensure_generation(&state, input.generation)?;
    if input.groups.is_empty() {
        return Err(ReducerError::InvalidInput("recovery must contain a group"));
    }
    let mut next = state;
    next.now_ms = next.now_ms.max(input.now_ms);
    expire_cooldowns(&mut next);
    let mut effects = Vec::new();
    let mut decisions = Vec::new();
    for group in input.groups {
        validate_group(&group.group)?;
        recover_group(
            &mut next,
            &mut effects,
            &mut decisions,
            group,
            input.generation,
            Strategy::LeastPing,
            "аварийный выбор по свежей доступности и истории сети",
        )?;
    }
    Ok(Transition {
        state: next,
        effects,
        decisions,
    })
}

pub fn confirm_route(state: ReducerState, input: ConfirmInput) -> Result<Transition, ReducerError> {
    ensure_generation(&state, input.generation)?;
    validate_group(&input.group)?;
    validate_route(&input.target)?;
    let mut next = state;
    next.now_ms = next.now_ms.max(input.now_ms);
    expire_cooldowns(&mut next);
    let entry = next.groups.entry(input.group.clone()).or_default();
    if let Some(pending) = entry.pending.as_ref() {
        if pending.target != input.target || pending.generation != input.generation {
            return Err(ReducerError::PromotionInProgress);
        }
    }
    if input.observed_before != input.previous {
        return Ok(single_decision_transition(
            &mut next,
            input.group,
            input.observed_before,
            Some(input.target),
            PromotionStatus::Superseded,
            "маршрут изменён параллельной операцией",
            Vec::new(),
        ));
    }
    if !input.target_reachable {
        return Ok(failed_transition(
            next,
            input.group,
            input.previous,
            input.target,
            PromotionStatus::PreflightFailed,
            "кандидат не прошёл предварительную проверку",
        ));
    }
    if !input.policy_context_valid {
        return restore_after_confirmation(next, input, true);
    }
    if input.apply_succeeded
        && input.observed_after.as_ref() == Some(&input.target)
        && input.post_check_succeeded
    {
        let entry = next
            .groups
            .get_mut(&input.group)
            .expect("group inserted above");
        entry.active = Some(input.target.clone());
        entry.vote = None;
        entry.pending = None;
        entry.last_status = Some(PromotionStatus::Confirmed);
        return Ok(single_decision_transition(
            &mut next,
            input.group,
            Some(input.target.clone()),
            Some(input.target),
            PromotionStatus::Confirmed,
            "маршрут подтверждён",
            Vec::new(),
        ));
    }
    restore_after_confirmation(next, input, false)
}

pub fn restore_promotion(
    state: ReducerState,
    input: RestoreInput,
) -> Result<Transition, ReducerError> {
    ensure_generation(&state, input.generation)?;
    validate_group(&input.group)?;
    validate_route(&input.target)?;
    let mut next = state;
    next.now_ms = next.now_ms.max(input.now_ms);
    expire_cooldowns(&mut next);
    // Clearing the first owned override may restore a genuinely empty selector.
    // None alone is not ownership proof; the adapter must confirm AlreadyPrevious.
    let confirmed_empty_restore = input.previous.is_none()
        && input.observed_route.is_none()
        && matches!(input.observation, RestoreObservation::AlreadyPrevious);
    if input.current_generation != input.generation
        || !input.running
        || (!confirmed_empty_restore
            && !matches!(input.observed_route.as_ref(), Some(route) if route == &input.target || Some(route) == input.previous.as_ref()))
    {
        let entry = next.groups.entry(input.group.clone()).or_default();
        entry.vote = None;
        entry.pending = None;
        entry.last_status = Some(PromotionStatus::Superseded);
        return Ok(single_decision_transition(
            &mut next,
            input.group,
            input.observed_route.or(input.previous),
            Some(input.target),
            PromotionStatus::Superseded,
            "смена сети или конфигурации опередила rollback",
            Vec::new(),
        ));
    }

    let status = match input.observation {
        RestoreObservation::Failed => {
            next.rollback_failed = true;
            PromotionStatus::RollbackFailed
        }
        RestoreObservation::AlreadyPrevious | RestoreObservation::NeedsRestore => {
            if matches!(input.observation, RestoreObservation::NeedsRestore) {
                let effect = Effect::RollbackRoute {
                    group: input.group.clone(),
                    target: input.previous.clone(),
                    generation: input.generation,
                };
                let transition = failed_transition_with_effect(
                    next,
                    input.group,
                    input.observed_route.clone().or(input.previous.clone()),
                    input.target,
                    if input.interrupted {
                        PromotionStatus::Interrupted
                    } else {
                        PromotionStatus::Rollback
                    },
                    "не удалось подтвердить новый маршрут, требуется rollback",
                    vec![effect],
                );
                return Ok(transition);
            }
            if input.interrupted {
                PromotionStatus::Interrupted
            } else {
                PromotionStatus::Rollback
            }
        }
    };
    let active = if status == PromotionStatus::RollbackFailed {
        input.observed_route.clone().or(input.previous.clone())
    } else {
        input.previous.clone()
    };
    Ok(failed_transition_with_active(
        next,
        input.group,
        active,
        input.target,
        status,
        if status == PromotionStatus::RollbackFailed {
            "rollback не подтверждён"
        } else {
            "предыдущий маршрут восстановлен"
        },
        Vec::new(),
    ))
}

fn recover_group(
    state: &mut ReducerState,
    effects: &mut Vec<Effect>,
    decisions: &mut Vec<GroupDecision>,
    input: RecoveryGroup,
    generation: Generation,
    strategy: Strategy,
    reason: &str,
) -> Result<(), ReducerError> {
    validate_route(&input.active)?;
    let entry = state.groups.entry(input.group.clone()).or_default();
    if entry.active.as_ref() != Some(&input.active) {
        entry.active = Some(input.active.clone());
        entry.vote = None;
        entry.pending = None;
    }
    if entry.pending.is_some() {
        decisions.push(GroupDecision {
            group: input.group,
            active: Some(input.active),
            candidate: None,
            status: PromotionStatus::Checking,
            strategy: Some(strategy),
            reason: "подтверждение маршрута уже запланировано".into(),
            retry_at_ms: None,
        });
        return Ok(());
    }
    if input.active_reachable {
        set_status(state, &input.group, PromotionStatus::Recovered);
        decisions.push(GroupDecision {
            group: input.group,
            active: Some(input.active),
            candidate: None,
            status: PromotionStatus::Recovered,
            strategy: Some(strategy),
            reason: "действующий маршрут снова доступен".into(),
            retry_at_ms: None,
        });
        return Ok(());
    }

    effects.push(Effect::Reconnect {
        group: input.group.clone(),
        candidate: input.active.clone(),
        generation,
    });
    let target = input
        .candidates
        .into_iter()
        .filter(|candidate| candidate.reachable && candidate.route != input.active)
        .filter(|candidate| cooldown_at(state, &input.group, &candidate.route).is_none())
        .min_by_key(|candidate| (candidate.rank, candidate.route.clone()))
        .map(|candidate| candidate.route);
    let Some(target) = target else {
        set_status(state, &input.group, PromotionStatus::Unavailable);
        decisions.push(GroupDecision {
            group: input.group,
            active: Some(input.active),
            candidate: None,
            status: PromotionStatus::Unavailable,
            strategy: Some(strategy),
            reason: "доступный резерв не подтверждён".into(),
            retry_at_ms: None,
        });
        return Ok(());
    };
    state
        .groups
        .get_mut(&input.group)
        .expect("group inserted above")
        .pending = Some(PendingPromotion {
        target: target.clone(),
        previous: Some(input.active.clone()),
        generation,
    });
    set_status(state, &input.group, PromotionStatus::Checking);
    effects.push(Effect::ConfirmRoute {
        group: input.group.clone(),
        target: target.clone(),
        previous: Some(input.active.clone()),
        generation,
    });
    decisions.push(GroupDecision {
        group: input.group,
        active: Some(input.active),
        candidate: Some(target),
        status: PromotionStatus::Checking,
        strategy: Some(strategy),
        reason: reason.into(),
        retry_at_ms: None,
    });
    Ok(())
}

fn restore_after_confirmation(
    state: ReducerState,
    input: ConfirmInput,
    interrupted: bool,
) -> Result<Transition, ReducerError> {
    let observation = if input.observed_after == input.previous {
        RestoreObservation::AlreadyPrevious
    } else if input.observed_after.as_ref() == Some(&input.target) {
        RestoreObservation::NeedsRestore
    } else {
        let mut next = state;
        return Ok(single_decision_transition(
            &mut next,
            input.group,
            input.observed_after,
            Some(input.target),
            PromotionStatus::Superseded,
            "после смены не получен ожидаемый маршрут",
            Vec::new(),
        ));
    };
    restore_promotion(
        state,
        RestoreInput {
            generation: input.generation,
            current_generation: input.generation,
            now_ms: input.now_ms,
            group: input.group,
            target: input.target,
            previous: input.previous,
            running: true,
            observed_route: input.observed_after,
            observation,
            interrupted,
        },
    )
}

fn failed_transition(
    state: ReducerState,
    group: GroupId,
    previous: Option<RouteId>,
    target: RouteId,
    status: PromotionStatus,
    reason: &str,
) -> Transition {
    failed_transition_with_active(state, group, previous, target, status, reason, Vec::new())
}

fn failed_transition_with_effect(
    mut state: ReducerState,
    group: GroupId,
    active: Option<RouteId>,
    target: RouteId,
    status: PromotionStatus,
    reason: &str,
    mut effects: Vec<Effect>,
) -> Transition {
    let retry_at_ms = state.now_ms.saturating_add(state.cooldown_ms.max(1));
    state
        .cooldowns
        .insert((group.clone(), target.clone()), Cooldown { retry_at_ms });
    let entry = state.groups.entry(group.clone()).or_default();
    entry.active = active.clone();
    entry.vote = None;
    entry.pending = None;
    entry.last_status = Some(status);
    effects.push(Effect::CooldownStarted {
        group: group.clone(),
        target: target.clone(),
        retry_at_ms,
    });
    let decision = GroupDecision {
        group,
        active,
        candidate: Some(target),
        status,
        strategy: None,
        reason: reason.into(),
        retry_at_ms: Some(retry_at_ms),
    };
    Transition {
        state,
        effects,
        decisions: vec![decision],
    }
}

fn failed_transition_with_active(
    state: ReducerState,
    group: GroupId,
    active: Option<RouteId>,
    target: RouteId,
    status: PromotionStatus,
    reason: &str,
    effects: Vec<Effect>,
) -> Transition {
    failed_transition_with_effect(state, group, active, target, status, reason, effects)
}

fn single_decision_transition(
    state: &mut ReducerState,
    group: GroupId,
    active: Option<RouteId>,
    candidate: Option<RouteId>,
    status: PromotionStatus,
    reason: &str,
    effects: Vec<Effect>,
) -> Transition {
    let entry = state.groups.entry(group.clone()).or_default();
    entry.active = active.clone();
    entry.vote = None;
    entry.pending = None;
    entry.last_status = Some(status);
    Transition {
        state: state.clone(),
        effects,
        decisions: vec![GroupDecision {
            group,
            active,
            candidate,
            status,
            strategy: None,
            reason: reason.into(),
            retry_at_ms: None,
        }],
    }
}

fn decision(
    input: &RoundGroup,
    candidate: Option<RouteId>,
    status: PromotionStatus,
    reason: &str,
    retry_at_ms: Option<u64>,
) -> GroupDecision {
    GroupDecision {
        group: input.group.clone(),
        active: input.active.clone(),
        candidate,
        status,
        strategy: Some(input.strategy),
        reason: reason.into(),
        retry_at_ms,
    }
}

fn set_status(state: &mut ReducerState, group: &str, status: PromotionStatus) {
    state
        .groups
        .entry(group.to_owned())
        .or_default()
        .last_status = Some(status);
}

fn cooldown_at(state: &ReducerState, group: &str, route: &str) -> Option<u64> {
    state
        .cooldowns
        .get(&(group.to_owned(), route.to_owned()))
        .map(|cooldown| cooldown.retry_at_ms)
        .filter(|retry_at_ms| *retry_at_ms > state.now_ms)
}

fn expire_cooldowns(state: &mut ReducerState) {
    let now = state.now_ms;
    state
        .cooldowns
        .retain(|_, cooldown| cooldown.retry_at_ms > now);
}

fn ensure_generation(state: &ReducerState, actual: Generation) -> Result<(), ReducerError> {
    if state.generation != actual {
        return Err(ReducerError::StaleGeneration {
            expected: state.generation,
            actual,
        });
    }
    Ok(())
}

fn validate_group(group: &str) -> Result<(), ReducerError> {
    if group.is_empty() {
        Err(ReducerError::InvalidInput("group must not be empty"))
    } else {
        Ok(())
    }
}

fn validate_route(route: &str) -> Result<(), ReducerError> {
    if route.is_empty() {
        Err(ReducerError::InvalidInput("route must not be empty"))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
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
}
