//! One function that runs the automatic choice of routes.
//!
//! `advance` takes the state and an event and returns the new state, the
//! switches to carry out and what to tell the person. The caller observes,
//! carries out and reports back with the next event; it decides nothing.

use crate::route_choice::{
    candidate_admitted, needs_sticky_override, proposed_target, quality, round_input_for,
    GroupRound, Quality, Sample,
};
use crate::route_gain::{explain, Why};
use bez_domain::macos_reducer::{
    confirm_route, round, ConfirmInput, Effect, Generation, GroupId, PromotionStatus, ReducerError,
    ReducerState, RoundInput, RouteId,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub type State = ReducerState;

const PINNED: &str = "Закрепляем проверенный текущий маршрут для сохранения IP";

/// How long a route is distrusted after a failure and how long a vote lasts,
/// until the first event sets the values of the real context. A vote lives as
/// long as the planners on the gateway keep theirs.
const INITIAL_MS: u64 = bez_domain::gain::VOTE_TTL_MS;

pub fn initial() -> State {
    State::new(Generation(0), INITIAL_MS, INITIAL_MS)
}

/// How a switch ended, read back from the engine.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    Confirmed,
    PreflightFailed,
    Superseded,
    RolledBack,
    RollbackFailed,
}

impl Outcome {
    pub const fn wire(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::PreflightFailed => "preflight-failed",
            Self::Superseded => "superseded",
            Self::RolledBack => "rollback",
            Self::RollbackFailed => "rollback-failed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Measured {
    pub round: GroupRound,
    pub samples: Vec<Sample>,
}

/// One set of samples for selectors with the same effective measurement scope.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MeasuredTogether {
    pub measured: Measured,
    pub aliases: Vec<GroupId>,
}

/// One route change that the caller carries out and then reports.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Switch {
    pub group: GroupId,
    pub target: RouteId,
    pub previous: Option<RouteId>,
    /// The route stays; only its automatic choice becomes a fixed one.
    pub pinned: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "event",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Event {
    /// The network, the settings or the engine is another one now. What was
    /// learned before does not apply.
    ContextChanged { cooldown_ms: u64, vote_ttl_ms: u64 },
    /// A switch that a crash had interrupted was undone, or could not be.
    Restored { failed: bool },
    /// Fresh measurements of some groups.
    Measured { at_ms: u64, groups: Vec<Measured> },
    /// Fresh measurements shared by equivalent selectors.
    MeasuredTogether {
        at_ms: u64,
        groups: Vec<MeasuredTogether>,
    },
    /// No time or permission was left for this switch in this round.
    Postponed { group: GroupId },
    /// A switch ended.
    Switched {
        at_ms: u64,
        switch: Switch,
        outcome: Outcome,
        observed: Option<RouteId>,
    },
}

/// What the person sees about one group.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Decision {
    pub active: Option<RouteId>,
    pub candidate: Option<RouteId>,
    pub status: &'static str,
    pub reason: String,
    pub why: Why,
    pub retry_at_unix_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Step {
    pub state: State,
    pub switches: Vec<Switch>,
    pub decisions: BTreeMap<GroupId, Decision>,
}

pub fn advance(state: &State, event: &Event) -> Result<Step, ReducerError> {
    match event {
        Event::ContextChanged {
            cooldown_ms,
            vote_ttl_ms,
        } => Ok(quiet(State::new(
            Generation(state.generation.0.wrapping_add(1)),
            *cooldown_ms,
            *vote_ttl_ms,
        ))),
        Event::Restored { failed } => Ok(quiet(State {
            rollback_failed: *failed,
            ..state.clone()
        })),
        // An unfinished rollback stops every new switch until it is repaired.
        Event::Measured { .. } | Event::MeasuredTogether { .. } if state.rollback_failed => {
            Ok(quiet(state.clone()))
        }
        Event::Measured { at_ms, groups } => measured(state, *at_ms, groups),
        Event::MeasuredTogether { at_ms, groups } => measured_together(state, *at_ms, groups),
        Event::Postponed { group } => Ok(quiet(with_group(state, group, |entry| {
            entry.pending = None;
        }))),
        Event::Switched {
            at_ms,
            switch,
            outcome,
            observed,
        } => Ok(quiet(switched(
            state,
            *at_ms,
            switch,
            *outcome,
            observed.as_ref(),
        ))),
    }
}

fn quiet(state: State) -> Step {
    Step {
        state,
        switches: Vec::new(),
        decisions: BTreeMap::new(),
    }
}

fn with_group(
    state: &State,
    group: &str,
    change: impl FnOnce(&mut bez_domain::macos_reducer::GroupState),
) -> State {
    let mut next = state.clone();
    if let Some(entry) = next.groups.get_mut(group) {
        change(entry);
    }
    next
}

fn without_group(state: &State, group: &str) -> State {
    let mut next = state.clone();
    next.groups.remove(group);
    next
}

/// A failed switch or a pending vote can make selectors with the same
/// settings temporarily need different decisions. Never share that history
/// across selectors: only reuse a decision when their live histories agree.
fn same_history(state: &State, left: &str, right: &str, now: u64) -> bool {
    let entry = |name| {
        let mut group = state.groups.get(name).cloned().unwrap_or_default();
        group.pending = None;
        group
    };
    let cooldowns = |name| {
        state
            .cooldowns
            .iter()
            .filter(move |((group, _), value)| group == name && value.retry_at_ms > now)
            .map(|((_, route), value)| (route, value))
    };
    entry(left) == entry(right) && cooldowns(left).eq(cooldowns(right))
}

fn measured_together(
    state: &State,
    at_ms: u64,
    groups: &[MeasuredTogether],
) -> Result<Step, ReducerError> {
    let mut names = BTreeSet::new();
    let mut representatives = Vec::new();
    let mut aliases = BTreeMap::<String, Vec<&str>>::new();
    for cohort in groups {
        let mut buckets: Vec<&str> = Vec::new();
        for group in std::iter::once(cohort.measured.round.group.as_str())
            .chain(cohort.aliases.iter().map(String::as_str))
        {
            if group.is_empty() || !names.insert(group) {
                return Err(ReducerError::InvalidInput(
                    "shared groups must be named once",
                ));
            }
            if let Some(&representative) = buckets
                .iter()
                .find(|&&name| same_history(state, name, group, at_ms.max(state.now_ms)))
            {
                aliases
                    .entry(representative.into())
                    .or_default()
                    .push(group);
            } else {
                buckets.push(group);
                let mut row = cohort.measured.clone();
                row.round.group = group.into();
                representatives.push(row);
            }
        }
    }
    let mut step = measured(state, at_ms, &representatives)?;
    for (representative, names) in &aliases {
        let decision = step.decisions.get(representative).cloned();
        let entry = step.state.groups.get(representative).cloned();
        for &name in names {
            if let Some(decision) = &decision {
                step.decisions.insert(name.into(), decision.clone());
            }
            if let Some(entry) = &entry {
                step.state.groups.insert(name.into(), entry.clone());
            }
        }
    }
    step.switches = step
        .switches
        .into_iter()
        .flat_map(|switch| {
            let copies = aliases
                .get(&switch.group)
                .into_iter()
                .flatten()
                .map(|name| Switch {
                    group: (*name).into(),
                    ..switch.clone()
                })
                .collect::<Vec<_>>();
            std::iter::once(switch).chain(copies)
        })
        .collect();
    Ok(step)
}

fn measured(state: &State, at_ms: u64, groups: &[Measured]) -> Result<Step, ReducerError> {
    // Rounds never overlap, so a proposal that is still open here belongs to a
    // round that was interrupted.
    let ready = groups.iter().fold(settled(state), |state, row| {
        without_stale_vote(state, &row.round, &row.samples, at_ms)
    });
    let pins = groups
        .iter()
        .filter_map(|row| {
            needs_sticky_override(&row.round, &row.samples, at_ms).map(|target| Switch {
                group: row.round.group.clone(),
                previous: Some(target.clone()),
                target,
                pinned: true,
            })
        })
        .collect::<Vec<_>>();
    let inputs = groups
        .iter()
        .filter(|row| pins.iter().all(|pin| pin.group != row.round.group))
        .map(|row| (row, round_input_for(&row.round, &row.samples, at_ms)))
        .collect::<Vec<_>>();
    let unknown = inputs.iter().filter_map(|(row, input)| {
        input.as_ref().err().map(|reason| {
            (
                row.round.group.clone(),
                Decision {
                    active: None,
                    candidate: None,
                    status: "unknown",
                    reason: reason.clone(),
                    why: Why::new("unmeasured", reason.clone()),
                    retry_at_unix_ms: None,
                },
            )
        })
    });
    let pinned = pins.iter().map(|pin| {
        (
            pin.group.clone(),
            Decision {
                active: Some(pin.target.clone()),
                candidate: Some(pin.target.clone()),
                status: status_name(PromotionStatus::Checking),
                reason: PINNED.into(),
                why: Why::new("held", PINNED),
                retry_at_unix_ms: None,
            },
        )
    });
    let mut decisions = unknown.chain(pinned).collect::<BTreeMap<_, _>>();
    let known = inputs
        .iter()
        .filter_map(|(_, input)| input.as_ref().ok().cloned())
        .collect::<Vec<_>>();
    if known.is_empty() {
        return Ok(Step {
            state: ready,
            switches: ordered(pins, groups, at_ms),
            decisions,
        });
    }
    // A failed or missing direct probe breaks the confirmation streak.
    let ready = inputs.iter().fold(ready, |state, (row, input)| {
        let active_relay = row.samples.iter().any(|sample| {
            Some(&sample.endpoint) == row.round.active.as_ref()
                && matches!(sample.path, Some(crate::route_choice::ExitPath::Relay(_)))
        });
        if active_relay && input.as_ref().is_ok_and(|group| group.candidate.is_none()) {
            with_group(&state, &row.round.group, |entry| entry.vote = None)
        } else {
            state
        }
    });
    let generation = ready.generation;
    let transition = round(
        ready,
        RoundInput {
            generation,
            now_ms: at_ms,
            groups: known,
        },
    )?;
    decisions.extend(transition.decisions.into_iter().map(|value| {
        let why = groups
            .iter()
            .find(|row| row.round.group == value.group)
            .map(|row| {
                explain(
                    row.round.active.as_deref(),
                    value.candidate.as_deref(),
                    &row.samples,
                    &row.round.policy,
                    at_ms,
                )
            })
            .unwrap_or_else(|| Why::new("unmeasured", value.reason.clone()));
        (
            value.group,
            Decision {
                why,
                active: value.active,
                candidate: value.candidate,
                status: status_name(value.status),
                reason: value.reason,
                retry_at_unix_ms: value.retry_at_ms,
            },
        )
    }));
    let planned = transition
        .effects
        .into_iter()
        .filter_map(|effect| match effect {
            Effect::ConfirmRoute {
                group,
                target,
                previous,
                ..
            } => Some(Switch {
                group,
                target,
                previous,
                pinned: false,
            }),
            _ => None,
        })
        .chain(pins)
        .collect();
    Ok(Step {
        state: transition.state,
        switches: ordered(planned, groups, at_ms),
        decisions,
    })
}

fn settled(state: &State) -> State {
    let mut next = state.clone();
    for entry in next.groups.values_mut() {
        entry.pending = None;
    }
    next
}

/// A route leaves only after it failed or lagged far behind in rounds that
/// follow each other, for every group: a round without the gain forgets the vote.
fn without_stale_vote(state: State, group: &GroupRound, samples: &[Sample], now: u64) -> State {
    let failed = group
        .active
        .as_ref()
        .and_then(|active| samples.iter().find(|row| &row.endpoint == active))
        .is_some_and(|row| quality(row, &group.policy) == Quality::Fail);
    let wanted = group
        .active
        .as_deref()
        .is_some_and(|active| proposed_target(active, samples, &group.policy, now).is_some());
    // A round in which nobody answered compared nothing: the row is broken.
    let compared = samples.iter().any(|row| row.reachable);
    if compared && (failed || wanted) {
        return state;
    }
    with_group(&state, &group.group, |entry| entry.vote = None)
}

/// A group with a country guard and no route yet is closed until its first
/// switch, so it goes first. Give stalled routes the next slots before
/// routine startup and performance changes use the two-switch budget.
fn ordered(mut switches: Vec<Switch>, groups: &[Measured], now: u64) -> Vec<Switch> {
    switches.sort_by_key(|switch| {
        let Some(row) = groups.iter().find(|row| row.round.group == switch.group) else {
            return 2;
        };
        if row.round.active.is_none()
            && row.round.policy.egress_guard.is_some()
            && row.samples.iter().any(|sample| {
                sample.endpoint == switch.target
                    && sample.reachable
                    && candidate_admitted(sample, &row.round.policy, now)
            })
        {
            0
        } else if row
            .samples
            .iter()
            .any(|sample| row.round.active.as_ref() == Some(&sample.endpoint) && !sample.reachable)
        {
            1
        } else {
            2
        }
    });
    switches
}

fn switched(
    state: &State,
    at_ms: u64,
    switch: &Switch,
    outcome: Outcome,
    observed: Option<&RouteId>,
) -> State {
    let failed = outcome == Outcome::RollbackFailed;
    if switch.pinned || outcome == Outcome::Superseded {
        return State {
            rollback_failed: state.rollback_failed || failed,
            ..without_group(state, &switch.group)
        };
    }
    let confirmed = outcome == Outcome::Confirmed;
    let next = confirm_route(
        state.clone(),
        ConfirmInput {
            generation: state.generation,
            now_ms: at_ms,
            group: switch.group.clone(),
            target: switch.target.clone(),
            previous: switch.previous.clone(),
            observed_before: switch.previous.clone(),
            target_reachable: outcome != Outcome::PreflightFailed,
            apply_succeeded: confirmed,
            observed_after: if confirmed {
                observed.cloned()
            } else {
                switch.previous.clone()
            },
            post_check_succeeded: confirmed,
            policy_context_valid: true,
        },
    )
    .map_or_else(|_| state.clone(), |transition| transition.state);
    if !failed {
        return next;
    }
    State {
        rollback_failed: true,
        ..with_group(&next, &switch.group, |entry| {
            entry.pending = None;
            entry.vote = None;
            entry.last_status = Some(PromotionStatus::RollbackFailed);
        })
    }
}

const fn status_name(status: PromotionStatus) -> &'static str {
    match status {
        PromotionStatus::Hold => "hold",
        PromotionStatus::ConfirmNext => "confirm-next",
        PromotionStatus::Checking => "checking",
        PromotionStatus::Cooldown => "cooldown",
        PromotionStatus::Recovered => "recovered",
        PromotionStatus::Confirmed => "confirmed",
        PromotionStatus::PreflightFailed => "preflight-failed",
        PromotionStatus::Superseded => "superseded",
        PromotionStatus::Interrupted => "interrupted",
        PromotionStatus::Rollback => "rollback",
        PromotionStatus::RollbackFailed => "rollback-failed",
        PromotionStatus::Unavailable => "unavailable",
    }
}

#[cfg(test)]
#[path = "control_tests.rs"]
mod tests;
