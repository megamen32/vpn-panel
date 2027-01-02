//! Which regional exit a gateway group uses.
//!
//! A healthy exit stays. It is left when it fails, when its country is not
//! admitted, or when another exit is better by the shared rule in `gain` for
//! several rounds in a row. A group that keeps its address asks for more.

use super::*;
use crate::gain::{
    compare_speed, seen_better, speed_worth_moving, time_worth_moving, wanted_gain, Better,
    ANSWER_NOISE_MS, ROUNDS_IN_A_ROW,
};

const DEFAULT_LATENCY_MS: u32 = 10_000;
const MAX_GAIN: u16 = 1_000;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegionalRequest {
    pub schema_version: u32,
    pub now_ms: u64,
    pub context: String,
    pub current: Option<String>,
    pub candidates: Vec<RegionalCandidate>,
    #[serde(default)]
    pub policy: RegionalPolicy,
    pub state: Option<RegionalState>,
}

/// One measurement of an exit. `country` is where the Internet saw it leave,
/// never what the exit is called.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegionalCandidate {
    pub id: String,
    pub ok: Option<bool>,
    pub checked_at_ms: Option<u64>,
    pub latency_ms: Option<u32>,
    /// A complete download through this exact leaf, from this observation only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_mbps: Option<f64>,
    /// A valid but unfinished download only bounds the active path from above.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_ceiling_mbps: Option<f64>,
    #[serde(default)]
    pub country: Option<String>,
    /// A higher tier is a reserve: it serves only while no lower one can.
    #[serde(default)]
    pub tier: u8,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RegionalPolicy {
    /// The group keeps its address: it moves only to a several times better exit.
    pub sticky: bool,
    /// Use the shared MaxSpeed rule. Missing speed cannot move a healthy exit.
    pub prefer_speed: bool,
    /// The person's own gain in percent, before the one that `sticky` implies.
    pub switch_gain_percent: Option<u16>,
    pub min_success_streak: u16,
    pub failure_streak_to_switch: u16,
    pub improvement_success_streak: u16,
    pub max_observation_age_ms: u64,
    pub guard: Option<CountryGuard>,
}

/// Traffic that must never leave from these countries. An exit whose country
/// is unknown is not admitted, and without an admitted exit the group goes to
/// `blocked`, an exit that lets nothing out.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CountryGuard {
    pub deny_countries: Vec<String>,
    pub blocked: String,
}

impl Default for RegionalPolicy {
    fn default() -> Self {
        Self {
            sticky: true,
            prefer_speed: false,
            switch_gain_percent: None,
            min_success_streak: 1,
            failure_streak_to_switch: 1,
            improvement_success_streak: ROUNDS_IN_A_ROW,
            max_observation_age_ms: 180_000,
            guard: None,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegionalLaneState {
    pub err_streak: u16,
    pub ok_streak: u16,
    pub last_checked_at_ms: Option<u64>,
    pub last_ok: Option<bool>,
    pub country: Option<SeenCountry>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SeenCountry {
    pub code: String,
    pub at_ms: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionReservation {
    pub current: Option<String>,
    pub target: String,
    pub checked_at_ms: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegionalState {
    pub context: String,
    pub observed_current: Option<String>,
    pub lanes: BTreeMap<String, RegionalLaneState>,
    pub all_fail_rounds: u32,
    pub last_round_ms: Option<u64>,
    pub last_selection: Option<SelectionReservation>,
    pub better: Option<Better>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RegionalAction {
    Hold,
    Select,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegionalPlan {
    pub schema_version: u32,
    pub action: RegionalAction,
    pub target: Option<String>,
    pub reason: String,
    pub state: RegionalState,
}

/// A fresh answer of one exit in this round.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Answer<'a> {
    id: &'a str,
    ok: bool,
    at_ms: u64,
    latency_ms: u32,
    speed_mbps: Option<f64>,
    speed_ceiling_mbps: Option<f64>,
    tier: u8,
}

/// What this round says before the reservation is checked.
struct Verdict {
    target: Option<(String, u64)>,
    reason: &'static str,
    better: Option<Better>,
}

fn country_code(value: &str) -> bool {
    value.len() == 2 && value.bytes().all(|c| c.is_ascii_uppercase())
}

fn valid_policy(policy: &RegionalPolicy) -> bool {
    let guard = policy.guard.as_ref().is_none_or(|guard| {
        valid_id(&guard.blocked)
            && !guard.deny_countries.is_empty()
            && guard.deny_countries.iter().all(|code| country_code(code))
    });
    guard
        && valid_age(policy.max_observation_age_ms)
        && valid_threshold(policy.min_success_streak)
        && valid_threshold(policy.failure_streak_to_switch)
        && valid_threshold(policy.improvement_success_streak)
        && policy
            .switch_gain_percent
            .is_none_or(|gain| gain <= MAX_GAIN)
}

fn valid_candidates(request: &RegionalRequest, ids: &BTreeSet<&str>) -> bool {
    let blocked = request.policy.guard.as_ref().map(|guard| &*guard.blocked);
    request.candidates.len() <= MAX_CANDIDATES
        && ids.len() == request.candidates.len()
        && ids.iter().all(|id| valid_id(id) && Some(*id) != blocked)
        && request.current.as_deref().is_none_or(valid_id)
}

fn valid_state(state: &RegionalState, now: u64) -> bool {
    let known = |id: &Option<String>| id.as_deref().is_none_or(valid_id);
    state.lanes.len() <= MAX_CANDIDATES
        && state.lanes.iter().all(|(id, lane)| {
            valid_id(id)
                && not_future(lane.last_checked_at_ms, now)
                && lane.country.as_ref().is_none_or(|seen| {
                    country_code(&seen.code) && not_future(Some(seen.at_ms), now)
                })
        })
        && not_future(state.last_round_ms, now)
        && known(&state.observed_current)
        && state.last_selection.as_ref().is_none_or(|selection| {
            valid_id(&selection.target)
                && not_future(Some(selection.checked_at_ms), now)
                && known(&selection.current)
        })
        && state.better.as_ref().is_none_or(|better| {
            valid_id(&better.target) && not_future(Some(better.checked_at_ms), now)
        })
}

/// The saved state of this same context, or an empty one.
fn starting_state(request: &RegionalRequest) -> RegionalState {
    match &request.state {
        Some(state) if state.context == request.context => state.clone(),
        _ => RegionalState {
            context: request.context.clone(),
            observed_current: request.current.clone(),
            lanes: BTreeMap::new(),
            all_fail_rounds: 0,
            last_round_ms: None,
            last_selection: None,
            better: None,
        },
    }
}

/// The history of one exit after a new measurement, and its answer when that
/// is fresh and agrees with what is known for the same moment.
fn observe<'a>(
    lane: &RegionalLaneState,
    candidate: &'a RegionalCandidate,
    now: u64,
    max_age: u64,
) -> (RegionalLaneState, Option<Answer<'a>>) {
    let mut next = lane.clone();
    let observation = Observation {
        ok: candidate.ok,
        checked_at_ms: candidate.checked_at_ms,
    };
    let Some((ok, at)) = observation.fresh(now, max_age) else {
        // A missing, future or stale one cannot revive an earlier success.
        let at = candidate.checked_at_ms;
        if at.is_some_and(|at| at > 0 && at <= now && newer(at, lane.last_checked_at_ms)) {
            next.last_checked_at_ms = at;
            next.last_ok = None;
            next.ok_streak = 0;
            next.err_streak = 0;
        }
        return (next, None);
    };
    if lane.last_checked_at_ms.is_some_and(|last| at < last) {
        return (next, None);
    }
    if newer(at, lane.last_checked_at_ms) {
        next.last_checked_at_ms = Some(at);
        next.last_ok = Some(ok);
        next.ok_streak = if ok {
            lane.ok_streak.saturating_add(1)
        } else {
            0
        };
        next.err_streak = if ok {
            0
        } else {
            lane.err_streak.saturating_add(1)
        };
        if let Some(code) = candidate.country.clone().filter(|code| country_code(code)) {
            next.country = Some(SeenCountry { code, at_ms: at });
        }
    }
    // Conflicting replays of one moment are unknown, not a second result.
    let answer = (next.last_ok == Some(ok)).then_some(Answer {
        id: candidate.id.as_str(),
        ok,
        at_ms: at,
        latency_ms: candidate
            .latency_ms
            .unwrap_or(DEFAULT_LATENCY_MS)
            .min(MAX_LATENCY_MS),
        speed_mbps: candidate.speed_mbps,
        speed_ceiling_mbps: candidate.speed_ceiling_mbps,
        tier: candidate.tier,
    });
    (next, answer)
}

/// Whether the traffic of this group may leave through the exit.
fn admitted(lane: Option<&RegionalLaneState>, policy: &RegionalPolicy, now: u64) -> bool {
    let Some(guard) = &policy.guard else {
        return true;
    };
    lane.and_then(|lane| lane.country.as_ref())
        .is_some_and(|seen| {
            now.checked_sub(seen.at_ms)
                .is_some_and(|age| age <= policy.max_observation_age_ms)
                && !guard.deny_countries.contains(&seen.code)
        })
}

fn decide(
    request: &RegionalRequest,
    state: &RegionalState,
    answers: &[Answer],
    ids: &BTreeSet<&str>,
    previous_round: Option<u64>,
) -> Verdict {
    let policy = &request.policy;
    let hold = |reason| Verdict {
        target: None,
        reason,
        better: None,
    };
    let select = |target: &str, at_ms, reason| Verdict {
        target: Some((target.to_owned(), at_ms)),
        reason,
        better: None,
    };
    let allowed = |id: &str| admitted(state.lanes.get(id), policy, request.now_ms);
    let best = answers
        .iter()
        .filter(|answer| answer.ok && allowed(answer.id))
        .filter(|answer| state.lanes[answer.id].ok_streak >= policy.min_success_streak)
        .min_by(|a, b| {
            a.tier
                .cmp(&b.tier)
                .then_with(|| {
                    if policy.prefer_speed {
                        compare_speed(a.speed_mbps, b.speed_mbps)
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                .then_with(|| (a.latency_ms, a.id).cmp(&(b.latency_ms, b.id)))
        });
    let current = request.current.as_deref();
    let blocked = policy.guard.as_ref().map(|guard| guard.blocked.as_str());
    let refused = current.filter(|current| Some(*current) != blocked && !allowed(current));
    let Some(best) = best else {
        let all_failed = !request.candidates.is_empty()
            && answers.len() == request.candidates.len()
            && answers.iter().all(|answer| !answer.ok);
        return match (refused, blocked) {
            (Some(_), Some(blocked)) => select(
                blocked,
                request.now_ms,
                "no_admitted_country_traffic_blocked",
            ),
            _ if current.is_some() && current == blocked => hold("still_no_admitted_country"),
            _ if all_failed => hold("all_routes_unavailable_preserve_selection"),
            _ => hold("no_verified_candidate"),
        };
    };
    let Some(current) = current else {
        return select(best.id, best.at_ms, "initial_verified_selection");
    };
    if Some(current) == blocked {
        return select(best.id, best.at_ms, "admitted_country_confirmed");
    }
    if !ids.contains(current) {
        return select(best.id, best.at_ms, "active_removed_from_topology");
    }
    if refused.is_some() {
        return select(best.id, best.at_ms, "active_country_not_admitted");
    }
    let Some(active) = answers.iter().find(|answer| answer.id == current) else {
        return hold("active_evidence_unknown_or_unconfirmed");
    };
    if !active.ok {
        return if state.lanes[current].err_streak >= policy.failure_streak_to_switch {
            select(best.id, best.at_ms, "active_failed_verified_reserve")
        } else {
            hold("active_evidence_unknown_or_unconfirmed")
        };
    }
    if active.tier > best.tier {
        return select(best.id, best.at_ms, "reserve_no_longer_needed");
    }
    let gain = wanted_gain(policy.switch_gain_percent, policy.sticky);
    let worth = if policy.prefer_speed {
        speed_worth_moving(
            active.speed_mbps.or(active.speed_ceiling_mbps),
            best.speed_mbps,
            gain,
        )
    } else {
        time_worth_moving(
            f64::from(active.latency_ms),
            f64::from(best.latency_ms),
            ANSWER_NOISE_MS,
            gain,
        )
    };
    if current == best.id || active.tier < best.tier || !worth {
        return hold("healthy_active_kept");
    }
    if policy.prefer_speed
        && (!newer(active.at_ms, previous_round) || !newer(best.at_ms, previous_round))
    {
        return Verdict {
            target: None,
            reason: "improvement_awaits_fresh_pair",
            better: state.better.clone(),
        };
    }
    let better = seen_better(state.better.as_ref(), best.id, best.at_ms);
    if better.rounds >= policy.improvement_success_streak {
        select(best.id, best.at_ms, "confirmed_material_improvement")
    } else {
        Verdict {
            target: None,
            reason: "improvement_awaits_next_round",
            better: Some(better),
        }
    }
}

pub(super) fn regional(request: &RegionalRequest) -> Result<RegionalPlan, PlanError> {
    validate_common(request.schema_version, &request.context)?;
    let policy = &request.policy;
    if !valid_policy(policy) {
        return Err(PlanError::Policy);
    }
    let ids: BTreeSet<_> = request
        .candidates
        .iter()
        .map(|candidate| candidate.id.as_str())
        .collect();
    if !valid_candidates(request, &ids) {
        return Err(PlanError::Candidates);
    }
    let mut state = starting_state(request);
    if !valid_state(&state, request.now_ms) {
        return Err(PlanError::State);
    }
    state.lanes.retain(|id, _| ids.contains(id.as_str()));
    if state.observed_current != request.current {
        state.observed_current = request.current.clone();
        state.last_selection = None;
        state.better = None;
    }
    let mut answers = Vec::new();
    for candidate in &request.candidates {
        let lane = state.lanes.entry(candidate.id.clone()).or_default();
        let (next, answer) = observe(
            lane,
            candidate,
            request.now_ms,
            policy.max_observation_age_ms,
        );
        *lane = next;
        answers.extend(answer);
    }
    let previous_round = state.last_round_ms;
    let round = answers.iter().map(|answer| answer.at_ms).max();
    if let Some(at) = round.filter(|at| newer(*at, state.last_round_ms)) {
        state.last_round_ms = Some(at);
        if answers.iter().any(|answer| answer.ok) {
            state.all_fail_rounds = 0;
        } else if answers.len() == request.candidates.len() {
            state.all_fail_rounds = state.all_fail_rounds.saturating_add(1);
        }
    }
    let Verdict {
        target,
        reason,
        better,
    } = decide(request, &state, &answers, &ids, previous_round);
    state.better = better;
    // The same evidence never orders the same move twice.
    let repeated = target.as_ref().is_some_and(|(target, at)| {
        state.last_selection.as_ref().is_some_and(|last| {
            last.current == request.current && last.target == *target && *at <= last.checked_at_ms
        })
    });
    let (action, target, reason) = match target {
        Some(_) if repeated => (RegionalAction::Hold, None, "awaiting_selection_readback"),
        Some((target, checked_at_ms)) => {
            state.last_selection = Some(SelectionReservation {
                current: request.current.clone(),
                target: target.clone(),
                checked_at_ms,
            });
            (RegionalAction::Select, Some(target), reason)
        }
        None => (RegionalAction::Hold, None, reason),
    };
    Ok(RegionalPlan {
        schema_version: 1,
        action,
        target,
        reason: reason.into(),
        state,
    })
}
