//! Pure infrastructure decisions. Adapters own observations, locks, persistence and effects.
//! Returned state must be saved before applying an intent; an intent never claims an effect succeeded.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

const MAX_CANDIDATES: usize = 32;
const MAX_LATENCY_MS: u32 = 30_000;
const DEFAULT_LATENCY_MS: u32 = 10_000;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "family", rename_all = "snake_case")]
pub enum InfrastructurePlanRequest {
    Regional(RegionalRequest),
    OrderedLane(OrderedLaneRequest),
    LocalRepair(LocalRepairRequest),
    DualEdge(DualEdgeRequest),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "family", rename_all = "snake_case")]
pub enum InfrastructurePlan {
    Regional(RegionalPlan),
    OrderedLane(OrderedLanePlan),
    LocalRepair(LocalRepairPlan),
    DualEdge(DualEdgePlan),
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum PlanError {
    #[error("unsupported schema_version; expected 1")]
    Schema,
    #[error("invalid or empty context")]
    Context,
    #[error("invalid policy bounds")]
    Policy,
    #[error("invalid candidate identifier, count or duplicate")]
    Candidates,
    #[error("invalid saved state")]
    State,
}

/// A missing verdict or time is unknown. A future, zero or stale time is also unknown.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub ok: Option<bool>,
    pub checked_at_ms: Option<u64>,
}

impl Observation {
    fn fresh(&self, now: u64, max_age: u64) -> Option<(bool, u64)> {
        let at = self.checked_at_ms?;
        if at == 0 || now.checked_sub(at)? > max_age {
            return None;
        }
        self.ok.map(|ok| (ok, at))
    }
}

fn valid_text(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && value.bytes().all(|c| (32..127).contains(&c))
}
fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}
fn validate_common(schema_version: u32, context: &str) -> Result<(), PlanError> {
    if schema_version != 1 {
        return Err(PlanError::Schema);
    }
    if !valid_text(context) {
        return Err(PlanError::Context);
    }
    Ok(())
}
fn valid_age(age: u64) -> bool {
    (1..=3_600_000).contains(&age)
}
fn valid_threshold(value: u16) -> bool {
    (1..=1_000).contains(&value)
}
fn newer(at: u64, previous: Option<u64>) -> bool {
    previous.is_none_or(|last| at > last)
}
fn not_future(at: Option<u64>, now: u64) -> bool {
    at.is_none_or(|at| at > 0 && at <= now)
}

pub fn plan(request: &InfrastructurePlanRequest) -> Result<InfrastructurePlan, PlanError> {
    match request {
        InfrastructurePlanRequest::Regional(request) => {
            regional(request).map(InfrastructurePlan::Regional)
        }
        InfrastructurePlanRequest::OrderedLane(request) => {
            ordered_lane(request).map(InfrastructurePlan::OrderedLane)
        }
        InfrastructurePlanRequest::LocalRepair(request) => {
            local_repair(request).map(InfrastructurePlan::LocalRepair)
        }
        InfrastructurePlanRequest::DualEdge(request) => {
            dual_edge(request).map(InfrastructurePlan::DualEdge)
        }
    }
}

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

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegionalCandidate {
    pub id: String,
    pub ok: Option<bool>,
    pub checked_at_ms: Option<u64>,
    pub latency_ms: Option<u32>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RegionalPolicy {
    pub sticky: bool,
    pub min_success_streak: u16,
    pub failure_streak_to_switch: u16,
    pub improvement_success_streak: u16,
    pub improvement_ratio_num: u32,
    pub improvement_ratio_den: u32,
    pub max_observation_age_ms: u64,
}

impl Default for RegionalPolicy {
    fn default() -> Self {
        Self {
            sticky: true,
            min_success_streak: 1,
            failure_streak_to_switch: 1,
            improvement_success_streak: 2,
            improvement_ratio_num: 7,
            improvement_ratio_den: 10,
            max_observation_age_ms: 180_000,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegionalLaneState {
    pub ewma_ms: Option<u32>,
    pub err_streak: u16,
    pub ok_streak: u16,
    pub last_checked_at_ms: Option<u64>,
    pub last_ok: Option<bool>,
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

fn regional(request: &RegionalRequest) -> Result<RegionalPlan, PlanError> {
    validate_common(request.schema_version, &request.context)?;
    let policy = &request.policy;
    if !valid_age(policy.max_observation_age_ms)
        || !valid_threshold(policy.min_success_streak)
        || !valid_threshold(policy.failure_streak_to_switch)
        || !valid_threshold(policy.improvement_success_streak)
        || policy.improvement_ratio_num == 0
        || policy.improvement_ratio_num >= policy.improvement_ratio_den
        || policy.improvement_ratio_den > 10_000
    {
        return Err(PlanError::Policy);
    }
    let ids: BTreeSet<_> = request
        .candidates
        .iter()
        .map(|candidate| candidate.id.as_str())
        .collect();
    if request.candidates.len() > MAX_CANDIDATES
        || ids.len() != request.candidates.len()
        || ids.iter().any(|id| !valid_id(id))
        || request.current.as_deref().is_some_and(|id| !valid_id(id))
    {
        return Err(PlanError::Candidates);
    }
    let mut state = match &request.state {
        Some(state) if state.context == request.context => state.clone(),
        _ => RegionalState {
            context: request.context.clone(),
            observed_current: request.current.clone(),
            lanes: BTreeMap::new(),
            all_fail_rounds: 0,
            last_round_ms: None,
            last_selection: None,
        },
    };
    if state.lanes.len() > MAX_CANDIDATES
        || state.lanes.iter().any(|(id, lane)| {
            !valid_id(id)
                || lane.ewma_ms.is_some_and(|ms| ms > MAX_LATENCY_MS)
                || !not_future(lane.last_checked_at_ms, request.now_ms)
        })
        || !not_future(state.last_round_ms, request.now_ms)
        || state
            .observed_current
            .as_deref()
            .is_some_and(|id| !valid_id(id))
        || state.last_selection.as_ref().is_some_and(|selection| {
            !valid_id(&selection.target)
                || !not_future(Some(selection.checked_at_ms), request.now_ms)
                || selection.current.as_deref().is_some_and(|id| !valid_id(id))
        })
    {
        return Err(PlanError::State);
    }
    state.lanes.retain(|id, _| ids.contains(id.as_str()));
    if state.observed_current != request.current {
        state.observed_current = request.current.clone();
        state.last_selection = None;
    }
    let mut evidence = BTreeMap::new();
    let mut round_ms = None;
    for candidate in &request.candidates {
        let observation = Observation {
            ok: candidate.ok,
            checked_at_ms: candidate.checked_at_ms,
        };
        let fresh = observation.fresh(request.now_ms, policy.max_observation_age_ms);
        let lane = state.lanes.entry(candidate.id.clone()).or_default();
        // A missing/future/stale observation cannot resurrect a previous successful sample.
        if let Some((ok, at)) = fresh {
            if lane.last_checked_at_ms.is_some_and(|last| at < last) {
                continue;
            }
            if newer(at, lane.last_checked_at_ms) {
                lane.last_checked_at_ms = Some(at);
                lane.last_ok = Some(ok);
                if ok {
                    let latency = candidate
                        .latency_ms
                        .unwrap_or(DEFAULT_LATENCY_MS)
                        .min(MAX_LATENCY_MS);
                    lane.ewma_ms = Some(match lane.ewma_ms {
                        Some(previous) => (previous * 7 + latency * 3) / 10,
                        None => latency,
                    });
                    lane.err_streak = 0;
                    lane.ok_streak = lane.ok_streak.saturating_add(1);
                } else {
                    lane.ewma_ms = Some(
                        lane.ewma_ms
                            .unwrap_or(DEFAULT_LATENCY_MS)
                            .saturating_mul(3)
                            .min(MAX_LATENCY_MS),
                    );
                    lane.ok_streak = 0;
                    lane.err_streak = lane.err_streak.saturating_add(1);
                }
            }
            // Conflicting replays at the same timestamp are unknown, not a second result.
            if lane.last_ok == Some(ok) {
                evidence.insert(candidate.id.as_str(), (ok, at));
                round_ms = Some(round_ms.unwrap_or(0).max(at));
            }
        } else if candidate
            .checked_at_ms
            .is_some_and(|at| at > 0 && at <= request.now_ms && newer(at, lane.last_checked_at_ms))
        {
            lane.last_checked_at_ms = candidate.checked_at_ms;
            lane.last_ok = None;
            lane.ok_streak = 0;
            lane.err_streak = 0;
        }
    }
    let all_failed = !request.candidates.is_empty()
        && evidence.len() == request.candidates.len()
        && evidence.values().all(|(ok, _)| !ok);
    if let Some(at) = round_ms.filter(|at| newer(*at, state.last_round_ms)) {
        state.last_round_ms = Some(at);
        if all_failed {
            state.all_fail_rounds = state.all_fail_rounds.saturating_add(1);
        } else if evidence.values().any(|(ok, _)| *ok) {
            state.all_fail_rounds = 0;
        }
    }
    let mut eligible: Vec<_> = evidence
        .iter()
        .filter(|(id, (ok, _))| *ok && state.lanes[**id].ok_streak >= policy.min_success_streak)
        .map(|(id, (_, at))| {
            (
                *id,
                *at,
                state.lanes[*id].ewma_ms.unwrap_or(DEFAULT_LATENCY_MS),
            )
        })
        .collect();
    eligible.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(b.0)));
    let mut target = None;
    let mut reason = if all_failed {
        "all_routes_unavailable_preserve_selection"
    } else {
        "no_verified_candidate"
    };
    if let Some((best, at, best_score)) = eligible.first().copied() {
        match request.current.as_deref() {
            None => {
                target = Some((best, at));
                reason = "initial_verified_selection";
            }
            Some(current) if !ids.contains(current) => {
                target = Some((best, at));
                reason = "active_removed_from_topology";
            }
            Some(current) => match evidence.get(current) {
                Some((false, _))
                    if state.lanes[current].err_streak >= policy.failure_streak_to_switch =>
                {
                    target = Some((best, at));
                    reason = "active_failed_verified_reserve";
                }
                Some((true, _)) if current == best || policy.sticky => {
                    reason = "healthy_active_sticky";
                }
                Some((true, _)) => {
                    let current_score = state.lanes[current].ewma_ms.unwrap_or(DEFAULT_LATENCY_MS);
                    if state.lanes[best].ok_streak >= policy.improvement_success_streak
                        && u64::from(best_score) * u64::from(policy.improvement_ratio_den)
                            <= u64::from(current_score) * u64::from(policy.improvement_ratio_num)
                    {
                        target = Some((best, at));
                        reason = "confirmed_material_improvement";
                    } else {
                        reason = "improvement_unconfirmed_or_small";
                    }
                }
                _ => {
                    reason = "active_evidence_unknown_or_unconfirmed";
                }
            },
        }
    }
    let mut action = RegionalAction::Hold;
    let mut chosen = None;
    if let Some((target, checked_at_ms)) = target {
        let repeated = state.last_selection.as_ref().is_some_and(|last| {
            last.current == request.current
                && last.target == target
                && checked_at_ms <= last.checked_at_ms
        });
        if repeated {
            reason = "awaiting_selection_readback";
        } else {
            action = RegionalAction::Select;
            chosen = Some(target.to_owned());
            state.last_selection = Some(SelectionReservation {
                current: request.current.clone(),
                target: target.to_owned(),
                checked_at_ms,
            });
        }
    }
    Ok(RegionalPlan {
        schema_version: 1,
        action,
        target: chosen,
        reason: reason.into(),
        state,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalRepairTarget {
    HaosStack,
    HaosTproxyPolicy,
    RouterTelegramLane,
    CodexProxy,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LocalRepairRequest {
    pub schema_version: u32,
    pub now_ms: u64,
    pub context: String,
    pub target: LocalRepairTarget,
    pub desired_enabled: bool,
    pub prerequisite: Observation,
    pub local: Observation,
    pub upstream: Option<Observation>,
    #[serde(default)]
    pub policy: LocalRepairPolicy,
    pub state: Option<LocalRepairState>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct LocalRepairPolicy {
    pub failures_before_action: Option<u16>,
    pub cooldown_ms: Option<u64>,
    pub max_observation_age_ms: u64,
}

impl Default for LocalRepairPolicy {
    fn default() -> Self {
        Self {
            failures_before_action: None,
            cooldown_ms: None,
            max_observation_age_ms: 180_000,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LocalRepairState {
    pub context: String,
    pub target: LocalRepairTarget,
    pub local_failures: u16,
    pub last_local_checked_at_ms: Option<u64>,
    pub last_local_ok: Option<bool>,
    pub last_attempt_ms: Option<u64>,
    pub last_action_checked_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalRepairAction {
    Hold,
    Repair,
    Restart,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LocalRepairPlan {
    pub schema_version: u32,
    pub action: LocalRepairAction,
    pub target: LocalRepairTarget,
    pub reason: String,
    pub state: LocalRepairState,
}

fn local_repair(request: &LocalRepairRequest) -> Result<LocalRepairPlan, PlanError> {
    validate_common(request.schema_version, &request.context)?;
    let stack = request.target == LocalRepairTarget::HaosStack;
    let restart_target = stack || request.target == LocalRepairTarget::CodexProxy;
    let threshold = request
        .policy
        .failures_before_action
        .unwrap_or(if stack { 2 } else { 1 });
    let cooldown = request
        .policy
        .cooldown_ms
        .unwrap_or(if restart_target { 900_000 } else { 0 });
    let age = request.policy.max_observation_age_ms;
    if !valid_threshold(threshold) || cooldown > 86_400_000 || !valid_age(age) {
        return Err(PlanError::Policy);
    }
    let mut state = match &request.state {
        Some(state) if state.context == request.context && state.target == request.target => {
            state.clone()
        }
        _ => LocalRepairState {
            context: request.context.clone(),
            target: request.target,
            local_failures: 0,
            last_local_checked_at_ms: None,
            last_local_ok: None,
            last_attempt_ms: None,
            last_action_checked_at_ms: None,
        },
    };
    if !not_future(state.last_local_checked_at_ms, request.now_ms)
        || !not_future(state.last_attempt_ms, request.now_ms)
        || !not_future(state.last_action_checked_at_ms, request.now_ms)
    {
        return Err(PlanError::State);
    }
    let local = request.local.fresh(request.now_ms, age);
    let prerequisite = request.prerequisite.fresh(request.now_ms, age);
    let upstream = request
        .upstream
        .as_ref()
        .and_then(|observation| observation.fresh(request.now_ms, age));
    let mut action = LocalRepairAction::Hold;
    let reason;
    if !request.desired_enabled {
        state.local_failures = 0;
        reason = "owner_disabled";
    } else if prerequisite.map(|(ok, _)| ok) != Some(true) {
        state.local_failures = 0;
        reason = "prerequisite_unavailable_preserve_state";
    } else if let Some((ok, at)) = local {
        let new_sample = newer(at, state.last_local_checked_at_ms);
        if new_sample {
            state.last_local_checked_at_ms = Some(at);
            state.last_local_ok = Some(ok);
            state.local_failures = if ok {
                0
            } else {
                state.local_failures.saturating_add(1)
            };
        }
        if state.last_local_checked_at_ms != Some(at) || state.last_local_ok != Some(ok) {
            reason = "local_evidence_out_of_order";
        } else if ok {
            reason = if upstream.map(|(ok, _)| ok) == Some(false) {
                "upstream_unavailable_local_healthy"
            } else {
                "local_healthy"
            };
        } else if state.local_failures < threshold {
            reason = "local_failure_unconfirmed";
        } else if !new_sample || !newer(at, state.last_action_checked_at_ms) {
            reason = "awaiting_fresh_local_observation";
        } else if state
            .last_attempt_ms
            .is_some_and(|last| request.now_ms - last < cooldown)
        {
            reason = "repair_cooldown";
        } else {
            state.last_attempt_ms = Some(request.now_ms);
            state.last_action_checked_at_ms = Some(at);
            action = if restart_target {
                LocalRepairAction::Restart
            } else {
                LocalRepairAction::Repair
            };
            reason = "confirmed_local_failure";
        }
    } else {
        state.local_failures = 0;
        if let Some(at) = request.local.checked_at_ms.filter(|at| {
            *at > 0 && *at <= request.now_ms && newer(*at, state.last_local_checked_at_ms)
        }) {
            state.last_local_checked_at_ms = Some(at);
            state.last_local_ok = None;
        }
        reason = "local_evidence_unknown";
    }
    Ok(LocalRepairPlan {
        schema_version: 1,
        action,
        target: request.target,
        reason: reason.into(),
        state,
    })
}

mod dual_edge;
pub use dual_edge::*;
mod ordered_lane;
pub use ordered_lane::*;
