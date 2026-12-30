//! Pure infrastructure decisions. Adapters own observations, locks, persistence and effects.
//! Returned state must be saved before applying an intent; an intent never claims an effect succeeded.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

const MAX_CANDIDATES: usize = 32;
const MAX_LATENCY_MS: u32 = 30_000;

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
mod regional;
use regional::regional;
pub use regional::*;
