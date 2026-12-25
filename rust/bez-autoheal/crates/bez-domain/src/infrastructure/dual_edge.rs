//! Which of two entrances the traffic goes to.
use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Edge {
    Primary,
    Backup,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeObservation {
    pub local: Observation,
    pub egress: Observation,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DualEdgeRequest {
    pub schema_version: u32,
    pub now_ms: u64,
    pub context: String,
    pub current: Edge,
    pub primary: EdgeObservation,
    pub backup: EdgeObservation,
    pub configuration: Observation,
    pub manual_target: Option<Edge>,
    #[serde(default)]
    pub policy: DualEdgePolicy,
    pub state: Option<DualEdgeState>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct DualEdgePolicy {
    pub failure_threshold: u16,
    pub recovery_threshold: u16,
    pub max_observation_age_ms: u64,
}

impl Default for DualEdgePolicy {
    fn default() -> Self {
        Self {
            failure_threshold: 2,
            recovery_threshold: 12,
            max_observation_age_ms: 180_000,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DualEdgeState {
    pub context: String,
    pub observed_current: Edge,
    pub failures: u16,
    pub recoveries: u16,
    pub last_primary_sample_ms: Option<u64>,
    pub last_backup_sample_ms: Option<u64>,
    pub last_configuration_checked_at_ms: Option<u64>,
    pub last_action_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DualEdgeAction {
    Hold,
    Switch,
    Repair,
    Reject,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DualEdgePlan {
    pub schema_version: u32,
    pub action: DualEdgeAction,
    pub target: Option<Edge>,
    pub reason: String,
    pub state: DualEdgeState,
}

pub(super) fn effective_edge(
    local: Option<(bool, u64)>,
    other_local: Option<(bool, u64)>,
    egress: Option<(bool, u64)>,
) -> Option<(bool, u64)> {
    match (local, other_local) {
        (Some((false, at)), _) => Some((false, at)),
        (Some((true, at)), Some((false, _))) => Some((true, at)),
        (Some((true, local_at)), Some((true, _))) => egress.map(|(ok, at)| (ok, at.min(local_at))),
        _ => None,
    }
}

pub(super) fn dual_edge(request: &DualEdgeRequest) -> Result<DualEdgePlan, PlanError> {
    validate_common(request.schema_version, &request.context)?;
    let policy = &request.policy;
    if !valid_threshold(policy.failure_threshold)
        || !valid_threshold(policy.recovery_threshold)
        || !valid_age(policy.max_observation_age_ms)
    {
        return Err(PlanError::Policy);
    }
    let mut state = match &request.state {
        Some(state)
            if state.context == request.context && state.observed_current == request.current =>
        {
            state.clone()
        }
        _ => DualEdgeState {
            context: request.context.clone(),
            observed_current: request.current,
            failures: 0,
            recoveries: 0,
            last_primary_sample_ms: None,
            last_backup_sample_ms: None,
            last_configuration_checked_at_ms: None,
            last_action_at_ms: None,
        },
    };
    if [
        state.last_primary_sample_ms,
        state.last_backup_sample_ms,
        state.last_configuration_checked_at_ms,
        state.last_action_at_ms,
    ]
    .into_iter()
    .any(|at| !not_future(at, request.now_ms))
    {
        return Err(PlanError::State);
    }
    let age = policy.max_observation_age_ms;
    let primary_local = request.primary.local.fresh(request.now_ms, age);
    let backup_local = request.backup.local.fresh(request.now_ms, age);
    let primary_egress = request.primary.egress.fresh(request.now_ms, age);
    let backup_egress = request.backup.egress.fresh(request.now_ms, age);
    let primary = effective_edge(primary_local, backup_local, primary_egress);
    let backup = effective_edge(backup_local, primary_local, backup_egress);
    let common_outage = primary_local.map(|(ok, _)| ok) == Some(true)
        && backup_local.map(|(ok, _)| ok) == Some(true)
        && primary_egress.map(|(ok, _)| ok) == Some(false)
        && backup_egress.map(|(ok, _)| ok) == Some(false);
    let fresh_round = primary.zip(backup).is_some_and(|((_, p), (_, b))| {
        newer(p, state.last_primary_sample_ms) && newer(b, state.last_backup_sample_ms)
    });
    let active = if request.current == Edge::Primary {
        primary
    } else {
        backup
    };
    let reserve = if request.current == Edge::Primary {
        backup
    } else {
        primary
    };
    let active_local = if request.current == Edge::Primary {
        primary_local
    } else {
        backup_local
    };
    let mut action = DualEdgeAction::Hold;
    let mut target = None;
    let mut reason = "insufficient_fresh_evidence";
    if fresh_round {
        state.last_primary_sample_ms = primary.map(|(_, at)| at);
        state.last_backup_sample_ms = backup.map(|(_, at)| at);
        if common_outage {
            state.failures = 0;
            state.recoveries = 0;
            reason = "shared_upstream_outage_preserve_selection";
        } else {
            state.failures = if active.map(|(ok, _)| ok) == Some(false) {
                state.failures.saturating_add(1)
            } else {
                0
            };
            state.recoveries =
                if request.current == Edge::Backup && primary.map(|(ok, _)| ok) == Some(true) {
                    state.recoveries.saturating_add(1)
                } else {
                    0
                };
            if active.map(|(ok, _)| ok) == Some(false)
                && reserve.map(|(ok, _)| ok) == Some(true)
                && state.failures >= policy.failure_threshold
            {
                action = DualEdgeAction::Switch;
                target = Some(if request.current == Edge::Primary {
                    Edge::Backup
                } else {
                    Edge::Primary
                });
                reason = match (request.current, active_local.map(|(ok, _)| ok)) {
                    (Edge::Primary, Some(false)) => "primary-local-failure",
                    (Edge::Primary, _) => "primary-egress-failure",
                    (Edge::Backup, Some(false)) => "backup-local-failure",
                    (Edge::Backup, _) => "backup-egress-failure",
                };
            } else if request.current == Edge::Backup
                && active.map(|(ok, _)| ok) == Some(true)
                && state.recoveries >= policy.recovery_threshold
            {
                action = DualEdgeAction::Switch;
                target = Some(Edge::Primary);
                reason = "primary-recovered";
            } else if active.map(|(ok, _)| ok) == Some(true) {
                reason = "healthy_active_preserved";
            } else {
                reason = "active_failure_unconfirmed_or_no_reserve";
            }
        }
    } else if primary.is_none() || backup.is_none() {
        state.failures = 0;
        state.recoveries = 0;
    }
    if let Some(manual) = request.manual_target {
        let measured = if manual == Edge::Primary {
            primary
        } else {
            backup
        };
        if measured.map(|(ok, _)| ok) != Some(true) {
            action = DualEdgeAction::Reject;
            target = None;
            reason = "manual_target_not_verified";
        } else if manual == request.current {
            action = DualEdgeAction::Hold;
            target = None;
            reason = "manual_target_already_active";
        } else if measured.is_some_and(|(_, at)| newer(at, state.last_action_at_ms)) {
            action = DualEdgeAction::Switch;
            target = Some(manual);
            reason = "manual-force";
            state.failures = 0;
            state.recoveries = 0;
        } else {
            action = DualEdgeAction::Hold;
            target = None;
            reason = "awaiting_switch_readback";
        }
    }
    if action == DualEdgeAction::Hold && active_local.map(|(ok, _)| ok) == Some(true) {
        if let Some((false, at)) = request.configuration.fresh(request.now_ms, age) {
            if newer(at, state.last_configuration_checked_at_ms) {
                action = DualEdgeAction::Repair;
                target = Some(request.current);
                reason = "target-drift-repair";
                state.last_configuration_checked_at_ms = Some(at);
            }
        }
    }
    if action == DualEdgeAction::Switch {
        state.last_action_at_ms = Some(
            primary
                .map(|(_, at)| at)
                .unwrap_or(0)
                .max(backup.map(|(_, at)| at).unwrap_or(0)),
        );
    }
    Ok(DualEdgePlan {
        schema_version: 1,
        action,
        target,
        reason: reason.into(),
        state,
    })
}
