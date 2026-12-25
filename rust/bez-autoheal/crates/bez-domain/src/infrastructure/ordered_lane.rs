//! A way through servers in a given order.
use super::*;

/// The private VPS lane uses explicit candidate order, not regional EWMA ranking.
/// A local probe listener failure is unknown and interrupts consecutive failures.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OrderedLaneRequest {
    pub schema_version: u32,
    pub now_ms: u64,
    pub context: String,
    pub current: Option<String>,
    pub current_is_override: bool,
    pub candidates: Vec<OrderedLaneCandidate>,
    pub state: Option<OrderedLaneState>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OrderedLaneCandidate {
    pub id: String,
    pub observation: Observation,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OrderedLaneEvidence {
    pub failure_streak: u16,
    pub last_checked_at_ms: Option<u64>,
    pub last_ok: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OrderedLaneState {
    pub context: String,
    pub observed_current: Option<String>,
    pub lanes: BTreeMap<String, OrderedLaneEvidence>,
    pub last_selection: Option<SelectionReservation>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OrderedLanePlan {
    pub schema_version: u32,
    pub action: RegionalAction,
    pub target: Option<String>,
    pub reason: String,
    pub state: OrderedLaneState,
}

pub(super) fn ordered_lane(request: &OrderedLaneRequest) -> Result<OrderedLanePlan, PlanError> {
    pub(super) const MAX_AGE_MS: u64 = 30_000;
    pub(super) const FAILURES_REQUIRED: u16 = 2;
    validate_common(request.schema_version, &request.context)?;
    let ids: BTreeSet<_> = request
        .candidates
        .iter()
        .map(|lane| lane.id.as_str())
        .collect();
    if ids.is_empty()
        || ids.len() > MAX_CANDIDATES
        || ids.len() != request.candidates.len()
        || ids.iter().any(|id| !valid_id(id))
        || request.current.as_deref().is_some_and(|id| !valid_id(id))
    {
        return Err(PlanError::Candidates);
    }
    let mut state = match &request.state {
        Some(state) if state.context == request.context => state.clone(),
        _ => OrderedLaneState {
            context: request.context.clone(),
            observed_current: request.current.clone(),
            lanes: BTreeMap::new(),
            last_selection: None,
        },
    };
    if state.lanes.len() > MAX_CANDIDATES
        || state.lanes.iter().any(|(id, lane)| {
            !valid_id(id)
                || lane.failure_streak > FAILURES_REQUIRED
                || !not_future(lane.last_checked_at_ms, request.now_ms)
        })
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
    for candidate in &request.candidates {
        let lane = state.lanes.entry(candidate.id.clone()).or_default();
        let at = candidate.observation.checked_at_ms.filter(|at| {
            *at > 0
                && request
                    .now_ms
                    .checked_sub(*at)
                    .is_some_and(|age| age <= MAX_AGE_MS)
        });
        let Some(at) = at else {
            lane.failure_streak = 0;
            continue;
        };
        if lane.last_checked_at_ms.is_some_and(|last| at < last) {
            lane.failure_streak = 0;
            continue;
        }
        if lane
            .last_checked_at_ms
            .is_some_and(|last| request.now_ms - last > MAX_AGE_MS)
        {
            lane.failure_streak = 0;
        }
        if newer(at, lane.last_checked_at_ms) {
            lane.last_checked_at_ms = Some(at);
            lane.last_ok = candidate.observation.ok;
            lane.failure_streak = if candidate.observation.ok == Some(false) {
                lane.failure_streak.saturating_add(1).min(FAILURES_REQUIRED)
            } else {
                0
            };
        }
        if candidate.observation.ok == lane.last_ok {
            if let Some((ok, _)) = candidate.observation.fresh(request.now_ms, MAX_AGE_MS) {
                evidence.insert(candidate.id.as_str(), (ok, at));
            }
        } else {
            lane.failure_streak = 0;
        }
    }
    let current = request.current.as_deref();
    let mut reason = "selector_unrecognized";
    let mut selection = None;
    if let Some(current) = current.filter(|id| ids.contains(id)) {
        match evidence.get(current) {
            None => reason = "active_evidence_unknown",
            Some((false, _)) if state.lanes[current].failure_streak < FAILURES_REQUIRED => {
                reason = "active_failure_unconfirmed";
            }
            Some(_) => {
                if let Some((best, at)) = request.candidates.iter().find_map(|candidate| {
                    evidence
                        .get(candidate.id.as_str())
                        .and_then(|(ok, at)| ok.then_some((candidate.id.as_str(), *at)))
                }) {
                    if best == current && request.current_is_override {
                        reason = "verified_ordered_selection";
                    } else {
                        reason = if best == current {
                            "verified_override_reassertion"
                        } else {
                            "verified_ordered_candidate"
                        };
                        selection = Some((best, at));
                    }
                } else {
                    reason = "all_routes_unavailable_preserve_selection";
                }
            }
        }
    }
    let mut action = RegionalAction::Hold;
    let mut target = None;
    if let Some((chosen, checked_at_ms)) = selection {
        let repeated = state.last_selection.as_ref().is_some_and(|last| {
            last.current == request.current
                && last.target == chosen
                && checked_at_ms <= last.checked_at_ms
        });
        if repeated {
            reason = "awaiting_selection_readback";
        } else {
            action = RegionalAction::Select;
            target = Some(chosen.to_owned());
            state.last_selection = Some(SelectionReservation {
                current: request.current.clone(),
                target: chosen.to_owned(),
                checked_at_ms,
            });
        }
    }
    Ok(OrderedLanePlan {
        schema_version: 1,
        action,
        target,
        reason: reason.into(),
        state,
    })
}
