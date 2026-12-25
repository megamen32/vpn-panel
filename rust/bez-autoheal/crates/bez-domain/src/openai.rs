//! Pure OpenAI route decisions. The adapter supplies observations and applies
//! the returned intent; this module never reads time, files, processes or sockets.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const BLOCK: &str = "openai-us-blocked";
const MAX_AGE_MS: u64 = 180_000;
const HISTORY_SECONDS: f64 = 86_400.0;
const FRESH_SECONDS: f64 = 1_800.0;
const BUCKET_SECONDS: f64 = 60.0;
const MAX_ROWS: usize = 1_442;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum OpenAiFamily {
    #[serde(rename = "openai_route")]
    OpenAiRoute,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OpenAiPlanRequest {
    pub family: OpenAiFamily,
    pub schema_version: u32,
    pub now_ms: u64,
    pub context: String,
    pub current: Option<String>,
    pub candidates: Vec<OpenAiCandidate>,
    #[serde(default = "yes")]
    pub topology_valid: bool,
    #[serde(default)]
    pub state: Option<OpenAiState>,
    #[serde(default)]
    pub effect_result: Option<OpenAiEffectResult>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OpenAiCandidate {
    pub id: String,
    pub ok: Option<bool>,
    pub checked_at_ms: Option<u64>,
    pub latency_ms: Option<u32>,
    #[serde(default)]
    pub confirmed: bool,
    #[serde(default = "unknown")]
    pub country: String,
    #[serde(default)]
    pub country_checked_at_ms: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OpenAiEffectResult {
    pub target: String,
    pub actual: Option<String>,
    pub generation_matches: bool,
    pub ok: Option<bool>,
    #[serde(default)]
    pub confirmed: bool,
    pub checked_at_ms: Option<u64>,
}

// Keep the legacy ten-field observation wire shape so mature evidence survives
// the migration. OpenAI measures reachability/latency; other fields are retained.
pub type HistoryObservation = (
    f64,
    Option<bool>,
    Option<f64>,
    f64,
    Option<f64>,
    String,
    Option<f64>,
    Option<u64>,
    Option<String>,
    bool,
);

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct OpenAiState {
    pub at: f64,
    pub rows: BTreeMap<String, Vec<HistoryObservation>>,
    pub failed: Option<String>,
    pub active: Option<String>,
    pub target: Option<String>,
    pub vote_at: Option<f64>,
    pub context: Option<String>,
    pub lanes: BTreeMap<String, OpenAiLane>,
    pub pending: Option<PendingEffect>,
    pub all_fail_rounds: u64,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct OpenAiLane {
    pub country: String,
    pub country_checked_at: u64,
    pub last_ok: u64,
    pub ok_streak: u64,
    pub err_streak: u64,
    pub ewma_ms: u32,
    pub observation: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PendingEffect {
    pub from: Option<String>,
    pub target: String,
    pub previous_healthy: bool,
    pub context: String,
    pub rollback: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OpenAiAction {
    Hold,
    Select,
    Rollback,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OpenAiPlan {
    pub family: OpenAiFamily,
    pub schema_version: u32,
    pub action: OpenAiAction,
    pub target: Option<String>,
    pub reason: String,
    pub state: OpenAiState,
    pub report: OpenAiReport,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OpenAiReport {
    pub chosen: Option<String>,
    pub available: bool,
    pub selection_verified: bool,
    pub country: String,
    pub preference: String,
    pub fallback: Option<String>,
    pub lanes: BTreeMap<String, OpenAiLane>,
    pub checked_at: u64,
    pub action: String,
    pub reason: String,
    pub runtime: String,
    pub preserve_leaf: BTreeMap<String, bool>,
    pub all_fail_rounds: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenAiPlanError(pub &'static str);
impl fmt::Display for OpenAiPlanError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(self.0)
    }
}
impl std::error::Error for OpenAiPlanError {}

fn unknown() -> String {
    "unknown".to_owned()
}
fn yes() -> bool {
    true
}
fn positive(value: f64) -> bool {
    value.is_finite() && value > 0.0
}
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}
fn fresh(now: u64, checked: Option<u64>) -> bool {
    matches!(checked, Some(t) if t > 0 && t <= now && now - t <= MAX_AGE_MS)
}
fn verdict(request: &OpenAiPlanRequest, candidate: &OpenAiCandidate) -> Option<bool> {
    if !fresh(request.now_ms, candidate.checked_at_ms)
        || (candidate.ok == Some(true) && candidate.latency_ms.unwrap_or(0) == 0)
    {
        None
    } else {
        candidate.ok
    }
}

fn validate(request: &OpenAiPlanRequest) -> Result<(), OpenAiPlanError> {
    if request.schema_version != 1 || request.now_ms == 0 {
        return Err(OpenAiPlanError("invalid schema or timestamp"));
    }
    if request.context.is_empty() || request.context.len() > 256 || !request.context.is_ascii() {
        return Err(OpenAiPlanError("invalid context"));
    }
    if (request.topology_valid && request.candidates.is_empty()) || request.candidates.len() > 32 {
        return Err(OpenAiPlanError("invalid candidate count"));
    }
    let mut ids = BTreeSet::new();
    for candidate in &request.candidates {
        if !valid_id(&candidate.id)
            || candidate.id == BLOCK
            || !ids.insert(&candidate.id)
            || candidate.latency_ms.is_some_and(|x| x > 600_000)
            || !(candidate.country == "unknown"
                || (candidate.country.len() == 2
                    && candidate.country.bytes().all(|x| x.is_ascii_uppercase())))
        {
            return Err(OpenAiPlanError("invalid candidate"));
        }
    }
    if request.current.as_deref().is_some_and(|id| !valid_id(id)) {
        return Err(OpenAiPlanError("invalid current route"));
    }
    if let Some(state) = &request.state {
        if !state.at.is_finite()
            || state.at < 0.0
            || state.rows.len() > 32
            || state.lanes.len() > 32
            || state.vote_at.is_some_and(|t| !t.is_finite() || t < 0.0)
        {
            return Err(OpenAiPlanError("invalid state"));
        }
        for (id, rows) in &state.rows {
            if !valid_id(id) || rows.len() > MAX_ROWS {
                return Err(OpenAiPlanError("history exceeds bound"));
            }
            for row in rows {
                if !row.0.is_finite()
                    || row.0 < 0.0
                    || !row.3.is_finite()
                    || row.2.is_some_and(|x| !positive(x))
                    || row.4.is_some_and(|x| !positive(x))
                    || row.6.is_some_and(|x| !x.is_finite())
                    || row.5.len() > 32
                    || row.8.as_ref().is_some_and(|x| x.len() > 256)
                {
                    return Err(OpenAiPlanError("invalid history observation"));
                }
            }
        }
        if state
            .context
            .as_ref()
            .is_some_and(|x| x.len() > 256 || !x.is_ascii())
        {
            return Err(OpenAiPlanError("invalid saved context"));
        }
    }
    if let Some(effect) = &request.effect_result {
        if !valid_id(&effect.target) || effect.actual.as_deref().is_some_and(|x| !valid_id(x)) {
            return Err(OpenAiPlanError("invalid effect result"));
        }
    }
    Ok(())
}

mod evidence;
use evidence::*;
enum PlanIntent {
    Hold,
    Select(String),
    Rollback(String),
}

fn finish(
    request: &OpenAiPlanRequest,
    state: OpenAiState,
    intent: PlanIntent,
    reason: &str,
    actual: Option<String>,
    verified: bool,
    report_action: &str,
) -> OpenAiPlan {
    let (action, target) = match intent {
        PlanIntent::Hold => (OpenAiAction::Hold, None),
        PlanIntent::Select(target) => (OpenAiAction::Select, Some(target)),
        PlanIntent::Rollback(target) => (OpenAiAction::Rollback, Some(target)),
    };
    let actual_lane = actual.as_ref().and_then(|id| state.lanes.get(id));
    let available = verified && actual_lane.is_some_and(|lane| lane.ok_streak > 0);
    let uncertain = request
        .candidates
        .iter()
        .any(|c| verdict(request, c).is_none());
    let preserve_leaf = if !available && uncertain && actual_lane.is_some() {
        request
            .candidates
            .iter()
            .filter(|c| verdict(request, c) != Some(false))
            .map(|c| (c.id.clone(), true))
            .collect()
    } else {
        BTreeMap::new()
    };
    let report = OpenAiReport {
        chosen: actual,
        available,
        selection_verified: verified,
        country: actual_lane
            .map(|lane| lane.country.clone())
            .unwrap_or_else(unknown),
        preference: "stability".to_owned(),
        fallback: None,
        lanes: state.lanes.clone(),
        checked_at: request.now_ms / 1000,
        action: report_action.to_owned(),
        reason: reason.to_owned(),
        runtime: request.context.clone(),
        preserve_leaf,
        all_fail_rounds: state.all_fail_rounds,
    };
    OpenAiPlan {
        family: OpenAiFamily::OpenAiRoute,
        schema_version: 1,
        action,
        target,
        reason: reason.to_owned(),
        state,
        report,
    }
}

fn effect_plan(
    request: &OpenAiPlanRequest,
    mut state: OpenAiState,
    effect: &OpenAiEffectResult,
) -> OpenAiPlan {
    let pending = state.pending.take();
    let Some(pending) = pending else {
        return finish(
            request,
            state,
            PlanIntent::Hold,
            "no-pending-effect",
            effect.actual.clone(),
            false,
            "selector-error",
        );
    };
    if pending.context != request.context
        || effect.target != pending.target
        || !effect.generation_matches
        || !fresh(request.now_ms, effect.checked_at_ms)
        || effect.actual.as_deref() != Some(&pending.target)
    {
        return finish(
            request,
            state,
            PlanIntent::Hold,
            "effect-not-confirmed",
            effect.actual.clone(),
            false,
            "selector-error",
        );
    }
    if effect.ok == Some(false) && effect.confirmed {
        if let Some(lane) = state.lanes.get_mut(&pending.target) {
            lane.ok_streak = 0;
            lane.observation = "failed".to_owned();
        }
        if pending.previous_healthy && !pending.rollback {
            if let Some(previous) = pending
                .from
                .clone()
                .filter(|id| state.lanes.contains_key(id))
            {
                state.pending = Some(PendingEffect {
                    from: Some(pending.target),
                    target: previous.clone(),
                    previous_healthy: false,
                    context: request.context.clone(),
                    rollback: true,
                });
                return finish(
                    request,
                    state,
                    PlanIntent::Rollback(previous),
                    "promotion-failed-return-to-verified-route",
                    effect.actual.clone(),
                    false,
                    "rollback-pending",
                );
            }
        }
        return finish(
            request,
            state,
            PlanIntent::Hold,
            "promotion-failed-no-verified-rollback",
            effect.actual.clone(),
            false,
            "recheck",
        );
    }
    if effect.ok == Some(false) {
        return finish(
            request,
            state,
            PlanIntent::Hold,
            "promotion-needs-confirmation",
            effect.actual.clone(),
            false,
            "recheck",
        );
    }
    let report_action = if pending.rollback {
        "rollback"
    } else if effect.ok.is_none() {
        "switched-awaiting-service"
    } else {
        "switch"
    };
    finish(
        request,
        state,
        PlanIntent::Hold,
        "selector-readback-confirmed",
        effect.actual.clone(),
        true,
        report_action,
    )
}

pub fn plan(request: &OpenAiPlanRequest) -> Result<OpenAiPlan, OpenAiPlanError> {
    validate(request)?;
    let now = request.now_ms as f64 / 1000.0;
    let mut previous = request.state.clone().unwrap_or_default();
    if previous
        .context
        .as_ref()
        .is_some_and(|value| value != &request.context)
    {
        previous = OpenAiState::default();
    }
    previous.context = Some(request.context.clone());
    if let Some(effect) = &request.effect_result {
        return Ok(effect_plan(request, previous, effect));
    }
    if !request.topology_valid {
        previous.at = now;
        if request.current.as_deref() == Some(BLOCK) {
            previous.pending = None;
            return Ok(finish(
                request,
                previous,
                PlanIntent::Hold,
                "invalid-probe-topology",
                request.current.clone(),
                true,
                "hold",
            ));
        }
        previous.pending = Some(PendingEffect {
            from: request.current.clone(),
            target: BLOCK.to_owned(),
            previous_healthy: false,
            context: request.context.clone(),
            rollback: false,
        });
        return Ok(finish(
            request,
            previous,
            PlanIntent::Select(BLOCK.to_owned()),
            "invalid-probe-topology",
            request.current.clone(),
            false,
            "switch-pending",
        ));
    }
    if now <= previous.at {
        let verified = request.current.as_deref() == Some(BLOCK)
            || request
                .current
                .as_ref()
                .and_then(|id| previous.lanes.get(id))
                .is_some_and(|lane| lane.ok_streak > 0);
        return Ok(finish(
            request,
            previous,
            PlanIntent::Hold,
            "duplicate-or-older-round",
            request.current.clone(),
            verified,
            "hold",
        ));
    }
    let mut state = OpenAiState {
        at: now,
        context: Some(request.context.clone()),
        ..OpenAiState::default()
    };
    let mut measurements = BTreeMap::new();
    for candidate in &request.candidates {
        let ok = verdict(request, candidate);
        measurements.insert(candidate.id.clone(), ok);
        let mut rows: Vec<_> = previous
            .rows
            .get(&candidate.id)
            .into_iter()
            .flatten()
            .filter(|row| row.0 >= now - HISTORY_SECONDS && row.0 <= now)
            .cloned()
            .collect();
        rows.sort_by(|a, b| a.0.total_cmp(&b.0));
        if let Some(ok) = ok {
            let sample = (
                now,
                Some(ok),
                if ok {
                    candidate.latency_ms.map(f64::from)
                } else {
                    None
                },
                now,
                None,
                "unmeasured".to_owned(),
                None,
                None,
                None,
                true,
            );
            if rows
                .last()
                .is_some_and(|row| (row.0 / 60.0).floor() == (now / 60.0).floor())
            {
                if rows.last().unwrap().1 != Some(false) || !ok {
                    *rows.last_mut().unwrap() = sample;
                }
            } else {
                rows.push(sample);
            }
        }
        if rows.len() > MAX_ROWS {
            rows.drain(..rows.len() - MAX_ROWS);
        }
        let mut lane = previous
            .lanes
            .get(&candidate.id)
            .cloned()
            .unwrap_or_default();
        if lane.last_ok == 0 {
            lane.last_ok = rows
                .iter()
                .filter(|row| row.1 == Some(true))
                .map(|row| row.0 as u64)
                .max()
                .unwrap_or(0);
        }
        lane.country = candidate.country.clone();
        lane.country_checked_at = candidate.country_checked_at_ms.unwrap_or(0) / 1000;
        match ok {
            Some(true) => {
                lane.last_ok = request.now_ms / 1000;
                lane.ok_streak = lane.ok_streak.saturating_add(1);
                lane.err_streak = 0;
                let latency = candidate.latency_ms.unwrap_or(1);
                lane.ewma_ms = if lane.ewma_ms == 0 {
                    latency
                } else {
                    ((f64::from(lane.ewma_ms) * 7.0 + f64::from(latency) * 3.0) / 10.0)
                        .round_ties_even() as u32
                };
                lane.observation = "pass".to_owned();
            }
            Some(false) => {
                lane.ok_streak = 0;
                lane.err_streak = lane.err_streak.saturating_add(1);
                lane.observation = "failed".to_owned();
            }
            None => {
                if lane.last_ok == 0
                    || request.now_ms / 1000 < lane.last_ok
                    || request.now_ms / 1000 - lane.last_ok >= 180
                {
                    lane.ok_streak = 0;
                }
                lane.observation = "unknown".to_owned();
            }
        }
        state.rows.insert(candidate.id.clone(), rows);
        state.lanes.insert(candidate.id.clone(), lane);
    }
    state.all_fail_rounds = if measurements.values().all(|ok| *ok == Some(false)) {
        previous.all_fail_rounds.saturating_add(1)
    } else {
        0
    };
    let scores: BTreeMap<_, _> = state
        .rows
        .iter()
        .map(|(id, rows)| (id.clone(), stats(rows, now)))
        .collect();
    for (id, score) in &scores {
        if let Some(value) = score.score.filter(|value| positive(*value)) {
            state.lanes.get_mut(id).unwrap().ewma_ms =
                value.round_ties_even().clamp(1.0, u32::MAX as f64) as u32;
        }
    }
    let active = request.current.as_deref();
    let current_ok = active
        .and_then(|id| measurements.get(id).copied())
        .flatten();
    let working: Vec<_> = request
        .candidates
        .iter()
        .filter(|c| measurements[&c.id] == Some(true))
        .collect();
    let hold_verified = active == Some(BLOCK)
        || active
            .and_then(|id| state.lanes.get(id))
            .is_some_and(|lane| lane.ok_streak > 0);
    if active.is_some_and(|id| measurements.contains_key(id)) && current_ok.is_none() {
        return Ok(finish(
            request,
            state,
            PlanIntent::Hold,
            "active-route-unknown",
            request.current.clone(),
            hold_verified,
            "hold",
        ));
    }
    let mut reason = "no-working-candidate".to_owned();
    let mut selected: Option<String> = None;
    let mut urgent = current_ok != Some(true);
    let mut stability_target = false;
    if working.is_empty() {
        if current_ok == Some(false) {
            state.failed = request.current.clone();
        }
        if measurements.values().any(Option::is_none) {
            return Ok(finish(
                request,
                state,
                PlanIntent::Hold,
                "unavailable-observation-unknown",
                request.current.clone(),
                hold_verified,
                "hold",
            ));
        }
        selected = Some(BLOCK.to_owned());
    } else {
        let current_stats = active.and_then(|id| scores.get(id));
        // Historical reliability must never veto a freshly confirmed outage.
        if current_ok == Some(true) {
            if let Some(current) = current_stats.filter(|s| s.ready) {
                if current.reliability.unwrap_or(0.0) >= 0.985
                    && current.median.unwrap_or(f64::MAX) <= 1500.0
                {
                    return Ok(finish(
                        request,
                        state,
                        PlanIntent::Hold,
                        "stable-sufficient-route",
                        request.current.clone(),
                        true,
                        "hold",
                    ));
                }
                let mut stable: Vec<_> = working
                    .iter()
                    .filter_map(|candidate| {
                        let metric = &scores[&candidate.id];
                        if Some(candidate.id.as_str()) != active
                            && metric.ready
                            && metric.median.unwrap_or(f64::MAX) <= 1500.0
                            && metric.reliability.unwrap_or(0.0) >= 0.985
                            && metric.reliability.unwrap_or(0.0)
                                - current.reliability.unwrap_or(0.0)
                                >= 0.05
                        {
                            Some((
                                candidate.id.clone(),
                                metric.reliability.unwrap(),
                                metric.median.unwrap(),
                            ))
                        } else {
                            None
                        }
                    })
                    .collect();
                stable.sort_by(|a, b| {
                    b.1.total_cmp(&a.1)
                        .then(a.2.total_cmp(&b.2))
                        .then(a.0.cmp(&b.0))
                });
                if let Some(candidate) = stable.first() {
                    selected = Some(candidate.0.clone());
                    stability_target = true;
                    reason = "reliability-improved".to_owned();
                }
            }
        }
        if selected.is_none() {
            let mature = current_stats.is_some_and(|s| s.ready) && current_ok == Some(true);
            let mut ranked: Vec<_> = working
                .iter()
                .filter_map(|candidate| {
                    let metric = &scores[&candidate.id];
                    if mature && !metric.ready {
                        return None;
                    }
                    Some((
                        candidate.id.clone(),
                        if mature || urgent {
                            metric
                                .score
                                .unwrap_or(f64::from(candidate.latency_ms.unwrap()))
                        } else {
                            f64::from(candidate.latency_ms.unwrap())
                        },
                    ))
                })
                .collect();
            ranked.sort_by(|a, b| a.1.total_cmp(&b.1).then(a.0.cmp(&b.0)));
            if let Some((id, score)) = ranked.first() {
                let baseline = if mature {
                    current_stats.and_then(|s| s.score)
                } else {
                    request
                        .candidates
                        .iter()
                        .find(|c| Some(c.id.as_str()) == active)
                        .and_then(|c| c.latency_ms.map(f64::from))
                };
                if urgent || baseline.is_some_and(|before| improved(before, *score)) {
                    selected = Some(id.clone());
                }
            }
            reason = if urgent {
                "confirmed-current-route-failure"
            } else if mature {
                "historical-quality-comparison"
            } else {
                "insufficient-history-current-network"
            }
            .to_owned();
        }
    }
    let Some(target) = selected.filter(|id| Some(id.as_str()) != active) else {
        return Ok(finish(
            request,
            state,
            PlanIntent::Hold,
            &reason,
            request.current.clone(),
            hold_verified,
            "hold",
        ));
    };
    if target == BLOCK {
        urgent = true;
    }
    let previous_fresh = now > previous.at && now - previous.at <= FRESH_SECONDS;
    if target != BLOCK && current_ok == Some(false) {
        let confirmed = request
            .candidates
            .iter()
            .find(|c| Some(c.id.as_str()) == active)
            .is_some_and(|c| c.confirmed);
        if !(confirmed || previous_fresh && previous.failed.as_deref() == active) {
            state.failed = request.current.clone();
            return Ok(finish(
                request,
                state,
                PlanIntent::Hold,
                "confirm-active-failure",
                request.current.clone(),
                false,
                "hold",
            ));
        }
    }
    if !urgent {
        let last_target = if previous_fresh && previous.active.as_deref() == active {
            previous.target.as_deref()
        } else {
            None
        };
        let independent = now - previous.vote_at.unwrap_or(0.0) >= 60.0;
        if last_target != Some(target.as_str()) || !independent {
            state.active = request.current.clone();
            state.target = Some(target.clone());
            state.vote_at = if last_target == Some(target.as_str()) {
                previous.vote_at
            } else {
                Some(now)
            };
            return Ok(finish(
                request,
                state,
                PlanIntent::Hold,
                "confirm-next-round",
                request.current.clone(),
                hold_verified,
                "hold",
            ));
        }
        let measured = request
            .candidates
            .iter()
            .find(|c| c.id == target)
            .and_then(|c| c.latency_ms)
            .unwrap_or(u32::MAX);
        let current = request
            .candidates
            .iter()
            .find(|c| Some(c.id.as_str()) == active)
            .and_then(|c| c.latency_ms)
            .unwrap_or(0);
        if (stability_target && measured > 1500)
            || (!stability_target && !improved(f64::from(current), f64::from(measured)))
        {
            return Ok(finish(
                request,
                state,
                PlanIntent::Hold,
                "paired-comparison-hold",
                request.current.clone(),
                hold_verified,
                "hold",
            ));
        }
    }
    state.pending = Some(PendingEffect {
        from: request.current.clone(),
        target: target.clone(),
        previous_healthy: current_ok == Some(true),
        context: request.context.clone(),
        rollback: false,
    });
    Ok(finish(
        request,
        state,
        PlanIntent::Select(target),
        &reason,
        request.current.clone(),
        false,
        "switch-pending",
    ))
}

#[cfg(test)]
mod tests;
