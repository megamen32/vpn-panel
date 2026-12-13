//! Codex upload policy, independent of HTTP, subprocesses, clocks and selectors.
//! The caller persists returned state before probes and verifies topology before effects.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

const PARENT: &str = "openai-us-route";
const SELECTOR: &str = "openai-codex-route";
const BLOCKED: &str = "openai-us-blocked";
const PROBE_BYTES: u32 = 650_000;
const INTERVAL_MS: u64 = 300_000;
const FAST_INTERVAL_MS: u64 = 30_000;
const MAX_AGE_MS: u64 = 900_000;
const ROUND_TIMEOUT_MS: u64 = 120_000;
const MAX_CANDIDATES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CodexFamily {
    CodexRoute,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CodexOperation {
    #[default]
    Schedule,
    Observe,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodexPlanRequest {
    pub family: CodexFamily,
    pub schema_version: u32,
    #[serde(default)]
    pub operation: CodexOperation,
    pub now_ms: u64,
    pub round_id: String,
    pub generation: String,
    pub snapshot_valid: bool,
    pub current: String,
    pub parent_current: Option<String>,
    #[serde(default)]
    pub candidates: Vec<CodexCandidate>,
    pub light: Option<CodexLightState>,
    #[serde(default)]
    pub refresh: bool,
    pub state: Option<CodexHistory>,
    #[serde(default)]
    pub samples: Vec<CodexSample>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodexCandidate {
    pub id: String,
    pub port: u16,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct CodexLightLane {
    #[serde(alias = "Country")]
    pub country: String,
    pub ewma_ms: u32,
    pub ok_streak: u32,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct CodexLightState {
    pub available: bool,
    pub selection_verified: bool,
    pub chosen: String,
    pub lanes: BTreeMap<String, CodexLightLane>,
    pub preserve_leaf: BTreeMap<String, bool>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UploadResult {
    Pass,
    Stall,
    #[default]
    #[serde(alias = "")]
    Inconclusive,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct CodexLaneState {
    // These fields retain the existing Go history format, including second timestamps.
    pub checked: u64,
    pub result: UploadResult,
    pub bytes: u32,
    pub http: u16,
    pub port: u16,
    pub failures: u8,
    pub successes: u8,
    pub quarantined: bool,
    pub last_pass: u64,
    // Milliseconds and reserved identities distinguish two real same-second probes.
    pub checked_at_ms: Option<u64>,
    pub last_pass_ms: Option<u64>,
    pub last_attempt_ms: Option<u64>,
    pub last_sample_id: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct CodexHistory {
    pub lanes: BTreeMap<String, CodexLaneState>,
    pub parent: String,
    pub selected: String,
    pub generation: String,
    pub changed_at: u64,
    pub last_round_id: Option<String>,
    pub pending: Option<CodexPendingRound>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CodexProbeKind {
    Initial,
    Confirm,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodexProbe {
    pub id: String,
    pub port: u16,
    pub sample_id: String,
    pub kind: CodexProbeKind,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodexPendingRound {
    pub round_id: String,
    pub generation: String,
    pub current: String,
    pub primary: String,
    pub control: Option<String>,
    pub started_at_ms: u64,
    pub expected: Vec<CodexProbe>,
    pub received: Vec<String>,
    pub confirmation_issued: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodexSample {
    pub id: String,
    pub sample_id: String,
    pub checked_at_ms: u64,
    pub http: u16,
    pub bytes: u32,
    pub exit_code: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CodexAction {
    Hold,
    Probe,
    Select,
    Delegate,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodexPlan {
    pub family: CodexFamily,
    pub schema_version: u32,
    pub action: CodexAction,
    pub selected: String,
    pub reason: String,
    pub probes: Vec<CodexProbe>,
    pub state: CodexHistory,
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum PlanError {
    #[error("unsupported schema_version; expected 1")]
    Schema,
    #[error("invalid time, identifier or generation")]
    Context,
    #[error("invalid candidate topology or light snapshot")]
    Topology,
    #[error("invalid saved Codex state")]
    State,
    #[error("sample is not a fresh reserved observation")]
    Sample,
    #[error("probe round identity is missing, reused or inconsistent")]
    Round,
}

fn valid_key(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && value.bytes().all(|c| (32..127).contains(&c))
}
fn valid_tag(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}
fn checked_ms(lane: &CodexLaneState) -> Option<u64> {
    lane.checked_at_ms
        .or_else(|| lane.checked.checked_mul(1_000).filter(|at| *at > 0))
}
fn last_pass_ms(lane: &CodexLaneState) -> Option<u64> {
    lane.last_pass_ms
        .or_else(|| lane.last_pass.checked_mul(1_000).filter(|at| *at > 0))
}
fn age(now: u64, at: Option<u64>) -> Option<u64> {
    at.filter(|at| *at > 0).and_then(|at| now.checked_sub(at))
}
fn fresh(lane: &CodexLaneState, now: u64) -> bool {
    age(now, checked_ms(lane)).is_some_and(|age| age <= MAX_AGE_MS)
}
fn passing(lane: &CodexLaneState, now: u64) -> bool {
    lane.result == UploadResult::Pass && !lane.quarantined && fresh(lane, now)
}
fn hold(lane: &CodexLaneState, now: u64) -> bool {
    !lane.quarantined && age(now, last_pass_ms(lane)).is_some_and(|age| age < MAX_AGE_MS)
}

/// Auth rejection after the complete synthetic upload verifies the transport, not an account.
pub fn classify_upload(http: u16, bytes: u32, exit_code: i32) -> UploadResult {
    if http == 401 && bytes == PROBE_BYTES && exit_code == 0 {
        UploadResult::Pass
    } else if matches!(http, 0 | 100)
        && matches!(exit_code, 28 | 55 | 56)
        && bytes > 0
        && bytes < PROBE_BYTES
    {
        UploadResult::Stall
    } else {
        UploadResult::Inconclusive
    }
}

fn record(lane: &mut CodexLaneState, sample: &CodexSample) {
    lane.checked = sample.checked_at_ms / 1_000;
    lane.checked_at_ms = Some(sample.checked_at_ms);
    lane.last_sample_id = Some(sample.sample_id.clone());
    lane.http = sample.http;
    lane.bytes = sample.bytes;
    lane.result = classify_upload(sample.http, sample.bytes, sample.exit_code);
    match lane.result {
        UploadResult::Pass => {
            lane.last_pass = lane.checked;
            lane.last_pass_ms = lane.checked_at_ms;
            lane.failures = 0;
            lane.successes = lane.successes.saturating_add(1).min(2);
            if lane.successes >= 2 {
                lane.quarantined = false;
            }
        }
        UploadResult::Stall => {
            lane.successes = 0;
            lane.failures = lane.failures.saturating_add(1).min(2);
            if lane.failures >= 2 {
                lane.quarantined = true;
            }
        }
        UploadResult::Inconclusive => {
            lane.successes = 0;
            lane.failures = 0;
        }
    }
}

fn lane_eligible(light: &CodexLightState, id: &str) -> bool {
    light.lanes.get(id).is_some_and(|lane| lane.ok_streak > 0)
}
fn ranked(
    light: &CodexLightState,
    ports: &BTreeMap<String, u16>,
    state: &CodexHistory,
    now: u64,
) -> Vec<String> {
    let mut ranked: Vec<_> = ports
        .keys()
        .filter(|id| lane_eligible(light, id))
        .cloned()
        .collect();
    let bad = |id: &str| {
        state.lanes.get(id).is_some_and(|lane| {
            fresh(lane, now)
                && (lane.quarantined
                    || matches!(
                        lane.result,
                        UploadResult::Stall | UploadResult::Inconclusive
                    ))
        })
    };
    ranked.sort_by(|a, b| {
        bad(a)
            .cmp(&bad(b))
            .then_with(|| light.lanes[a].ewma_ms.cmp(&light.lanes[b].ewma_ms))
            .then_with(|| a.cmp(b))
    });
    ranked
}
fn pair(
    primary: &str,
    actual: &str,
    eligible: &[String],
    state: &CodexHistory,
    now: u64,
) -> Vec<String> {
    let current_control = actual != PARENT
        && actual != primary
        && state.lanes.get(actual).is_some_and(|lane| hold(lane, now))
        && eligible.iter().any(|id| id == actual);
    let standby = if current_control {
        Some(actual)
    } else {
        eligible
            .iter()
            .find(|id| id.as_str() != primary)
            .map(String::as_str)
    };
    let mut pair = vec![primary.to_owned()];
    if let Some(standby) = standby {
        pair.push(standby.to_owned());
    }
    pair
}
fn decision(
    primary: &str,
    actual: &str,
    light: &CodexLightState,
    ports: &BTreeMap<String, u16>,
    state: &CodexHistory,
    now: u64,
) -> String {
    let current_qualified = || {
        actual != PARENT
            && ports.contains_key(actual)
            && lane_eligible(light, actual)
            && state.lanes.get(actual).is_some_and(|lane| hold(lane, now))
    };
    let parent_lane = state.lanes.get(primary);
    if parent_lane.is_some_and(|lane| passing(lane, now)) {
        return primary.to_owned();
    }
    if parent_lane.is_none_or(|lane| !lane.quarantined || !fresh(lane, now)) {
        return if current_qualified() {
            actual.to_owned()
        } else {
            PARENT.to_owned()
        };
    }
    for tag in ranked(light, ports, state, now) {
        if tag != primary && state.lanes.get(&tag).is_some_and(|lane| passing(lane, now)) {
            return tag;
        }
    }
    if current_qualified() {
        actual.to_owned()
    } else {
        PARENT.to_owned()
    }
}

fn response(
    action: CodexAction,
    selected: &str,
    reason: &str,
    probes: Vec<CodexProbe>,
    state: CodexHistory,
) -> CodexPlan {
    CodexPlan {
        family: CodexFamily::CodexRoute,
        schema_version: 1,
        action,
        selected: selected.to_owned(),
        reason: reason.into(),
        probes,
        state,
    }
}
fn delegate(request: &CodexPlanRequest, mut state: CodexHistory, reason: &str) -> CodexPlan {
    state.pending = None;
    response(
        if request.current == PARENT {
            CodexAction::Hold
        } else {
            CodexAction::Delegate
        },
        PARENT,
        reason,
        Vec::new(),
        state,
    )
}
fn final_selection(
    request: &CodexPlanRequest,
    primary: &str,
    light: &CodexLightState,
    ports: &BTreeMap<String, u16>,
    mut state: CodexHistory,
) -> CodexPlan {
    state.pending = None;
    let selected = decision(
        primary,
        &request.current,
        light,
        ports,
        &state,
        request.now_ms,
    );
    let (action, reason) = if selected == request.current {
        (CodexAction::Hold, "qualified_selection_preserved")
    } else if selected == PARENT {
        (
            CodexAction::Delegate,
            "no_qualified_override_delegate_parent",
        )
    } else if selected == primary {
        (CodexAction::Select, "parent_upload_verified")
    } else {
        (CodexAction::Select, "parent_quarantined_verified_reserve")
    };
    response(action, &selected, reason, Vec::new(), state)
}

fn validate_state(state: &CodexHistory, now: u64) -> Result<(), PlanError> {
    if state.lanes.len() > MAX_CANDIDATES
        || state.changed_at > now / 1_000
        || (!state.parent.is_empty() && !valid_tag(&state.parent))
        || (!state.selected.is_empty() && !valid_tag(&state.selected))
        || (!state.generation.is_empty() && !valid_key(&state.generation))
        || state
            .last_round_id
            .as_deref()
            .is_some_and(|id| !valid_key(id))
        || state.lanes.iter().any(|(id, lane)| {
            !valid_tag(id)
                || lane.failures > 2
                || lane.successes > 2
                || lane.bytes > 1_000_000
                || [checked_ms(lane), last_pass_ms(lane), lane.last_attempt_ms]
                    .into_iter()
                    .any(|at| at.is_some_and(|at| at == 0 || at > now))
                || lane
                    .last_sample_id
                    .as_deref()
                    .is_some_and(|id| !valid_key(id))
        })
    {
        return Err(PlanError::State);
    }
    if let Some(pending) = &state.pending {
        let expected_ids: BTreeSet<_> = pending
            .expected
            .iter()
            .map(|probe| probe.sample_id.as_str())
            .collect();
        let received_ids: BTreeSet<_> = pending.received.iter().map(String::as_str).collect();
        let initial_count = pending
            .expected
            .iter()
            .filter(|probe| probe.kind == CodexProbeKind::Initial)
            .count();
        let confirm_count = pending
            .expected
            .iter()
            .filter(|probe| probe.kind == CodexProbeKind::Confirm)
            .count();
        if !valid_key(&pending.round_id)
            || !valid_key(&pending.generation)
            || !valid_tag(&pending.current)
            || !valid_tag(&pending.primary)
            || pending.control.as_deref().is_some_and(|id| !valid_tag(id))
            || pending.started_at_ms == 0
            || pending.started_at_ms > now
            || pending.expected.is_empty()
            || pending.expected.len() > 3
            || pending.generation != state.generation
            || state.last_round_id.as_deref() != Some(pending.round_id.as_str())
            || expected_ids.len() != pending.expected.len()
            || received_ids.len() != pending.received.len()
            || !received_ids.is_subset(&expected_ids)
            || pending.expected.iter().any(|probe| {
                !valid_tag(&probe.id) || !valid_key(&probe.sample_id) || probe.port <= 18_100
            })
            || !(1..=2).contains(&initial_count)
            || confirm_count > 1
            || pending.confirmation_issued != (confirm_count == 1)
        {
            return Err(PlanError::State);
        }
    }
    Ok(())
}

pub fn plan(request: &CodexPlanRequest) -> Result<CodexPlan, PlanError> {
    if request.schema_version != 1 {
        return Err(PlanError::Schema);
    }
    if request.now_ms == 0
        || !valid_key(&request.round_id)
        || request.round_id.len() > 128
        || !valid_tag(&request.current)
        || (request.snapshot_valid && !valid_key(&request.generation))
        || request
            .parent_current
            .as_deref()
            .is_some_and(|id| !valid_tag(id))
    {
        return Err(PlanError::Context);
    }
    if request.candidates.len() > MAX_CANDIDATES || request.samples.len() > 3 {
        return Err(PlanError::Topology);
    }
    let mut ports = BTreeMap::new();
    let mut used_ports = BTreeSet::new();
    for candidate in &request.candidates {
        if !valid_tag(&candidate.id)
            || [PARENT, SELECTOR, BLOCKED].contains(&candidate.id.as_str())
            || candidate.port <= 18_100
            || ports.insert(candidate.id.clone(), candidate.port).is_some()
            || !used_ports.insert(candidate.port)
        {
            return Err(PlanError::Topology);
        }
    }
    if let Some(light) = &request.light {
        if light.lanes.len() > MAX_CANDIDATES
            || light.preserve_leaf.len() > MAX_CANDIDATES
            || (!light.chosen.is_empty() && !valid_tag(&light.chosen))
            || light
                .lanes
                .iter()
                .any(|(id, lane)| !valid_tag(id) || lane.country.len() > 64)
            || light.preserve_leaf.keys().any(|id| !valid_tag(id))
        {
            return Err(PlanError::Topology);
        }
    }
    let mut state = request.state.clone().unwrap_or_default();
    validate_state(&state, request.now_ms)?;
    let same_generation = state.generation == request.generation;
    let previous_parent = state.parent.clone();
    if !same_generation {
        state.lanes.clear();
        state.pending = None;
        state.last_round_id = None;
        state.generation = request.generation.clone();
    }
    if state.selected != request.current {
        state.selected = request.current.clone();
        state.changed_at = request.now_ms / 1_000;
    }
    if !request.snapshot_valid
        || ports.is_empty()
        || (request.current != PARENT && !ports.contains_key(&request.current))
    {
        return Ok(delegate(request, state, "invalid_topology_delegate_parent"));
    }
    let Some(primary) = request
        .parent_current
        .as_deref()
        .filter(|id| ports.contains_key(*id))
    else {
        return Ok(delegate(request, state, "parent_selection_unavailable"));
    };
    let Some(light) = request.light.as_ref() else {
        return Ok(delegate(request, state, "light_snapshot_unavailable"));
    };
    let light_valid = light.available
        && light.selection_verified
        && light.chosen == primary
        && lane_eligible(light, primary);
    let preserve_leaf = same_generation
        && light.chosen == primary
        && ports.contains_key(&request.current)
        && light.preserve_leaf.get(&request.current) == Some(&true)
        && state
            .lanes
            .get(&request.current)
            .is_some_and(|lane| Some(&lane.port) == ports.get(&request.current));
    if !light_valid {
        state.pending = None;
        return Ok(if preserve_leaf {
            response(
                CodexAction::Hold,
                &request.current,
                "upstream_policy_preserves_qualified_leaf",
                Vec::new(),
                state,
            )
        } else {
            delegate(request, state, "light_selection_unverified_delegate_parent")
        });
    }
    state
        .lanes
        .retain(|id, lane| ports.get(id) == Some(&lane.port));
    state.parent = primary.to_owned();
    if state.pending.as_ref().is_some_and(|pending| {
        pending.generation != request.generation
            || pending.current != request.current
            || pending
                .expected
                .iter()
                .any(|probe| ports.get(&probe.id) != Some(&probe.port))
    }) {
        state.pending = None;
        return Ok(response(
            CodexAction::Hold,
            &request.current,
            "changed_context_discarded_probe_round",
            Vec::new(),
            state,
        ));
    }
    if state
        .pending
        .as_ref()
        .is_some_and(|pending| request.now_ms - pending.started_at_ms > ROUND_TIMEOUT_MS)
    {
        state.pending = None;
        if request.operation == CodexOperation::Observe {
            return Ok(response(
                CodexAction::Hold,
                &request.current,
                "expired_probe_round",
                Vec::new(),
                state,
            ));
        }
    }
    match request.operation {
        CodexOperation::Schedule => {
            if !request.samples.is_empty() {
                return Err(PlanError::Sample);
            }
            if state.pending.is_some() {
                return Ok(response(
                    CodexAction::Hold,
                    &request.current,
                    "reserved_probes_in_flight",
                    Vec::new(),
                    state,
                ));
            }
            if state.last_round_id.as_deref() == Some(request.round_id.as_str()) {
                return Err(PlanError::Round);
            }
            let eligible = ranked(light, &ports, &state, request.now_ms);
            let targets = pair(primary, &request.current, &eligible, &state, request.now_ms);
            let mut probes = Vec::new();
            for id in &targets {
                let lane = state
                    .lanes
                    .entry(id.clone())
                    .or_insert_with(|| CodexLaneState {
                        port: ports[id],
                        ..CodexLaneState::default()
                    });
                let interval = if request.refresh
                    || previous_parent != primary
                    || (lane.failures == 1 && !lane.quarantined)
                    || (lane.successes == 1 && lane.quarantined)
                {
                    FAST_INTERVAL_MS
                } else {
                    INTERVAL_MS
                };
                let last = checked_ms(lane).max(lane.last_attempt_ms);
                if age(request.now_ms, last).is_some_and(|age| age < interval) {
                    continue;
                }
                let probe = CodexProbe {
                    id: id.clone(),
                    port: ports[id],
                    sample_id: format!("{}:{}", request.round_id, probes.len()),
                    kind: CodexProbeKind::Initial,
                };
                lane.last_attempt_ms = Some(request.now_ms);
                probes.push(probe);
            }
            if probes.is_empty() {
                return Ok(final_selection(request, primary, light, &ports, state));
            }
            state.last_round_id = Some(request.round_id.clone());
            state.pending = Some(CodexPendingRound {
                round_id: request.round_id.clone(),
                generation: request.generation.clone(),
                current: request.current.clone(),
                primary: primary.to_owned(),
                control: targets.get(1).cloned(),
                started_at_ms: request.now_ms,
                expected: probes.clone(),
                received: Vec::new(),
                confirmation_issued: false,
            });
            Ok(response(
                CodexAction::Probe,
                &request.current,
                "scheduled_bounded_upload_probes",
                probes,
                state,
            ))
        }
        CodexOperation::Observe => {
            let mut pending = state.pending.take().ok_or(PlanError::Round)?;
            if pending.round_id != request.round_id {
                return Err(PlanError::Round);
            }
            let mut seen = BTreeSet::new();
            for sample in &request.samples {
                if !seen.insert(sample.sample_id.as_str())
                    || sample.bytes > 1_000_000
                    || sample.checked_at_ms < pending.started_at_ms
                    || sample.checked_at_ms > request.now_ms
                {
                    return Err(PlanError::Sample);
                }
                let expected = pending
                    .expected
                    .iter()
                    .find(|probe| probe.sample_id == sample.sample_id && probe.id == sample.id)
                    .ok_or(PlanError::Sample)?;
                if pending.received.contains(&sample.sample_id) {
                    continue;
                }
                let lane = state.lanes.get_mut(&sample.id).ok_or(PlanError::Sample)?;
                if lane.port != expected.port
                    || lane.last_sample_id.as_deref() == Some(sample.sample_id.as_str())
                    || checked_ms(lane).is_some_and(|at| sample.checked_at_ms < at)
                {
                    return Err(PlanError::Sample);
                }
                record(lane, sample);
                pending.received.push(sample.sample_id.clone());
            }
            if pending.received.len() != pending.expected.len() {
                state.pending = Some(pending);
                return Ok(response(
                    CodexAction::Hold,
                    &request.current,
                    "awaiting_reserved_probe_results",
                    Vec::new(),
                    state,
                ));
            }
            let primary_sampled = pending
                .expected
                .iter()
                .any(|probe| probe.id == pending.primary && probe.kind == CodexProbeKind::Initial);
            let primary_needs_confirmation =
                state.lanes.get(&pending.primary).is_some_and(|lane| {
                    lane.failures == 1
                        && !lane.quarantined
                        && checked_ms(lane).is_some_and(|at| at >= pending.started_at_ms)
                });
            let control_passed = pending
                .control
                .as_ref()
                .and_then(|id| state.lanes.get(id))
                .is_some_and(|lane| {
                    passing(lane, request.now_ms)
                        && age(request.now_ms, checked_ms(lane))
                            .is_some_and(|age| age < FAST_INTERVAL_MS)
                });
            if !pending.confirmation_issued
                && pending.primary == primary
                && primary_sampled
                && primary_needs_confirmation
                && control_passed
            {
                let probe = CodexProbe {
                    id: primary.to_owned(),
                    port: ports[primary],
                    sample_id: format!("{}:confirm", pending.round_id),
                    kind: CodexProbeKind::Confirm,
                };
                state
                    .lanes
                    .get_mut(primary)
                    .ok_or(PlanError::State)?
                    .last_attempt_ms = Some(request.now_ms);
                pending.expected.push(probe.clone());
                pending.confirmation_issued = true;
                state.pending = Some(pending);
                return Ok(response(
                    CodexAction::Probe,
                    &request.current,
                    "one_comparative_confirmation",
                    vec![probe],
                    state,
                ));
            }
            Ok(final_selection(request, primary, light, &ports, state))
        }
    }
}
