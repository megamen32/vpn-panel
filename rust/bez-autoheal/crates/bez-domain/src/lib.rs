//! Pure domain model for the unified autoheal controller.
//!
//! This crate intentionally has no Tokio, sockets, filesystem or platform code.
//! All side effects are represented as Effect values returned by reduce.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub mod account_endpoint_scope;
pub mod auto_route;
pub mod codex;
pub mod geo;
pub mod guarded_start;
pub mod infrastructure;
pub mod macos_reducer;
pub mod measurement_dimensions;
pub mod openai;
pub mod subscription_consistency;
pub mod telegram;

pub use macos_reducer::{
    confirm_route, recover_failed_routes, restore_promotion, round, ConfirmInput, Generation,
    GroupDecision, GroupState, RecoveryInput, ReducerError, ReducerState, RestoreInput, RoundGroup,
    RoundInput, Strategy,
};

pub type CandidateId = String;
pub type Fingerprint = String;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkKind {
    Wired,
    Wifi,
    Cellular4g,
    Cellular5g,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NetworkContext {
    pub kind: NetworkKind,
    pub interface: String,
    pub fingerprint: Fingerprint,
    pub mtu: Option<u16>,
    pub ipv6: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    Tcp,
    Tls,
    Http,
    CodexUpload,
    TelegramMtproto,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    Timeout,
    ConnectionRefused,
    TlsHandshake,
    HttpStatus,
    UploadReset,
    Protocol,
    SelectorAck,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProbeObservation {
    pub candidate: CandidateId,
    pub network_fingerprint: Fingerprint,
    pub kind: ProbeKind,
    pub round_id: u64,
    pub round_total: u8,
    pub ok: bool,
    pub latency_ms: Option<u32>,
    pub error: Option<ErrorClass>,
    pub observed_at_ms: u64,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamEventKind {
    Connected,
    Eof,
    Reset,
    TlsFailure,
    Timeout,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StreamEvent {
    pub candidate: CandidateId,
    pub generation: u64,
    /// Empty values are accepted only for replaying pre-fingerprint logs.
    /// The reducer treats them as stale for the current network context.
    #[serde(default)]
    pub network_fingerprint: Fingerprint,
    pub kind: StreamEventKind,
    pub observed_at_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectorCapability {
    NewConnectionsOnly,
    ConnectionPinning,
    AtomicAck,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SelectorState {
    pub capabilities: Vec<SelectorCapability>,
    pub selected: Option<CandidateId>,
    pub generation: u64,
    pub pending_generation: Option<u64>,
}

impl SelectorState {
    pub fn supports(&self, capability: SelectorCapability) -> bool {
        self.capabilities.contains(&capability)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CandidateState {
    pub id: CandidateId,
    pub score_milli: i32,
    pub eligible: bool,
    pub success_streak: u8,
    pub failure_streak: u8,
    pub last_probe_ms: u64,
    pub last_success_ms: Option<u64>,
    pub last_failure_ms: Option<u64>,
    pub last_round_id: Option<u64>,
    pub current_round_seen: u8,
    pub current_round_total: u8,
    pub current_round_failed: bool,
    pub current_round_closed: bool,
    pub current_round_kinds: Vec<ProbeKind>,
    /// Bounded set of probe kinds that passed for the current network context.
    pub verified_kinds: Vec<ProbeKind>,
}

impl CandidateState {
    pub fn new(id: impl Into<CandidateId>) -> Self {
        Self {
            id: id.into(),
            score_milli: 0,
            eligible: false,
            success_streak: 0,
            failure_streak: 0,
            last_probe_ms: 0,
            last_success_ms: None,
            last_failure_ms: None,
            last_round_id: None,
            current_round_seen: 0,
            current_round_total: 0,
            current_round_failed: false,
            current_round_closed: false,
            current_round_kinds: Vec::new(),
            verified_kinds: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ActiveLease {
    pub candidate: CandidateId,
    pub generation: u64,
    pub since_ms: u64,
    pub expires_at_ms: u64,
    pub active_streams: u32,
    pub stream_failures: u8,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PendingSwitch {
    pub from: Option<CandidateId>,
    pub to: CandidateId,
    pub generation: u64,
    pub reason: SwitchReason,
    pub started_at_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchReason {
    InitialSelection,
    ActivePathDegraded,
    LeaseExpired,
    Manual,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RecoveryBudget {
    pub window_started_ms: u64,
    pub switches: u8,
    pub restarts: u8,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Policy {
    pub active_probe_kinds: Vec<ProbeKind>,
    pub required_probe_kinds: Vec<ProbeKind>,
    pub min_success_streak: u8,
    pub failure_streak_to_switch: u8,
    pub min_dwell_ms: u64,
    pub switch_cooldown_ms: u64,
    pub lease_ttl_ms: u64,
    pub score_hysteresis_milli: i32,
    pub max_switches_per_window: u8,
    pub max_candidates: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            active_probe_kinds: vec![ProbeKind::Http, ProbeKind::CodexUpload],
            required_probe_kinds: vec![ProbeKind::Tcp, ProbeKind::Tls, ProbeKind::Http],
            min_success_streak: 2,
            failure_streak_to_switch: 2,
            min_dwell_ms: 30_000,
            switch_cooldown_ms: 60_000,
            lease_ttl_ms: 300_000,
            score_hysteresis_milli: 80,
            max_switches_per_window: 4,
            max_candidates: 32,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct State {
    pub now_ms: u64,
    pub network: NetworkContext,
    pub candidates: BTreeMap<CandidateId, CandidateState>,
    pub selector: SelectorState,
    pub active: Option<ActiveLease>,
    pub pending_switch: Option<PendingSwitch>,
    pub recovery: RecoveryBudget,
    pub observe_only: bool,
}

impl State {
    pub fn new(network: NetworkContext, selector: SelectorState, observe_only: bool) -> Self {
        Self {
            now_ms: 0,
            network,
            candidates: BTreeMap::new(),
            selector,
            active: None,
            pending_switch: None,
            recovery: RecoveryBudget {
                window_started_ms: 0,
                switches: 0,
                restarts: 0,
            },
            observe_only,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Command {
    Tick {
        now_ms: u64,
    },
    ObserveNetwork {
        context: NetworkContext,
    },
    AddCandidate {
        candidate: CandidateState,
    },
    ProbeResult(ProbeObservation),
    Stream(StreamEvent),
    SelectorAck {
        generation: u64,
        ok: bool,
        error: Option<ErrorClass>,
    },
    CommitAck {
        generation: u64,
        ok: bool,
        error: Option<ErrorClass>,
    },
    ManualSwitch {
        candidate: CandidateId,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Effect {
    ScheduleActiveProbe {
        candidate: CandidateId,
        generation: u64,
        network: NetworkContext,
    },
    ScheduleProbeRound {
        candidates: Vec<CandidateId>,
        network: NetworkContext,
    },
    PrepareSelector {
        candidate: CandidateId,
        generation: u64,
    },
    CommitSelector {
        candidate: CandidateId,
        generation: u64,
    },
    RollbackSelector {
        previous: Option<CandidateId>,
        generation: u64,
    },
    ReconnectActive {
        candidate: CandidateId,
        generation: u64,
    },
    RestartAdapter {
        reason: String,
    },
    Telemetry(TelemetryEvent),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TelemetryEvent {
    pub at_ms: u64,
    pub node: String,
    pub network: NetworkKind,
    pub interface: String,
    pub network_fingerprint: Fingerprint,
    pub candidate: Option<CandidateId>,
    pub generation: u64,
    pub kind: String,
    pub latency_ms: Option<u32>,
    pub error: Option<ErrorClass>,
    pub reason: Option<SwitchReason>,
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DomainError {
    #[error("candidate limit reached")]
    CandidateLimit,
    #[error("candidate is not eligible")]
    CandidateNotEligible,
    #[error("stale generation")]
    StaleGeneration,
    #[error("switch is cooling down or budget is exhausted")]
    SwitchGuard,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transition {
    pub state: State,
    pub effects: Vec<Effect>,
}

pub fn reduce(mut state: State, command: Command, policy: &Policy) -> Transition {
    let mut effects = Vec::new();

    match command {
        Command::Tick { now_ms } => {
            state.now_ms = now_ms.max(state.now_ms);
            if state
                .now_ms
                .saturating_sub(state.recovery.window_started_ms)
                >= 3_600_000
            {
                state.recovery.window_started_ms = state.now_ms;
                state.recovery.switches = 0;
                state.recovery.restarts = 0;
            }
            if state.pending_switch.is_none() {
                if let Some(active) = state.active.as_ref() {
                    effects.push(Effect::ScheduleActiveProbe {
                        candidate: active.candidate.clone(),
                        generation: active.generation,
                        network: state.network.clone(),
                    });
                }
                let active_id = state
                    .active
                    .as_ref()
                    .map(|active| active.candidate.as_str());
                let ids = state
                    .candidates
                    .keys()
                    .filter(|id| Some(id.as_str()) != active_id)
                    .cloned()
                    .collect::<Vec<_>>();
                if !ids.is_empty() {
                    effects.push(Effect::ScheduleProbeRound {
                        candidates: ids,
                        network: state.network.clone(),
                    });
                }
            }
            if let Some(active) = state.active.as_ref() {
                if state.now_ms >= active.expires_at_ms && state.pending_switch.is_none() {
                    if let Some(candidate) = best_candidate(&state, policy, Some(&active.candidate))
                    {
                        begin_switch(
                            &mut state,
                            &mut effects,
                            candidate,
                            SwitchReason::LeaseExpired,
                            policy,
                        );
                    }
                }
            }
        }
        Command::ObserveNetwork { context } => {
            if context.fingerprint != state.network.fingerprint {
                state.network = context;
                for candidate in state.candidates.values_mut() {
                    candidate.eligible = false;
                    candidate.success_streak = 0;
                    candidate.failure_streak = 0;
                    candidate.last_round_id = None;
                    candidate.current_round_seen = 0;
                    candidate.current_round_total = 0;
                    candidate.current_round_failed = false;
                    candidate.current_round_closed = false;
                    candidate.current_round_kinds.clear();
                    candidate.verified_kinds.clear();
                }
                effects.push(Effect::Telemetry(telemetry(
                    &state,
                    "network_context_changed",
                    None,
                    None,
                    None,
                )));
            }
        }
        Command::AddCandidate { candidate } => {
            if !state.candidates.contains_key(&candidate.id)
                && state.candidates.len() >= policy.max_candidates
            {
                effects.push(Effect::Telemetry(telemetry(
                    &state,
                    "candidate_rejected_limit",
                    Some(candidate.id),
                    None,
                    None,
                )));
            } else {
                state.candidates.insert(candidate.id.clone(), candidate);
            }
        }
        Command::ProbeResult(observation) => {
            if observation.network_fingerprint != state.network.fingerprint
                || observation.generation != state.selector.generation
            {
                return Transition { state, effects };
            }
            let candidate_id = observation.candidate.clone();
            let active_candidate_match = state
                .active
                .as_ref()
                .map(|active| active.candidate == candidate_id)
                .unwrap_or(false);
            let mut active_probe_failure_round = false;
            if let Some(candidate) = state.candidates.get_mut(&candidate_id) {
                if candidate
                    .last_round_id
                    .map(|round_id| observation.round_id < round_id)
                    .unwrap_or(false)
                {
                    return Transition { state, effects };
                }
                let new_round = candidate.last_round_id != Some(observation.round_id);
                if new_round {
                    candidate.last_round_id = Some(observation.round_id);
                    candidate.current_round_seen = 0;
                    candidate.current_round_total = observation.round_total.max(1);
                    candidate.current_round_failed = false;
                    candidate.current_round_closed = false;
                    candidate.current_round_kinds.clear();
                }
                if candidate.current_round_closed
                    || candidate.current_round_kinds.contains(&observation.kind)
                {
                    return Transition { state, effects };
                }
                candidate.current_round_kinds.push(observation.kind);
                candidate.current_round_seen = candidate.current_round_seen.saturating_add(1);
                candidate.last_probe_ms = observation.observed_at_ms;
                if observation.ok {
                    candidate.last_success_ms = Some(observation.observed_at_ms);
                    if !candidate.verified_kinds.contains(&observation.kind) {
                        candidate.verified_kinds.push(observation.kind);
                    }
                    candidate.score_milli =
                        score_success(candidate.score_milli, observation.latency_ms);
                    candidate.eligible = candidate.success_streak >= policy.min_success_streak
                        && policy
                            .required_probe_kinds
                            .iter()
                            .all(|kind| candidate.verified_kinds.contains(kind));
                } else {
                    candidate.current_round_failed = true;
                    candidate.last_failure_ms = Some(observation.observed_at_ms);
                    candidate.score_milli = score_failure(candidate.score_milli);
                    // A single synthetic probe failure never directly switches the active route.
                }
                let round_completed = candidate.current_round_seen >= candidate.current_round_total;
                if round_completed {
                    if candidate.current_round_failed {
                        candidate.failure_streak = candidate.failure_streak.saturating_add(1);
                        candidate.success_streak = 0;
                    } else {
                        candidate.failure_streak = 0;
                        candidate.success_streak = candidate.success_streak.saturating_add(1);
                    }
                    candidate.eligible = !candidate.current_round_failed
                        && candidate.success_streak >= policy.min_success_streak
                        && policy
                            .required_probe_kinds
                            .iter()
                            .all(|kind| candidate.verified_kinds.contains(kind));
                    candidate.current_round_closed = true;
                    active_probe_failure_round =
                        active_candidate_match && candidate.current_round_failed;
                } else {
                    active_probe_failure_round = false;
                }
                effects.push(Effect::Telemetry(telemetry_probe(&state, &observation)));
            }
            if active_probe_failure_round && !state.observe_only {
                effects.push(Effect::ReconnectActive {
                    candidate: candidate_id.clone(),
                    generation: state.selector.generation,
                });
            }
            if active_probe_failure_round
                && state
                    .candidates
                    .get(&candidate_id)
                    .map(|candidate| candidate.failure_streak >= policy.failure_streak_to_switch)
                    .unwrap_or(false)
                && state.pending_switch.is_none()
            {
                let active_candidate = state.active.as_ref().map(|active| active.candidate.clone());
                if let Some(candidate) = best_candidate(&state, policy, active_candidate.as_deref())
                {
                    begin_switch(
                        &mut state,
                        &mut effects,
                        candidate,
                        SwitchReason::ActivePathDegraded,
                        policy,
                    );
                }
            }
        }
        Command::Stream(event) => {
            let matches_active = state
                .active
                .as_ref()
                .map(|active| {
                    event.network_fingerprint == state.network.fingerprint
                        && active.candidate == event.candidate
                        && active.generation == event.generation
                })
                .unwrap_or(false);
            effects.push(Effect::Telemetry(telemetry_stream(&state, &event)));
            if matches_active {
                let mut should_switch = false;
                let mut should_reconnect = false;
                if let Some(active) = state.active.as_mut() {
                    match event.kind {
                        StreamEventKind::Connected => {
                            active.active_streams = active.active_streams.saturating_add(1);
                            active.stream_failures = 0;
                        }
                        StreamEventKind::Eof
                        | StreamEventKind::Reset
                        | StreamEventKind::TlsFailure
                        | StreamEventKind::Timeout => {
                            active.active_streams = active.active_streams.saturating_sub(1);
                            active.stream_failures = active.stream_failures.saturating_add(1);
                            should_reconnect = true;
                        }
                    }
                    should_switch = active.stream_failures >= policy.failure_streak_to_switch;
                }
                if should_reconnect && !state.observe_only {
                    effects.push(Effect::ReconnectActive {
                        candidate: event.candidate.clone(),
                        generation: event.generation,
                    });
                }
                if should_switch && state.pending_switch.is_none() {
                    let active_candidate =
                        state.active.as_ref().map(|active| active.candidate.clone());
                    if let Some(candidate) =
                        best_candidate(&state, policy, active_candidate.as_deref())
                    {
                        begin_switch(
                            &mut state,
                            &mut effects,
                            candidate,
                            SwitchReason::ActivePathDegraded,
                            policy,
                        );
                    }
                }
            }
        }
        Command::ManualSwitch { candidate } => {
            if state
                .candidates
                .get(&candidate)
                .map(|candidate| candidate.eligible)
                .unwrap_or(false)
            {
                begin_switch(
                    &mut state,
                    &mut effects,
                    candidate,
                    SwitchReason::Manual,
                    policy,
                );
            } else {
                effects.push(Effect::Telemetry(telemetry(
                    &state,
                    "manual_switch_rejected",
                    Some(candidate),
                    None,
                    None,
                )));
            }
        }
        Command::SelectorAck {
            generation,
            ok,
            error,
        } => {
            let pending = state.pending_switch.clone();
            if pending
                .as_ref()
                .map(|pending| pending.generation != generation)
                .unwrap_or(true)
            {
                return Transition { state, effects };
            }
            if ok {
                let pending = pending.expect("pending checked above");
                // Prepare acknowledgement is not the commit. Keep the old active
                // lease until the adapter confirms the atomic commit.
                effects.push(Effect::CommitSelector {
                    candidate: pending.to.clone(),
                    generation,
                });
                effects.push(Effect::Telemetry(telemetry(
                    &state,
                    "selector_prepare_ack",
                    Some(pending.to),
                    None,
                    Some(pending.reason),
                )));
            } else {
                let pending = pending.expect("pending checked above");
                state.selector.pending_generation = None;
                state.pending_switch = None;
                effects.push(Effect::RollbackSelector {
                    previous: pending.from.clone(),
                    generation,
                });
                effects.push(Effect::Telemetry(TelemetryEvent {
                    at_ms: state.now_ms,
                    node: "unknown".to_string(),
                    network: state.network.kind,
                    interface: state.network.interface.clone(),
                    network_fingerprint: state.network.fingerprint.clone(),
                    candidate: Some(pending.to),
                    generation,
                    kind: "selector_switch_failed".to_string(),
                    latency_ms: None,
                    error,
                    reason: Some(pending.reason),
                }));
            }
        }
        Command::CommitAck {
            generation,
            ok,
            error,
        } => {
            let pending = state.pending_switch.clone();
            if pending
                .as_ref()
                .map(|pending| pending.generation != generation)
                .unwrap_or(true)
            {
                return Transition { state, effects };
            }
            let pending = pending.expect("pending checked above");
            if ok {
                state.selector.selected = Some(pending.to.clone());
                state.selector.generation = generation;
                state.selector.pending_generation = None;
                state.active = Some(ActiveLease {
                    candidate: pending.to.clone(),
                    generation,
                    since_ms: state.now_ms,
                    expires_at_ms: state.now_ms.saturating_add(policy.lease_ttl_ms),
                    active_streams: 0,
                    stream_failures: 0,
                });
                state.recovery.switches = state.recovery.switches.saturating_add(1);
                state.pending_switch = None;
                effects.push(Effect::Telemetry(telemetry(
                    &state,
                    "selector_switched",
                    Some(pending.to),
                    None,
                    Some(pending.reason),
                )));
            } else {
                state.selector.pending_generation = None;
                state.pending_switch = None;
                effects.push(Effect::RollbackSelector {
                    previous: pending.from.clone(),
                    generation,
                });
                effects.push(Effect::Telemetry(TelemetryEvent {
                    at_ms: state.now_ms,
                    node: "unknown".to_string(),
                    network: state.network.kind,
                    interface: state.network.interface.clone(),
                    network_fingerprint: state.network.fingerprint.clone(),
                    candidate: Some(pending.to),
                    generation,
                    kind: "selector_commit_failed".to_string(),
                    latency_ms: None,
                    error,
                    reason: Some(pending.reason),
                }));
            }
        }
    }

    Transition { state, effects }
}

fn score_success(previous: i32, latency_ms: Option<u32>) -> i32 {
    let latency_score = latency_ms
        .map(|latency| 1000_i32 - latency.min(900) as i32)
        .unwrap_or(500);
    ((previous * 3) + latency_score) / 4
}

fn score_failure(previous: i32) -> i32 {
    (previous * 3) / 4 - 100
}

fn best_candidate(state: &State, policy: &Policy, exclude: Option<&str>) -> Option<CandidateId> {
    let best = state
        .candidates
        .values()
        .filter(|candidate| {
            candidate.eligible && exclude.map(|id| id != candidate.id).unwrap_or(true)
        })
        .max_by_key(|candidate| candidate.score_milli)?;

    if let Some(active) = state.active.as_ref() {
        if best.score_milli < active_score(state, &active.candidate) + policy.score_hysteresis_milli
        {
            None
        } else {
            Some(best.id.clone())
        }
    } else {
        Some(best.id.clone())
    }
}

fn active_score(state: &State, id: &str) -> i32 {
    state
        .candidates
        .get(id)
        .map(|candidate| candidate.score_milli)
        .unwrap_or(i32::MIN / 2)
}

fn begin_switch(
    state: &mut State,
    effects: &mut Vec<Effect>,
    candidate: CandidateId,
    reason: SwitchReason,
    policy: &Policy,
) {
    if state.observe_only
        || state.pending_switch.is_some()
        || state.recovery.switches >= policy.max_switches_per_window
    {
        effects.push(Effect::Telemetry(telemetry(
            state,
            "switch_observed_only_or_guarded",
            Some(candidate),
            None,
            Some(reason),
        )));
        return;
    }

    if let Some(active) = state.active.as_ref() {
        if state.now_ms.saturating_sub(active.since_ms) < policy.min_dwell_ms
            || (state
                .now_ms
                .saturating_sub(state.recovery.window_started_ms)
                < policy.switch_cooldown_ms
                && state.recovery.switches > 0)
        {
            effects.push(Effect::Telemetry(telemetry(
                state,
                "switch_cooldown",
                Some(candidate),
                None,
                Some(reason),
            )));
            return;
        }
        if active.active_streams > 0
            && !state
                .selector
                .supports(SelectorCapability::ConnectionPinning)
        {
            effects.push(Effect::Telemetry(telemetry(
                state,
                "switch_blocked_active_streams_unpinned",
                Some(candidate),
                None,
                Some(reason),
            )));
            return;
        }
    }

    let generation = state.selector.generation.saturating_add(1);
    let from = state.active.as_ref().map(|active| active.candidate.clone());
    state.selector.pending_generation = Some(generation);
    state.pending_switch = Some(PendingSwitch {
        from,
        to: candidate.clone(),
        generation,
        reason,
        started_at_ms: state.now_ms,
    });
    effects.push(Effect::PrepareSelector {
        candidate,
        generation,
    });
}

fn telemetry(
    state: &State,
    kind: &str,
    candidate: Option<CandidateId>,
    error: Option<ErrorClass>,
    reason: Option<SwitchReason>,
) -> TelemetryEvent {
    TelemetryEvent {
        at_ms: state.now_ms,
        node: "unknown".to_string(),
        network: state.network.kind,
        interface: state.network.interface.clone(),
        network_fingerprint: state.network.fingerprint.clone(),
        candidate,
        generation: state.selector.generation,
        kind: kind.to_string(),
        latency_ms: None,
        error,
        reason,
    }
}

fn telemetry_probe(state: &State, observation: &ProbeObservation) -> TelemetryEvent {
    TelemetryEvent {
        at_ms: observation.observed_at_ms,
        node: "unknown".to_string(),
        network: state.network.kind,
        interface: state.network.interface.clone(),
        network_fingerprint: state.network.fingerprint.clone(),
        candidate: Some(observation.candidate.clone()),
        generation: observation.generation,
        kind: format!("probe_{:?}", observation.kind).to_lowercase(),
        latency_ms: observation.latency_ms,
        error: observation.error,
        reason: None,
    }
}

fn telemetry_stream(state: &State, event: &StreamEvent) -> TelemetryEvent {
    TelemetryEvent {
        at_ms: event.observed_at_ms,
        node: "unknown".to_string(),
        network: state.network.kind,
        interface: state.network.interface.clone(),
        network_fingerprint: state.network.fingerprint.clone(),
        candidate: Some(event.candidate.clone()),
        generation: event.generation,
        kind: format!("stream_{:?}", event.kind).to_lowercase(),
        latency_ms: None,
        error: None,
        reason: None,
    }
}

/// Outbounds that carry traffic to a VPN server, unlike `direct` or `block`.
/// The one list for choosing, measuring and showing servers.
pub fn is_server_protocol(protocol: Option<&str>) -> bool {
    matches!(
        protocol,
        Some("vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria" | "hysteria2")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (State, Policy) {
        let network = NetworkContext {
            kind: NetworkKind::Wired,
            interface: "eth0".into(),
            fingerprint: "wired-a".into(),
            mtu: Some(1500),
            ipv6: true,
        };
        let selector = SelectorState {
            capabilities: vec![
                SelectorCapability::ConnectionPinning,
                SelectorCapability::AtomicAck,
            ],
            selected: Some("a".into()),
            generation: 1,
            pending_generation: None,
        };
        let mut state = State::new(network, selector, false);
        state.active = Some(ActiveLease {
            candidate: "a".into(),
            generation: 1,
            since_ms: 0,
            expires_at_ms: 1_000_000,
            active_streams: 0,
            stream_failures: 0,
        });
        state.candidates.insert(
            "a".into(),
            CandidateState {
                id: "a".into(),
                score_milli: 800,
                eligible: true,
                success_streak: 2,
                failure_streak: 0,
                last_probe_ms: 0,
                last_success_ms: Some(0),
                last_failure_ms: None,
                last_round_id: Some(1),
                current_round_seen: 3,
                current_round_total: 3,
                current_round_failed: false,
                current_round_closed: true,
                current_round_kinds: vec![ProbeKind::Tcp, ProbeKind::Tls, ProbeKind::Http],
                verified_kinds: vec![ProbeKind::Tcp, ProbeKind::Tls, ProbeKind::Http],
            },
        );
        state.candidates.insert(
            "b".into(),
            CandidateState {
                id: "b".into(),
                score_milli: 950,
                eligible: true,
                success_streak: 2,
                failure_streak: 0,
                last_probe_ms: 0,
                last_success_ms: Some(0),
                last_failure_ms: None,
                last_round_id: Some(1),
                current_round_seen: 3,
                current_round_total: 3,
                current_round_failed: false,
                current_round_closed: true,
                current_round_kinds: vec![ProbeKind::Tcp, ProbeKind::Tls, ProbeKind::Http],
                verified_kinds: vec![ProbeKind::Tcp, ProbeKind::Tls, ProbeKind::Http],
            },
        );
        (
            state,
            Policy {
                min_dwell_ms: 0,
                switch_cooldown_ms: 0,
                ..Policy::default()
            },
        )
    }

    #[test]
    fn one_probe_failure_does_not_switch() {
        let (state, policy) = fixture();
        let transition = reduce(
            state,
            Command::ProbeResult(ProbeObservation {
                candidate: "a".into(),
                network_fingerprint: "wired-a".into(),
                kind: ProbeKind::Tls,
                round_id: 2,
                round_total: 1,
                ok: false,
                latency_ms: None,
                error: Some(ErrorClass::TlsHandshake),
                observed_at_ms: 1,
                generation: 1,
            }),
            &policy,
        );
        assert!(transition
            .effects
            .iter()
            .all(|effect| !matches!(effect, Effect::PrepareSelector { .. })));
    }

    #[test]
    fn stale_stream_event_is_telemetry_only() {
        let (state, policy) = fixture();
        let transition = reduce(
            state,
            Command::Stream(StreamEvent {
                candidate: "a".into(),
                generation: 0,
                network_fingerprint: "wired-a".into(),
                kind: StreamEventKind::Reset,
                observed_at_ms: 1,
            }),
            &policy,
        );
        assert_eq!(transition.state.active.unwrap().stream_failures, 0);
    }

    #[test]
    fn active_degradation_starts_switch_only_after_threshold() {
        let (mut state, policy) = fixture();
        state.now_ms = 100_000;
        let first = reduce(
            state,
            Command::Stream(StreamEvent {
                candidate: "a".into(),
                generation: 1,
                network_fingerprint: "wired-a".into(),
                kind: StreamEventKind::Reset,
                observed_at_ms: 100_000,
            }),
            &policy,
        );
        let second = reduce(
            first.state,
            Command::Stream(StreamEvent {
                candidate: "a".into(),
                generation: 1,
                network_fingerprint: "wired-a".into(),
                kind: StreamEventKind::Reset,
                observed_at_ms: 100_001,
            }),
            &policy,
        );
        assert!(second.effects.iter().any(
            |effect| matches!(effect, Effect::PrepareSelector { candidate, .. } if candidate == "b")
        ));
    }

    #[test]
    fn selector_failure_rolls_back_and_keeps_active() {
        let (mut state, policy) = fixture();
        state.now_ms = 100_000;
        let transition = reduce(
            state,
            Command::ManualSwitch {
                candidate: "b".into(),
            },
            &policy,
        );
        let generation = transition.state.pending_switch.as_ref().unwrap().generation;
        let failed = reduce(
            transition.state,
            Command::SelectorAck {
                generation,
                ok: false,
                error: Some(ErrorClass::SelectorAck),
            },
            &policy,
        );
        assert!(failed.state.pending_switch.is_none());
        assert_eq!(failed.state.active.unwrap().candidate, "a");
        assert!(failed
            .effects
            .iter()
            .any(|effect| matches!(effect, Effect::RollbackSelector { .. })));
    }

    #[test]
    fn commit_failure_rolls_back_without_promoting_new_lease() {
        let (mut state, policy) = fixture();
        state.now_ms = 100_000;
        let prepared = reduce(
            state,
            Command::ManualSwitch {
                candidate: "b".into(),
            },
            &policy,
        );
        let generation = prepared.state.pending_switch.as_ref().unwrap().generation;
        let acknowledged = reduce(
            prepared.state,
            Command::SelectorAck {
                generation,
                ok: true,
                error: None,
            },
            &policy,
        );
        assert_eq!(acknowledged.state.active.as_ref().unwrap().candidate, "a");
        let failed = reduce(
            acknowledged.state,
            Command::CommitAck {
                generation,
                ok: false,
                error: Some(ErrorClass::SelectorAck),
            },
            &policy,
        );
        assert_eq!(failed.state.active.unwrap().candidate, "a");
        assert!(failed.state.pending_switch.is_none());
        assert!(failed
            .effects
            .iter()
            .any(|effect| matches!(effect, Effect::RollbackSelector { .. })));
    }
}

pub mod benchmark_expectation;
pub mod target_probe_state;
