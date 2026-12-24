//! Pure model for route transitions and recovery history.
//!
//! The macOS adapter owns collection and persistence.  This module only
//! validates typed records and returns a new history value.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;

pub type Generation = u64;
pub type TimestampMs = u64;
pub type GroupId = String;
pub type RouteId = String;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransitionKind {
    Probe,
    Hold,
    Switch,
    Restore,
    Rollback,
    Interrupted,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransitionReason {
    Initial,
    ServiceDegraded,
    CandidateSelected,
    RouteRecovered,
    Rollback,
    Manual,
    Cooldown,
    Superseded,
    Interrupted,
    Custom(String),
}

impl TransitionReason {
    pub fn from_legacy(value: impl Into<String>) -> Self {
        let value = value.into();
        match value.as_str() {
            "initial" => Self::Initial,
            "service-degraded" => Self::ServiceDegraded,
            "candidate-selected" => Self::CandidateSelected,
            "recovered" => Self::RouteRecovered,
            "rollback" => Self::Rollback,
            "manual" => Self::Manual,
            "cooldown" => Self::Cooldown,
            "superseded" => Self::Superseded,
            "interrupted" => Self::Interrupted,
            _ => Self::Custom(value),
        }
    }

    fn as_legacy(&self) -> &str {
        match self {
            Self::Initial => "initial",
            Self::ServiceDegraded => "service-degraded",
            Self::CandidateSelected => "candidate-selected",
            Self::RouteRecovered => "recovered",
            Self::Rollback => "rollback",
            Self::Manual => "manual",
            Self::Cooldown => "cooldown",
            Self::Superseded => "superseded",
            Self::Interrupted => "interrupted",
            Self::Custom(value) => value,
        }
    }
}

impl Serialize for TransitionReason {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_legacy())
    }
}

impl<'de> Deserialize<'de> for TransitionReason {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self::from_legacy)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecoveryStatus {
    ServiceDegraded,
    Hold,
    ConfirmNext,
    Recovered,
    Switched,
    Rollback,
    RollbackFailed,
    PreflightFailed,
    ComparisonHold,
    Cooldown,
    Superseded,
    Interrupted,
    Unavailable,
    Custom(String),
}

impl RecoveryStatus {
    pub fn from_legacy(value: impl Into<String>) -> Self {
        let value = value.into();
        match value.as_str() {
            "service-degraded" => Self::ServiceDegraded,
            "hold" => Self::Hold,
            "confirm-next" => Self::ConfirmNext,
            "recovered" => Self::Recovered,
            "switched" => Self::Switched,
            "rollback" => Self::Rollback,
            "rollback-failed" => Self::RollbackFailed,
            "preflight-failed" => Self::PreflightFailed,
            "comparison-hold" => Self::ComparisonHold,
            "cooldown" => Self::Cooldown,
            "superseded" => Self::Superseded,
            "interrupted" => Self::Interrupted,
            "unavailable" => Self::Unavailable,
            _ => Self::Custom(value),
        }
    }

    pub fn is_successful(&self) -> bool {
        matches!(self, Self::Hold | Self::Recovered | Self::Switched)
    }

    fn as_legacy(&self) -> &str {
        match self {
            Self::ServiceDegraded => "service-degraded",
            Self::Hold => "hold",
            Self::ConfirmNext => "confirm-next",
            Self::Recovered => "recovered",
            Self::Switched => "switched",
            Self::Rollback => "rollback",
            Self::RollbackFailed => "rollback-failed",
            Self::PreflightFailed => "preflight-failed",
            Self::ComparisonHold => "comparison-hold",
            Self::Cooldown => "cooldown",
            Self::Superseded => "superseded",
            Self::Interrupted => "interrupted",
            Self::Unavailable => "unavailable",
            Self::Custom(value) => value,
        }
    }
}

impl Serialize for RecoveryStatus {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_legacy())
    }
}

impl<'de> Deserialize<'de> for RecoveryStatus {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self::from_legacy)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RecoveryResult {
    pub status: RecoveryStatus,
    #[serde(default)]
    pub active: Option<RouteId>,
    #[serde(default)]
    pub candidate: Option<RouteId>,
    #[serde(default)]
    pub reason: Option<TransitionReason>,
    #[serde(default)]
    pub urgent: bool,
    #[serde(rename = "retryAt", default)]
    pub retry_at_ms: Option<TimestampMs>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TransitionInput {
    pub group: GroupId,
    pub generation: Generation,
    pub at_ms: TimestampMs,
    pub kind: TransitionKind,
    #[serde(default)]
    pub from: Option<RouteId>,
    #[serde(default)]
    pub to: Option<RouteId>,
    pub reason: TransitionReason,
    pub result: RecoveryResult,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TransitionRecord {
    pub group: GroupId,
    pub generation: Generation,
    pub at_ms: TimestampMs,
    pub kind: TransitionKind,
    #[serde(default)]
    pub from: Option<RouteId>,
    #[serde(default)]
    pub to: Option<RouteId>,
    pub reason: TransitionReason,
    pub result: RecoveryResult,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProbePlanItem {
    pub endpoint: RouteId,
    pub role: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProbeDeferral {
    pub reason: String,
    #[serde(rename = "refreshInSeconds", default)]
    pub refresh_in_seconds: Option<u64>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProbePlan {
    #[serde(default)]
    pub selected: Option<u32>,
    #[serde(default)]
    pub attempted: u32,
    #[serde(rename = "deferredGroups", default)]
    pub deferred_groups: BTreeMap<GroupId, ProbeDeferral>,
    #[serde(rename = "comparisonReused", default)]
    pub comparison_reused: bool,
    #[serde(rename = "budgetBlocked", default)]
    pub budget_blocked: Option<String>,
    #[serde(rename = "at", default)]
    pub at_ms: Option<TimestampMs>,
    #[serde(default)]
    pub groups: BTreeMap<GroupId, Vec<ProbePlanItem>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub scope: String,
    #[serde(rename = "finishedAt")]
    pub finished_at_ms: TimestampMs,
    pub decisions: BTreeMap<GroupId, RecoveryResult>,
    #[serde(rename = "probePlan")]
    pub probe_plan: ProbePlan,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Default)]
pub struct RecoveryHistory {
    #[serde(default)]
    pub transitions: Vec<TransitionRecord>,
    #[serde(default)]
    pub reports: Vec<RecoveryReport>,
    #[serde(default)]
    pub generations: BTreeMap<GroupId, Generation>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HistoryError {
    EmptyGroup,
    EmptyScope,
    EmptyRoute,
    StaleGeneration {
        actual: Generation,
        current: Generation,
    },
    GenerationOverflow,
}

impl std::fmt::Display for HistoryError {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyGroup => output.write_str("history group must not be empty"),
            Self::EmptyScope => output.write_str("history scope must not be empty"),
            Self::EmptyRoute => output.write_str("history route must not be empty"),
            Self::StaleGeneration { actual, current } => write!(
                output,
                "generation {actual} is older than current generation {current}"
            ),
            Self::GenerationOverflow => output.write_str("generation cannot be incremented"),
        }
    }
}

impl std::error::Error for HistoryError {}

pub fn next_generation(history: &RecoveryHistory, group: &str) -> Result<Generation, HistoryError> {
    if group.is_empty() {
        return Err(HistoryError::EmptyGroup);
    }
    history
        .generations
        .get(group)
        .copied()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or(HistoryError::GenerationOverflow)
}

pub fn append_transition(
    history: &RecoveryHistory,
    input: TransitionInput,
) -> Result<RecoveryHistory, HistoryError> {
    validate_group(&input.group)?;
    validate_optional_route(input.from.as_ref())?;
    validate_optional_route(input.to.as_ref())?;
    validate_optional_route(input.result.active.as_ref())?;
    validate_optional_route(input.result.candidate.as_ref())?;
    let current = history.generations.get(&input.group).copied().unwrap_or(0);
    if input.generation < current {
        return Err(HistoryError::StaleGeneration {
            actual: input.generation,
            current,
        });
    }

    let mut next = history.clone();
    next.generations
        .insert(input.group.clone(), input.generation.max(current));
    next.transitions.push(TransitionRecord {
        group: input.group,
        generation: input.generation,
        at_ms: input.at_ms,
        kind: input.kind,
        from: input.from,
        to: input.to,
        reason: input.reason,
        result: input.result,
    });
    Ok(next)
}

pub fn append_recovery_report(
    history: &RecoveryHistory,
    report: RecoveryReport,
) -> Result<RecoveryHistory, HistoryError> {
    if report.scope.is_empty() {
        return Err(HistoryError::EmptyScope);
    }
    let mut next = history.clone();
    next.reports.push(report);
    Ok(next)
}

pub fn latest_recovery_report<'a>(
    history: &'a RecoveryHistory,
    scope: &str,
) -> Option<&'a RecoveryReport> {
    if scope.is_empty() {
        return None;
    }
    history
        .reports
        .iter()
        .filter(|report| report.scope == scope)
        .max_by_key(|report| report.finished_at_ms)
}

pub fn latest_transition<'a>(
    history: &'a RecoveryHistory,
    group: &str,
) -> Option<&'a TransitionRecord> {
    if group.is_empty() {
        return None;
    }
    history
        .transitions
        .iter()
        .filter(|transition| transition.group == group)
        .max_by_key(|transition| (transition.generation, transition.at_ms))
}

fn validate_group(group: &str) -> Result<(), HistoryError> {
    if group.is_empty() {
        Err(HistoryError::EmptyGroup)
    } else {
        Ok(())
    }
}

fn validate_optional_route(route: Option<&RouteId>) -> Result<(), HistoryError> {
    if route.is_some_and(String::is_empty) {
        Err(HistoryError::EmptyRoute)
    } else {
        Ok(())
    }
}
