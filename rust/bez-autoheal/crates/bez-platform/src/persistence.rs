//! Persistence formats and recovery decisions for the Bez CLI migration.
//!
//! This module deliberately stops at a typed plan boundary.  Adapters may
//! execute the returned file and update plans, while this module performs no
//! filesystem, process, network, clock, or random-number operations.

use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

pub const INTERRUPTED_UPDATE_DETAIL: &str = "После перезапуска проверьте конфигурацию";
pub const INTERRUPTED_CLI_UPDATE_DETAIL: &str =
    "Предыдущее обновление было прервано; повторите установку.";
pub const ROLLBACK_FAILED_DETAIL: &str =
    "Не удалось подтвердить восстановление предыдущего маршрута";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PersistenceError {
    EmptyPath,
    NulInPath,
    InvalidTemporaryNonce,
    InvalidVersion(String),
    InvalidJournalSequence { expected: u64, actual: u64 },
    InvalidJournalOperation,
    Json(String),
}

impl fmt::Display for PersistenceError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPath => output.write_str("persistence path is empty"),
            Self::NulInPath => output.write_str("persistence path contains NUL"),
            Self::InvalidTemporaryNonce => output.write_str("temporary nonce is invalid"),
            Self::InvalidVersion(value) => write!(output, "invalid version: {value}"),
            Self::InvalidJournalSequence { expected, actual } => {
                write!(
                    output,
                    "invalid journal sequence: expected {expected}, got {actual}"
                )
            }
            Self::InvalidJournalOperation => output.write_str("journal operation does not match"),
            Self::Json(message) => write!(output, "JSON persistence error: {message}"),
        }
    }
}

impl std::error::Error for PersistenceError {}

impl From<serde_json::Error> for PersistenceError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error.to_string())
    }
}

/// A path is data passed to an adapter, never a path opened by this module.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StoragePath(String);

impl StoragePath {
    pub fn try_new(value: impl Into<String>) -> Result<Self, PersistenceError> {
        let value = value.into();
        if value.is_empty() {
            return Err(PersistenceError::EmptyPath);
        }
        if value.contains('\0') {
            return Err(PersistenceError::NulInPath);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AtomicWriteInput {
    pub target: StoragePath,
    pub bytes: Vec<u8>,
    pub temporary_nonce: String,
    pub mode: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AtomicWriteStep {
    CreateParentDirectory,
    CreateTemporaryExclusive { mode: u32 },
    WriteBytes,
    ReplaceTarget,
    RemoveTemporaryIfPresent,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AtomicWritePlan {
    pub target: StoragePath,
    pub temporary: StoragePath,
    pub bytes: Vec<u8>,
    pub mode: u32,
    pub steps: Vec<AtomicWriteStep>,
}

pub fn atomic_write_plan(input: AtomicWriteInput) -> Result<AtomicWritePlan, PersistenceError> {
    if input.temporary_nonce.is_empty()
        || input.temporary_nonce.contains('/')
        || input.temporary_nonce.contains('\\')
        || input.temporary_nonce.contains('\0')
    {
        return Err(PersistenceError::InvalidTemporaryNonce);
    }
    let temporary = StoragePath::try_new(format!(
        "{}.tmp-{}",
        input.target.as_str(),
        input.temporary_nonce
    ))?;
    Ok(AtomicWritePlan {
        target: input.target,
        temporary,
        bytes: input.bytes,
        mode: input.mode,
        steps: vec![
            AtomicWriteStep::CreateParentDirectory,
            AtomicWriteStep::CreateTemporaryExclusive { mode: input.mode },
            AtomicWriteStep::WriteBytes,
            AtomicWriteStep::ReplaceTarget,
            AtomicWriteStep::RemoveTemporaryIfPresent,
        ],
    })
}

pub fn json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, PersistenceError> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn from_json_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, PersistenceError> {
    Ok(serde_json::from_slice(bytes)?)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpdateState {
    Idle,
    Running,
    Done,
    Error,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UpdateStateRecord {
    pub state: UpdateState,
    pub detail: Option<String>,
    #[serde(rename = "startedAt")]
    pub started_at: Option<String>,
    #[serde(rename = "finishedAt")]
    pub finished_at: Option<String>,
}

pub fn idle_update_state() -> UpdateStateRecord {
    UpdateStateRecord {
        state: UpdateState::Idle,
        detail: None,
        started_at: None,
        finished_at: None,
    }
}

pub fn start_update(now: String) -> UpdateStateRecord {
    UpdateStateRecord {
        state: UpdateState::Running,
        detail: None,
        started_at: Some(now),
        finished_at: None,
    }
}

pub fn finish_update(
    running: &UpdateStateRecord,
    state: UpdateState,
    detail: Option<String>,
    now: String,
) -> UpdateStateRecord {
    UpdateStateRecord {
        state,
        detail,
        started_at: running.started_at.clone(),
        finished_at: Some(now),
    }
}

pub fn recover_update_state(state: &UpdateStateRecord, now: String) -> UpdateStateRecord {
    if state.state != UpdateState::Running {
        return state.clone();
    }
    UpdateStateRecord {
        state: UpdateState::Idle,
        detail: Some(INTERRUPTED_UPDATE_DETAIL.to_owned()),
        started_at: state.started_at.clone(),
        finished_at: Some(now),
    }
}

#[derive(Clone, Debug)]
pub struct Version {
    raw: String,
    parts: Vec<String>,
}

impl Version {
    pub fn parse(value: &str) -> Result<Self, PersistenceError> {
        let parts = value.split('.').collect::<Vec<_>>();
        if !(1..=4).contains(&parts.len())
            || parts
                .iter()
                .any(|part| part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err(PersistenceError::InvalidVersion(value.to_owned()));
        }
        Ok(Self {
            raw: value.to_owned(),
            parts: parts
                .into_iter()
                .map(|part| {
                    let normalized = part.trim_start_matches('0');
                    if normalized.is_empty() {
                        "0".to_owned()
                    } else {
                        normalized.to_owned()
                    }
                })
                .collect(),
        })
    }

    pub fn as_parts(&self) -> &[String] {
        &self.parts
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.parts == other.parts
    }
}

impl Eq for Version {}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        for (left, right) in self.parts.iter().zip(&other.parts) {
            match left.len().cmp(&right.len()) {
                Ordering::Equal => match left.cmp(right) {
                    Ordering::Equal => continue,
                    ordering => return ordering,
                },
                ordering => return ordering,
            }
        }
        self.parts.len().cmp(&other.parts.len())
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(&self.raw)
    }
}

impl Serialize for Version {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Version {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CliUpdateState {
    Idle,
    Checking,
    Checked,
    Available,
    Queued,
    Updating,
    Updated,
    Error,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CliUpdateReceipt {
    #[serde(rename = "currentVersion")]
    pub current_version: Version,
    #[serde(rename = "latestVersion")]
    pub latest_version: Option<Version>,
    #[serde(rename = "updateAvailable")]
    pub update_available: bool,
    #[serde(rename = "autoUpdateEnabled")]
    pub auto_update_enabled: bool,
    #[serde(rename = "workerPid")]
    pub worker_pid: Option<u32>,
    #[serde(rename = "checkedAt")]
    pub checked_at: Option<String>,
    pub state: CliUpdateState,
    pub error: Option<String>,
}

pub fn new_cli_update_receipt(
    current_version: Version,
    auto_update_enabled: bool,
) -> CliUpdateReceipt {
    CliUpdateReceipt {
        current_version,
        latest_version: None,
        update_available: false,
        auto_update_enabled,
        worker_pid: None,
        checked_at: None,
        state: CliUpdateState::Idle,
        error: None,
    }
}

pub fn mark_cli_check_started(receipt: &CliUpdateReceipt, worker_pid: u32) -> CliUpdateReceipt {
    let mut next = receipt.clone();
    next.state = CliUpdateState::Checking;
    next.worker_pid = Some(worker_pid);
    next.checked_at = None;
    next.error = None;
    next
}

pub fn mark_cli_check_finished(
    receipt: &CliUpdateReceipt,
    latest_version: Option<Version>,
    checked_at: String,
) -> CliUpdateReceipt {
    let mut next = receipt.clone();
    next.latest_version = latest_version;
    next.update_available = next
        .latest_version
        .as_ref()
        .is_some_and(|latest| latest > &next.current_version);
    next.worker_pid = None;
    next.checked_at = Some(checked_at);
    next.error = None;
    next.state = if next.update_available {
        CliUpdateState::Available
    } else {
        CliUpdateState::Checked
    };
    next
}

pub fn mark_cli_check_failed(
    receipt: &CliUpdateReceipt,
    error: impl Into<String>,
) -> CliUpdateReceipt {
    let mut next = receipt.clone();
    next.state = CliUpdateState::Error;
    next.latest_version = None;
    next.update_available = false;
    next.worker_pid = None;
    next.error = Some(error.into());
    next
}

pub fn mark_cli_update_started(receipt: &CliUpdateReceipt, worker_pid: u32) -> CliUpdateReceipt {
    let mut next = receipt.clone();
    next.state = CliUpdateState::Updating;
    next.worker_pid = Some(worker_pid);
    next.error = None;
    next
}

pub fn mark_cli_update_finished(
    receipt: &CliUpdateReceipt,
    installed_version: Version,
) -> CliUpdateReceipt {
    let mut next = receipt.clone();
    next.current_version = installed_version;
    next.latest_version = Some(next.current_version.clone());
    next.update_available = false;
    next.worker_pid = None;
    next.state = CliUpdateState::Updated;
    next.error = None;
    next
}

pub fn mark_cli_update_failed(
    receipt: &CliUpdateReceipt,
    error: impl Into<String>,
) -> CliUpdateReceipt {
    let mut next = receipt.clone();
    next.state = CliUpdateState::Error;
    next.worker_pid = None;
    next.error = Some(error.into());
    next
}

pub fn reconcile_cli_receipt(
    receipt: &CliUpdateReceipt,
    worker_is_alive: bool,
) -> CliUpdateReceipt {
    let mut next = receipt.clone();
    next.update_available = next
        .latest_version
        .as_ref()
        .is_some_and(|latest| latest > &next.current_version);
    if matches!(
        next.state,
        CliUpdateState::Checking | CliUpdateState::Updating
    ) && !worker_is_alive
    {
        next.state = CliUpdateState::Error;
        next.error = Some(INTERRUPTED_CLI_UPDATE_DETAIL.to_owned());
        next.worker_pid = None;
    } else if !next.update_available
        && matches!(
            next.state,
            CliUpdateState::Available | CliUpdateState::Queued
        )
    {
        next.state = CliUpdateState::Updated;
        next.error = None;
    }
    next
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalKind {
    UpdatePrepared,
    StageCreated,
    PreviousPreserved,
    Activated,
    Committed,
    RollbackStarted,
    RolledBack,
    RecoveryRequired,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub sequence: u64,
    pub operation_id: String,
    pub at: String,
    pub kind: JournalKind,
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Journal {
    pub entries: Vec<JournalEntry>,
}

pub fn append_journal(
    journal: &Journal,
    operation_id: impl Into<String>,
    at: impl Into<String>,
    kind: JournalKind,
    detail: Option<String>,
) -> Result<Journal, PersistenceError> {
    validate_journal(journal)?;
    let operation_id = operation_id.into();
    if let Some(last) = journal.entries.last() {
        if last.operation_id != operation_id {
            return Err(PersistenceError::InvalidJournalOperation);
        }
    }
    let sequence = journal
        .entries
        .last()
        .map_or(0, |entry| entry.sequence.saturating_add(1));
    let mut next = journal.clone();
    next.entries.push(JournalEntry {
        sequence,
        operation_id,
        at: at.into(),
        kind,
        detail,
    });
    Ok(next)
}

pub fn validate_journal(journal: &Journal) -> Result<(), PersistenceError> {
    let Some(first) = journal.entries.first() else {
        return Ok(());
    };
    let operation_id = &first.operation_id;
    for (index, entry) in journal.entries.iter().enumerate() {
        let expected = index as u64;
        if entry.sequence != expected {
            return Err(PersistenceError::InvalidJournalSequence {
                expected,
                actual: entry.sequence,
            });
        }
        if &entry.operation_id != operation_id {
            return Err(PersistenceError::InvalidJournalOperation);
        }
    }
    Ok(())
}

pub fn journal_json_line(entry: &JournalEntry) -> Result<Vec<u8>, PersistenceError> {
    json_bytes(entry)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AtomicUpdateInput {
    pub operation_id: String,
    pub current: StoragePath,
    pub staged: StoragePath,
    pub previous: StoragePath,
    pub current_version: Version,
    pub target_version: Version,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AtomicUpdateStep {
    StageDownload,
    PreservePrevious,
    ActivateStage,
    RunComponentUpdate,
    Commit,
    RestorePrevious,
    RemoveStage,
    RemovePrevious,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AtomicUpdatePlan {
    pub input: AtomicUpdateInput,
    pub steps: Vec<AtomicUpdateStep>,
    pub rollback_steps: Vec<AtomicUpdateStep>,
}

pub fn atomic_update_plan(input: AtomicUpdateInput) -> AtomicUpdatePlan {
    AtomicUpdatePlan {
        input,
        steps: vec![
            AtomicUpdateStep::StageDownload,
            AtomicUpdateStep::PreservePrevious,
            AtomicUpdateStep::ActivateStage,
            AtomicUpdateStep::RunComponentUpdate,
            AtomicUpdateStep::Commit,
            AtomicUpdateStep::RemovePrevious,
        ],
        rollback_steps: vec![
            AtomicUpdateStep::RestorePrevious,
            AtomicUpdateStep::RemoveStage,
        ],
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryAction {
    NoAction,
    RemoveStage,
    RestorePrevious,
}

pub fn recovery_action(journal: &Journal) -> Result<RecoveryAction, PersistenceError> {
    validate_journal(journal)?;
    Ok(match journal.entries.last().map(|entry| &entry.kind) {
        None | Some(JournalKind::Committed) | Some(JournalKind::RolledBack) => {
            RecoveryAction::NoAction
        }
        Some(JournalKind::UpdatePrepared) | Some(JournalKind::StageCreated) => {
            RecoveryAction::RemoveStage
        }
        Some(JournalKind::PreviousPreserved) => RecoveryAction::RestorePrevious,
        Some(JournalKind::Activated)
        | Some(JournalKind::RecoveryRequired)
        | Some(JournalKind::RollbackStarted) => RecoveryAction::RestorePrevious,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AutoHealStatus {
    Idle,
    Disabled,
    Checking,
    Healthy,
    Error,
    Custom(String),
}

impl Default for AutoHealStatus {
    fn default() -> Self {
        Self::Idle
    }
}

impl Serialize for AutoHealStatus {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let value = match self {
            Self::Idle => "idle",
            Self::Disabled => "disabled",
            Self::Checking => "checking",
            Self::Healthy => "healthy",
            Self::Error => "error",
            Self::Custom(value) => value,
        };
        serializer.serialize_str(value)
    }
}

impl<'de> Deserialize<'de> for AutoHealStatus {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Ok(match value.as_str() {
            "idle" => Self::Idle,
            "disabled" => Self::Disabled,
            "checking" => Self::Checking,
            "healthy" => Self::Healthy,
            "error" => Self::Error,
            _ => Self::Custom(value),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RollbackError {
    pub at: String,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoHealState {
    pub status: AutoHealStatus,
    #[serde(rename = "consecutiveFailures")]
    pub consecutive_failures: u64,
    #[serde(rename = "lastCheck")]
    pub last_check: Option<String>,
    pub detail: Option<String>,
    #[serde(rename = "lastSwitch")]
    pub last_switch: Option<String>,
    #[serde(rename = "lastAttemptEpoch")]
    pub last_attempt_epoch: u64,
    pub healing: bool,
    #[serde(rename = "lastRollbackError")]
    pub last_rollback_error: Option<RollbackError>,
}

impl Default for AutoHealState {
    fn default() -> Self {
        Self {
            status: AutoHealStatus::Idle,
            consecutive_failures: 0,
            last_check: None,
            detail: None,
            last_switch: None,
            last_attempt_epoch: 0,
            healing: false,
            last_rollback_error: None,
        }
    }
}

pub fn recover_auto_heal_state(state: &AutoHealState) -> AutoHealState {
    let mut next = state.clone();
    next.healing = false;
    next
}

pub fn retain_rollback_failure(state: &AutoHealState, at: String) -> AutoHealState {
    let mut next = state.clone();
    if next.last_rollback_error.is_none() {
        next.last_rollback_error = Some(RollbackError {
            at,
            detail: ROLLBACK_FAILED_DETAIL.to_owned(),
        });
    }
    next.status = AutoHealStatus::Error;
    next.detail = Some(ROLLBACK_FAILED_DETAIL.to_owned());
    next.healing = false;
    next
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DnsServiceSnapshot {
    pub addresses: Option<Vec<String>>,
    pub port: Option<u16>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SmartDnsSnapshot {
    pub services: BTreeMap<String, DnsServiceSnapshot>,
}

pub fn remove_restored_dns_services(
    snapshot: &SmartDnsSnapshot,
    restored_service_ids: &[String],
) -> SmartDnsSnapshot {
    let restored = restored_service_ids
        .iter()
        .collect::<std::collections::BTreeSet<_>>();
    SmartDnsSnapshot {
        services: snapshot
            .services
            .iter()
            .filter(|(service_id, _)| !restored.contains(service_id))
            .map(|(service_id, value)| (service_id.clone(), value.clone()))
            .collect(),
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RouteHistorySnapshot {
    pub value: Value,
}

pub fn auto_update_marker(enabled: bool) -> String {
    format!("enabled={}\n", if enabled { 1 } else { 0 })
}

pub fn auto_update_enabled(marker: &str) -> bool {
    marker.lines().any(|line| line == "enabled=1")
}
