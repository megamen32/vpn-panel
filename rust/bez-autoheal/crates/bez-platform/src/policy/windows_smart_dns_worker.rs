//! Pure wire and evidence contract for the existing protected Windows Smart
//! DNS worker. It neither accesses disk nor starts, installs or trusts a task.
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_WORKER_FILE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BridgeError {
    InstallIdentityMismatch,
    WorkerNotVerified,
    InvalidRequestId,
    InvalidSocksPort,
    InvalidRule,
    RequestTooLarge,
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::InstallIdentityMismatch => {
                "Windows Smart DNS worker identity does not match the pinned build"
            }
            Self::WorkerNotVerified => {
                "Windows Smart DNS worker paths, owner, tasks or runtime files are not verified"
            }
            Self::InvalidRequestId => "invalid Windows Smart DNS request ID",
            Self::InvalidSocksPort => "invalid Windows Smart DNS SOCKS port",
            Self::InvalidRule => "invalid Windows Smart DNS domain rule",
            Self::RequestTooLarge => "Windows Smart DNS worker request exceeds its size limit",
        })
    }
}
impl std::error::Error for BridgeError {}

#[derive(Deserialize, PartialEq)]
enum InstallSchema {
    #[serde(rename = "bez.smartdns.install.v1")]
    V1,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstallReceipt {
    #[serde(rename = "schema")]
    _schema: InstallSchema,
    runtime_id: String,
    worker_sha256: String,
    compiler_sha256: String,
    #[serde(rename = "singBox")]
    _sing_box: String,
    #[serde(rename = "python")]
    _python: String,
}

/// Pinned values from the package, never populated from the installed receipt.
pub struct ExpectedWorker<'a> {
    pub runtime_id: &'a str,
    pub worker_sha256: &'a str,
    pub compiler_sha256: &'a str,
}

/// Evidence produced by the actual OS adapter. Receipt contents alone satisfy
/// none of these. In particular task verification includes owner/ACL, principal,
/// fixed action/arguments and recovery trigger; no arbitrary script is allowed.
#[derive(Clone, Copy)]
pub struct WorkerObservation {
    pub protected_paths: bool,
    pub owner_matches: bool,
    pub fixed_tasks_match: bool,
    pub runtime_files_match: bool,
}

#[derive(Debug)]
pub struct VerifiedWorker {
    runtime_id: String,
}

impl VerifiedWorker {
    pub fn runtime_id(&self) -> &str {
        &self.runtime_id
    }
}

fn lower_hex(value: &str, size: usize) -> bool {
    value.len() == size
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

pub fn verify_worker(
    expected: ExpectedWorker<'_>,
    receipt: &InstallReceipt,
    observation: WorkerObservation,
) -> Result<VerifiedWorker, BridgeError> {
    if !lower_hex(expected.runtime_id, 24)
        || !lower_hex(expected.worker_sha256, 64)
        || !lower_hex(expected.compiler_sha256, 64)
        || receipt.runtime_id != expected.runtime_id
        || receipt.worker_sha256 != expected.worker_sha256
        || receipt.compiler_sha256 != expected.compiler_sha256
    {
        return Err(BridgeError::InstallIdentityMismatch);
    }
    if !observation.protected_paths
        || !observation.owner_matches
        || !observation.fixed_tasks_match
        || !observation.runtime_files_match
    {
        return Err(BridgeError::WorkerNotVerified);
    }
    Ok(VerifiedWorker {
        runtime_id: receipt.runtime_id.clone(),
    })
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Proxy,
    Direct,
    Block,
}

/// Tuple order follows the existing worker compiler: action, suffixes, exact names.
#[derive(Debug, Serialize)]
pub struct Rule(pub RuleAction, pub Vec<String>, pub Vec<String>);

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthMode {
    Off,
    Warn,
    Strict,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkerRequest {
    schema: &'static str,
    id: String,
    enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    socks_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    health_mode: Option<HealthMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rules: Option<Vec<Rule>>,
}

fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
        })
}

fn check_rules(rules: &[Rule]) -> Result<(), BridgeError> {
    if rules.len() > 4096 {
        return Err(BridgeError::RequestTooLarge);
    }
    // Estimate before serializing so a caller cannot cause unbounded output
    // allocations. These checked strings need no escaping in JSON.
    let mut budget = 256usize;
    for Rule(_, suffixes, names) in rules {
        budget = budget.saturating_add(32);
        for domain in suffixes.iter().chain(names) {
            if !valid_domain(domain) {
                return Err(BridgeError::InvalidRule);
            }
            budget = budget.saturating_add(domain.len() + 3);
            if budget > MAX_WORKER_FILE_BYTES {
                return Err(BridgeError::RequestTooLarge);
            }
        }
    }
    Ok(())
}

pub fn start_request(
    _worker: &VerifiedWorker,
    id: &str,
    port: u16,
    mode: HealthMode,
    rules: Vec<Rule>,
) -> Result<WorkerRequest, BridgeError> {
    if !lower_hex(id, 32) {
        return Err(BridgeError::InvalidRequestId);
    }
    if port < 1024 {
        return Err(BridgeError::InvalidSocksPort);
    }
    check_rules(&rules)?;
    Ok(WorkerRequest {
        schema: "bez.smartdns.request.v1",
        id: id.into(),
        enabled: true,
        socks_port: Some(port),
        health_mode: Some(mode),
        rules: Some(rules),
    })
}

pub fn stop_request(_worker: &VerifiedWorker, id: &str) -> Result<WorkerRequest, BridgeError> {
    if !lower_hex(id, 32) {
        return Err(BridgeError::InvalidRequestId);
    }
    Ok(WorkerRequest {
        schema: "bez.smartdns.request.v1",
        id: id.into(),
        enabled: false,
        socks_port: None,
        health_mode: None,
        rules: None,
    })
}

#[derive(Deserialize)]
enum StatusSchema {
    #[serde(rename = "bez.smartdns.status.v1")]
    V1,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum WorkerState {
    Active,
    Warning,
    Off,
    Error,
    RecoveryPending,
}

/// Raw worker receipt, not the legacy PowerShell client's projected status.
/// OS code must read the bounded file from a verified protected directory.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkerStatus {
    #[serde(rename = "schema")]
    _schema: StatusSchema,
    state: WorkerState,
    running: bool,
    request: Option<String>,
    updated_at: String,
    #[serde(rename = "publicHealth")]
    _public_health: Option<Value>,
    #[serde(rename = "detail")]
    _detail: Option<String>,
    #[serde(rename = "restoration")]
    _restoration: Option<Value>,
}

impl WorkerStatus {
    pub fn updated_at(&self) -> &str {
        &self.updated_at
    }
}

#[derive(Clone, Copy)]
pub struct ActivationReadback<'a> {
    pub status: Option<&'a WorkerStatus>,
    /// Age of this receipt. Missing, invalid and future timestamps are None.
    pub age_seconds: Option<u64>,
    pub task_running: bool,
    pub effective_dns_verified: bool,
    pub deadline_elapsed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActivationDecision {
    Await,
    Active,
    ActiveWithWarning,
    RollbackRequired,
    RecoveryPending,
}

pub fn activation_decision(
    request_id: &str,
    mode: HealthMode,
    observed: ActivationReadback<'_>,
) -> ActivationDecision {
    if observed
        .status
        .is_some_and(|status| status.state == WorkerState::RecoveryPending)
    {
        return ActivationDecision::RecoveryPending;
    }
    if observed.deadline_elapsed {
        return ActivationDecision::RollbackRequired;
    }
    let current = observed.status.filter(|status| {
        lower_hex(request_id, 32)
            && status.request.as_deref() == Some(request_id)
            && status.running
            && observed.task_running
            && observed.age_seconds.is_some_and(|age| age < 25)
            && observed.effective_dns_verified
    });
    match current.map(|status| status.state) {
        Some(WorkerState::Active) => ActivationDecision::Active,
        Some(WorkerState::Warning) if matches!(mode, HealthMode::Warn) => {
            ActivationDecision::ActiveWithWarning
        }
        Some(WorkerState::Warning) => ActivationDecision::RollbackRequired,
        _ => ActivationDecision::Await,
    }
}

#[derive(Clone, Copy)]
pub struct StopReadback {
    pub disabled_request_matches: bool,
    pub tasks_stopped: bool,
    /// Count from independently verified journal readback. Missing/invalid is
    /// None unless the verified idle state proves a journal is not needed.
    pub unresolved_journal_entries: Option<usize>,
    /// DNS and proxy restored, or a later externally-owned setting preserved.
    pub network_restored_or_not_owned: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopDecision {
    Restored,
    RecoveryPending,
}

pub fn stop_decision(observed: StopReadback) -> StopDecision {
    if observed.disabled_request_matches
        && observed.tasks_stopped
        && observed.unresolved_journal_entries == Some(0)
        && observed.network_restored_or_not_owned
    {
        StopDecision::Restored
    } else {
        StopDecision::RecoveryPending
    }
}
