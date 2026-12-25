use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TEMP_FILE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LineStrategy {
    LeastPing,
    MaxSpeed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineHealth {
    Unknown,
    Healthy,
    Degraded,
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppliedLocalState {
    pub selected_endpoint: Option<String>,
    pub generation: u64,
    pub revision: String,
    pub receipt_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Line {
    pub id: String,
    pub domains: Vec<String>,
    pub candidate_endpoints: Vec<String>,
    pub strategy: LineStrategy,
    pub fallback_endpoint: Option<String>,
    pub enabled: bool,
    pub selected_endpoint: Option<String>,
    pub health_status: LineHealth,
    pub generation: u64,
    pub revision: String,
    pub applied_local_state: Option<AppliedLocalState>,
}

impl Line {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            domains: Vec::new(),
            candidate_endpoints: Vec::new(),
            strategy: LineStrategy::LeastPing,
            fallback_endpoint: None,
            enabled: true,
            selected_endpoint: None,
            health_status: LineHealth::Unknown,
            generation: 0,
            revision: "line-0".into(),
            applied_local_state: None,
        }
    }

    pub fn normalize(&mut self) {
        self.id = self.id.trim().to_owned();
        self.domains = unique(
            self.domains
                .drain(..)
                .map(|domain| domain.trim().to_ascii_lowercase()),
        );
        self.candidate_endpoints = unique(
            self.candidate_endpoints
                .drain(..)
                .map(|endpoint| endpoint.trim().to_owned()),
        );
        if self
            .fallback_endpoint
            .as_ref()
            .is_some_and(|endpoint| !self.candidate_endpoints.contains(endpoint))
        {
            self.fallback_endpoint = None;
        }
        if self
            .selected_endpoint
            .as_ref()
            .is_some_and(|endpoint| !self.candidate_endpoints.contains(endpoint))
        {
            self.selected_endpoint = None;
        }
    }

    pub fn validate(&self) -> Result<(), LineStateError> {
        if !crate::policy::site_rules::valid_group_id(&self.id) {
            return Err(LineStateError::InvalidLineId(self.id.clone()));
        }
        if self.candidate_endpoints.is_empty() {
            return Err(LineStateError::NoCandidates(self.id.clone()));
        }
        if self
            .fallback_endpoint
            .as_ref()
            .is_some_and(|endpoint| !self.candidate_endpoints.contains(endpoint))
        {
            return Err(LineStateError::UnknownEndpoint {
                line: self.id.clone(),
                endpoint: self.fallback_endpoint.clone().unwrap_or_default(),
            });
        }
        if self
            .selected_endpoint
            .as_ref()
            .is_some_and(|endpoint| !self.candidate_endpoints.contains(endpoint))
        {
            return Err(LineStateError::UnknownEndpoint {
                line: self.id.clone(),
                endpoint: self.selected_endpoint.clone().unwrap_or_default(),
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LineState {
    pub schema_version: u32,
    pub generation: u64,
    pub selected_line: Option<String>,
    pub lines: BTreeMap<String, Line>,
}

impl Default for LineState {
    fn default() -> Self {
        Self {
            schema_version: 1,
            generation: 0,
            selected_line: None,
            lines: BTreeMap::new(),
        }
    }
}

impl LineState {
    pub fn normalize(&mut self) -> Result<(), LineStateError> {
        for line in self.lines.values_mut() {
            line.normalize();
            line.validate()?;
        }
        if self
            .selected_line
            .as_ref()
            .is_some_and(|id| !self.lines.contains_key(id))
        {
            self.selected_line = None;
        }
        Ok(())
    }

    pub fn line_for_domain(&self, domain: &str) -> Option<&Line> {
        let domain = domain.trim().to_ascii_lowercase();
        let selected = self
            .selected_line
            .as_ref()
            .and_then(|id| self.lines.get(id))
            .filter(|line| line.enabled);
        self.lines
            .values()
            .find(|line| {
                line.enabled
                    && line
                        .domains
                        .iter()
                        .any(|rule| domain_matches(&domain, rule))
            })
            .or(selected)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LineReceipt {
    pub receipt_id: String,
    pub operation: String,
    pub generation: u64,
    pub selector_confirmed: bool,
    pub rollback_state: LineState,
    pub resulting_state: LineState,
}

#[derive(Debug)]
pub enum LineStateError {
    InvalidLineId(String),
    NoCandidates(String),
    UnknownLine(String),
    UnknownEndpoint { line: String, endpoint: String },
    Io(io::Error),
    Json(serde_json::Error),
    SelectorReadbackRequired,
}

impl fmt::Display for LineStateError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLineId(id) => write!(output, "invalid line id: {id}"),
            Self::NoCandidates(id) => write!(output, "line {id} has no candidate endpoints"),
            Self::UnknownLine(id) => write!(output, "unknown line: {id}"),
            Self::UnknownEndpoint { line, endpoint } => {
                write!(output, "line {line} does not contain endpoint {endpoint}")
            }
            Self::Io(error) => write!(output, "line state I/O error: {error}"),
            Self::Json(error) => write!(output, "line state JSON error: {error}"),
            Self::SelectorReadbackRequired => {
                output.write_str("selector readback confirmation is required")
            }
        }
    }
}

impl std::error::Error for LineStateError {}

impl From<io::Error> for LineStateError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for LineStateError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

#[derive(Clone, Debug)]
pub struct LineStore {
    pub state_path: PathBuf,
    pub receipt_path: PathBuf,
    pub transaction_path: PathBuf,
}

impl LineStore {
    pub fn new(state_path: impl Into<PathBuf>) -> Self {
        let state_path = state_path.into();
        let receipt_path = state_path.with_file_name("line-state.receipt.json");
        let transaction_path = state_path.with_file_name("line-state.transaction.json");
        Self {
            state_path,
            receipt_path,
            transaction_path,
        }
    }

    pub fn load(&self) -> Result<LineState, LineStateError> {
        self.recover_pending()?;
        if !self.state_path.exists() {
            return Ok(LineState::default());
        }
        let bytes = fs::read(&self.state_path)?;
        let mut state: LineState = serde_json::from_slice(&bytes)?;
        let before = state.clone();
        state.normalize()?;
        if state != before {
            return Ok(self
                .save(&before, &state, "migrate", true, false)?
                .resulting_state);
        }
        Ok(state)
    }

    pub fn save(
        &self,
        before: &LineState,
        after: &LineState,
        operation: &str,
        selector_confirmed: bool,
        dry_run: bool,
    ) -> Result<LineReceipt, LineStateError> {
        if !selector_confirmed {
            return Err(LineStateError::SelectorReadbackRequired);
        }
        self.recover_pending()?;
        let receipt_id = format!("line-{}-{}", operation, after.generation);
        let mut resulting_state = after.clone();
        for line in resulting_state
            .lines
            .values_mut()
            .filter(|line| line.generation == resulting_state.generation)
        {
            line.applied_local_state = Some(AppliedLocalState {
                selected_endpoint: line.selected_endpoint.clone(),
                generation: line.generation,
                revision: line.revision.clone(),
                receipt_id: receipt_id.clone(),
            });
        }
        let receipt = LineReceipt {
            receipt_id,
            operation: operation.to_owned(),
            generation: resulting_state.generation,
            selector_confirmed,
            rollback_state: before.clone(),
            resulting_state: resulting_state.clone(),
        };
        if dry_run {
            return Ok(receipt);
        }
        let transaction = LineTransaction {
            before: before.clone(),
            after: resulting_state.clone(),
            receipt: receipt.clone(),
            previous_receipt: self.read_receipt()?,
        };
        write_atomic(
            &self.transaction_path,
            &serde_json::to_vec_pretty(&transaction)?,
        )?;
        write_atomic(
            &self.state_path,
            &serde_json::to_vec_pretty(&resulting_state)?,
        )?;
        write_atomic(&self.receipt_path, &serde_json::to_vec_pretty(&receipt)?)?;
        remove_if_exists(&self.transaction_path)?;
        Ok(receipt)
    }

    fn read_receipt(&self) -> Result<Option<LineReceipt>, LineStateError> {
        if !self.receipt_path.exists() {
            return Ok(None);
        }
        Ok(Some(serde_json::from_slice(&fs::read(
            &self.receipt_path,
        )?)?))
    }

    fn recover_pending(&self) -> Result<(), LineStateError> {
        if !self.transaction_path.exists() {
            return Ok(());
        }
        let transaction: LineTransaction =
            serde_json::from_slice(&fs::read(&self.transaction_path)?)?;
        let state_committed = self.state_path.exists()
            && serde_json::from_slice::<LineState>(&fs::read(&self.state_path)?)?
                == transaction.after;
        let receipt_committed = self.receipt_path.exists()
            && serde_json::from_slice::<LineReceipt>(&fs::read(&self.receipt_path)?)?
                == transaction.receipt;
        if !(state_committed && receipt_committed) {
            write_atomic(
                &self.state_path,
                &serde_json::to_vec_pretty(&transaction.before)?,
            )?;
            match transaction.previous_receipt {
                Some(receipt) => {
                    write_atomic(&self.receipt_path, &serde_json::to_vec_pretty(&receipt)?)?
                }
                None => remove_if_exists(&self.receipt_path)?,
            }
        }
        remove_if_exists(&self.transaction_path)?;
        Ok(())
    }
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), io::Error> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("line-state");
    let sequence = NEXT_TEMP_FILE.fetch_add(1, Ordering::Relaxed);
    let temporary = path.with_file_name(format!(
        ".{file_name}.pending-{}-{sequence}",
        std::process::id()
    ));
    let mut file = fs::File::create(&temporary)?;
    use std::io::Write;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temporary, path)
}

fn remove_if_exists(path: &Path) -> Result<(), io::Error> {
    if path.exists() {
        fs::remove_file(path)?;
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct LineTransaction {
    before: LineState,
    after: LineState,
    receipt: LineReceipt,
    previous_receipt: Option<LineReceipt>,
}

fn unique(values: impl Iterator<Item = String>) -> Vec<String> {
    let mut result = Vec::new();
    for value in values.filter(|value| !value.is_empty()) {
        if !result.contains(&value) {
            result.push(value);
        }
    }
    result
}

fn domain_matches(domain: &str, rule: &str) -> bool {
    domain == rule || domain.ends_with(&format!(".{rule}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    static NEXT_TEMP_STATE: AtomicU64 = AtomicU64::new(0);

    fn temp_state_path() -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let sequence = NEXT_TEMP_STATE.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "bez-line-state-{}-{suffix}-{sequence}",
            std::process::id()
        ));
        fs::create_dir_all(&directory).expect("create temp state directory");
        directory.join("line-state.json")
    }

    #[test]
    fn legacy_named_line_keeps_its_identity_and_disabled_state() {
        let mut main = Line::new("main");
        main.candidate_endpoints = vec!["de-a".into()];
        let mut special = Line::new("bez-ai-us");
        special.domains = vec!["openai.com".into()];
        special.candidate_endpoints = vec!["us-a".into()];
        special.selected_endpoint = Some("us-a".into());
        special.fallback_endpoint = Some("us-a".into());
        special.enabled = false;
        special.generation = 17;
        special.revision = "saved-17".into();
        let mut state = LineState {
            selected_line: Some("main".into()),
            lines: BTreeMap::from([("main".into(), main), ("bez-ai-us".into(), special.clone())]),
            ..LineState::default()
        };
        state.normalize().unwrap();
        assert_eq!(state.lines["bez-ai-us"], special);
        assert!(state.lines["main"].domains.is_empty());
        assert_eq!(state.line_for_domain("api.openai.com").unwrap().id, "main");
        state.lines.get_mut("bez-ai-us").unwrap().enabled = true;
        assert_eq!(
            state.line_for_domain("api.openai.com").unwrap().id,
            "bez-ai-us"
        );
        state.lines.get_mut("bez-ai-us").unwrap().enabled = false;
        state.normalize().unwrap();
        assert_eq!(state.lines["bez-ai-us"].revision, "saved-17");
    }

    #[test]
    fn service_domains_obey_the_same_configured_membership_as_any_domain() {
        let mut state = LineState::default();
        let mut main = Line::new("main");
        main.domains = vec!["example.com".into()];
        main.candidate_endpoints = vec!["de-a".into()];
        let mut group = Line::new("work");
        group.domains = vec!["openai.com".into()];
        group.candidate_endpoints = vec!["us-a".into()];
        state.lines.insert("main".into(), main);
        state.lines.insert("work".into(), group);
        state.selected_line = Some("main".into());
        assert_eq!(state.line_for_domain("api.openai.com").unwrap().id, "work");
        assert_eq!(state.line_for_domain("other.example").unwrap().id, "main");
    }

    #[test]
    fn legacy_named_line_reload_does_not_create_a_destructive_migration() {
        let state_path = temp_state_path();
        let store = LineStore::new(&state_path);
        let mut line = Line::new("bez-ai-us");
        line.domains = vec!["openai.com".into()];
        line.candidate_endpoints = vec!["us-a".into()];
        line.selected_endpoint = Some("us-a".into());
        line.fallback_endpoint = Some("us-a".into());
        line.revision = "prior-history-7".into();
        let legacy = LineState {
            selected_line: Some("bez-ai-us".into()),
            lines: BTreeMap::from([("bez-ai-us".into(), line)]),
            ..LineState::default()
        };
        let original = serde_json::to_vec(&legacy).unwrap();
        fs::write(&state_path, &original).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded, legacy);
        assert_eq!(fs::read(&state_path).unwrap(), original);
        assert_eq!(store.load().unwrap(), legacy);
        let _ = fs::remove_dir_all(state_path.parent().unwrap());
    }

    #[test]
    fn save_records_applied_state_and_rollback_receipt() {
        let state_path = temp_state_path();
        let store = LineStore::new(&state_path);
        let before = LineState::default();
        let mut line = Line::new("main");
        line.candidate_endpoints = vec!["de-a".into()];
        line.selected_endpoint = Some("de-a".into());
        line.generation = 1;
        line.revision = "create-1".into();
        let after = LineState {
            generation: 1,
            selected_line: Some("main".into()),
            lines: BTreeMap::from([("main".into(), line)]),
            ..LineState::default()
        };

        let receipt = store
            .save(&before, &after, "create", true, false)
            .expect("save line state");
        let reloaded = store.load().expect("reload line state");
        assert_eq!(
            reloaded.lines["main"]
                .applied_local_state
                .as_ref()
                .map(|state| state.receipt_id.as_str()),
            Some(receipt.receipt_id.as_str())
        );
        assert_eq!(receipt.rollback_state, before);
        assert_eq!(receipt.resulting_state, reloaded);
        assert!(!store.transaction_path.exists());

        let _ = fs::remove_dir_all(state_path.parent().expect("temp parent"));
    }
}
