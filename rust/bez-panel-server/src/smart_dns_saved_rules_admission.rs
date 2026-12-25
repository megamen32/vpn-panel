//! Pure candidate-only admission for the existing saved Smart DNS rules form.
//! Authorization, current-policy file locking, freshness, writes and sync remain
//! responsibilities of the existing Node handler. This module has no I/O.
use bez_domain::{
    routing_policy::RoutingRule,
    smart_dns_policy_normalize::{
        normalize_editor_rules, normalize_saved, PolicyNormalizationInputs,
    },
};
use serde_json::Value;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SavedRulesAdmissionError {
    InvalidForm,
    InvalidRulesJson,
    RulesMustBeArray,
    InvalidRules,
    RevisionConflict,
}

impl SavedRulesAdmissionError {
    /// Existing handler classifies envelope/Zod errors as 400 and JSON/rule
    /// failures as 500. No old raw error messages or request data cross here.
    pub fn legacy_status_code(self) -> u16 {
        match self {
            Self::InvalidForm => 400,
            Self::RevisionConflict => 409,
            Self::InvalidRulesJson | Self::RulesMustBeArray | Self::InvalidRules => 500,
        }
    }
}

pub struct SavedRulesAdmission {
    expected_revision: String,
    editor_rules: Vec<RoutingRule>,
}

impl std::fmt::Debug for SavedRulesAdmission {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("SavedRulesAdmission")
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct ComparedSavedRules<'a>(&'a SavedRulesAdmission);

fn revision_token(revision: &str) -> bool {
    revision.len() == 64
        && revision
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validate exactly the existing form's two fields; other envelope keys are ignored.
pub fn admit_saved_rules(body: &Value) -> Result<SavedRulesAdmission, SavedRulesAdmissionError> {
    use SavedRulesAdmissionError::*;
    let form = body.as_object().ok_or(InvalidForm)?;
    let rules = form
        .get("rules")
        .and_then(Value::as_str)
        .filter(|text| text.encode_utf16().take(2).count() == 2)
        .ok_or(InvalidForm)?;
    let revision = form
        .get("revision")
        .and_then(Value::as_str)
        .filter(|text| revision_token(text))
        .ok_or(InvalidForm)?;
    let raw: Value = serde_json::from_str(rules).map_err(|_| InvalidRulesJson)?;
    if !raw.is_array() {
        return Err(RulesMustBeArray);
    }
    let editor_rules = normalize_editor_rules(raw).map_err(|_| InvalidRules)?;
    Ok(SavedRulesAdmission {
        expected_revision: revision.to_owned(),
        editor_rules,
    })
}

impl SavedRulesAdmission {
    pub fn expected_revision(&self) -> &str {
        &self.expected_revision
    }

    pub fn editor_rules(&self) -> &[RoutingRule] {
        &self.editor_rules
    }

    /// Compare a caller-supplied trusted observation. This is NOT a CAS or a
    /// freshness proof, and cannot replace a storage-layer check under lock.
    pub fn check_observed_revision(
        &self,
        trusted_observed: &str,
    ) -> Result<ComparedSavedRules<'_>, SavedRulesAdmissionError> {
        if self.expected_revision != trusted_observed {
            return Err(SavedRulesAdmissionError::RevisionConflict);
        }
        Ok(ComparedSavedRules(self))
    }
}

impl ComparedSavedRules<'_> {
    /// Compute the existing saved shape only after comparing the revision.
    /// No persistence, timestamp, or delivery effects are performed.
    pub fn normalize_for_commit(
        &self,
        inputs: PolicyNormalizationInputs<'_>,
    ) -> Result<Vec<RoutingRule>, SavedRulesAdmissionError> {
        let rules = serde_json::to_value(self.0.editor_rules())
            .map_err(|_| SavedRulesAdmissionError::InvalidRules)?;
        normalize_saved(serde_json::json!({"rules": rules}), inputs)
            .map(|(rules, _)| rules)
            .map_err(|_| SavedRulesAdmissionError::InvalidRules)
    }
}
