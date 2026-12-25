//! Candidate saved Smart DNS rule reader for an already-authorized caller.
//! No environment/default files or policy writes. Revisions use the existing normalized-rules format.
use bez_domain::{
    routing_policy::RoutingRule,
    smart_dns_policy_normalize::{normalize_saved, PolicyNormalizationInputs},
};
use serde_json::{json, Value};
use std::borrow::Cow;
use std::{future::Future, io, path::Path, time::Duration};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyReadError {
    InvalidPath,
    Unreadable,
    MalformedJson,
    InvalidRules,
    RevisionMismatch,
    Serialization,
}

/// Configuration and fallback are admitted by the caller, not discovered on disk.
#[derive(Clone, Copy)]
pub struct TrustedPolicyInputs<'a> {
    pub default_rules: &'a [RoutingRule],
    pub protected_proxy_suffixes: &'a [&'a str],
    pub openai_lan_suffixes: &'a [&'a str],
    pub openai_lan_domains: &'a [&'a str],
}

pub struct ObservedSmartDnsPolicy {
    rules: Vec<RoutingRule>,
    updated_at: Option<String>,
}

pub struct PreparedSmartDnsPolicy<'a> {
    observed: &'a ObservedSmartDnsPolicy,
    revision: Cow<'a, str>,
}

pub(super) fn canonical_rules_revision(rules: &[RoutingRule]) -> Result<String, PolicyReadError> {
    bez_domain::smart_dns_policy_normalize::canonical_rules_revision(rules)
        .map_err(|_| PolicyReadError::Serialization)
}

pub(super) fn parse_policy_bytes(bytes: &[u8]) -> Result<Value, serde_json::Error> {
    serde_json::from_str(&String::from_utf8_lossy(bytes))
}

impl ObservedSmartDnsPolicy {
    pub fn rules(&self) -> &[RoutingRule] {
        &self.rules
    }

    pub fn updated_at(&self) -> Option<&str> {
        self.updated_at.as_deref()
    }

    /// Reproduce the current panel's fingerprint: SHA-256 of UTF-8 compact
    /// JSON for exactly the observed normalized rule vector in wire field order.
    /// No persisted revision, timestamps, or other policy fields participate.
    pub fn prepare_canonical_revision(
        &self,
    ) -> Result<PreparedSmartDnsPolicy<'_>, PolicyReadError> {
        let revision = canonical_rules_revision(&self.rules)?;
        Ok(PreparedSmartDnsPolicy {
            observed: self,
            revision: Cow::Owned(revision),
        })
    }

    /// Legacy status re-normalizes observed (or default) rules before hashing.
    pub(super) fn legacy_status_revision(
        &self,
        inputs: PolicyNormalizationInputs<'_>,
    ) -> Result<String, PolicyReadError> {
        let rules =
            serde_json::to_value(self.rules()).map_err(|_| PolicyReadError::Serialization)?;
        let (rules, _) = normalize_saved(json!({"rules": rules}), inputs)
            .map_err(|_| PolicyReadError::InvalidRules)?;
        canonical_rules_revision(&rules)
    }

    /// The caller must obtain this revision and its rules together from the
    /// authoritative policy owner. Never accept a file's own revision field;
    /// nor present data read after that evidence goes stale as current.
    pub fn bind_revision<'a>(
        &'a self,
        revision: &'a str,
        authoritative_rules: &[RoutingRule],
    ) -> Result<PreparedSmartDnsPolicy<'a>, PolicyReadError> {
        if revision.is_empty() || self.rules != authoritative_rules {
            return Err(PolicyReadError::RevisionMismatch);
        }
        Ok(PreparedSmartDnsPolicy {
            observed: self,
            revision: Cow::Borrowed(revision),
        })
    }
}

impl PreparedSmartDnsPolicy<'_> {
    pub fn revision(&self) -> &str {
        self.revision.as_ref()
    }

    pub fn rules(&self) -> &[RoutingRule] {
        self.observed.rules()
    }

    pub fn to_json(&self) -> Value {
        let mut value = json!({"rules":self.rules(),"revision":self.revision()});
        if let Some(updated) = self.observed.updated_at() {
            value["updatedAt"] = json!(updated);
        }
        value
    }
}

async fn read_with<Read, ReadFuture, Wait, WaitFuture>(
    inputs: TrustedPolicyInputs<'_>,
    mut read: Read,
    mut wait: Wait,
) -> Result<ObservedSmartDnsPolicy, PolicyReadError>
where
    Read: FnMut() -> ReadFuture,
    ReadFuture: Future<Output = io::Result<Vec<u8>>>,
    Wait: FnMut() -> WaitFuture,
    WaitFuture: Future<Output = ()>,
{
    for attempt in 1..=3 {
        match read().await {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(ObservedSmartDnsPolicy {
                    rules: inputs.default_rules.to_vec(),
                    updated_at: None,
                })
            }
            Err(_) => return Err(PolicyReadError::Unreadable),
            Ok(bytes) => match parse_policy_bytes(&bytes) {
                Ok(value) => {
                    let normalization = PolicyNormalizationInputs {
                        protected_proxy_suffixes: inputs.protected_proxy_suffixes,
                        openai_lan_suffixes: inputs.openai_lan_suffixes,
                        openai_lan_domains: inputs.openai_lan_domains,
                    };
                    let (rules, updated_at) = normalize_saved(value, normalization)
                        .map_err(|_| PolicyReadError::InvalidRules)?;
                    return Ok(ObservedSmartDnsPolicy { rules, updated_at });
                }
                Err(_) if attempt < 3 => wait().await,
                Err(_) => return Err(PolicyReadError::MalformedJson),
            },
        }
    }
    unreachable!("all attempts return or retry")
}

/// Inspect only the caller's explicit canonical policy path. Retries are
/// restricted to JSON syntax errors during an atomic writer transition.
pub async fn read_smart_dns_policy(
    path: &Path,
    inputs: TrustedPolicyInputs<'_>,
) -> Result<ObservedSmartDnsPolicy, PolicyReadError> {
    if !path.is_absolute() {
        return Err(PolicyReadError::InvalidPath);
    }
    read_with(
        inputs,
        || tokio::fs::read(path),
        || tokio::time::sleep(Duration::from_millis(20)),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, future::ready};

    #[tokio::test]
    async fn malformed_json_retries_but_invalid_semantic_rules_do_not() {
        let config = TrustedPolicyInputs {
            default_rules: &[],
            protected_proxy_suffixes: &["protected.test"],
            openai_lan_suffixes: &["ai.test"],
            openai_lan_domains: &[],
        };
        let reads = Cell::new(0);
        let waits = Cell::new(0);
        let read = || {
            let count = reads.get() + 1;
            reads.set(count);
            let input = match count {
                1 | 2 => "{partial",
                _ => r#"{"rules":[]}"#,
            };
            ready(Ok(input.as_bytes().to_vec()))
        };
        let wait = || {
            waits.set(waits.get() + 1);
            ready(())
        };
        assert!(read_with(config, read, wait).await.is_ok());
        assert_eq!((reads.get(), waits.get()), (3, 2));
        let invalid = || ready(Ok(br#"{"rules":[{}]}"#.to_vec()));
        let forbidden_retry =
            || -> std::future::Ready<()> { panic!("semantic errors must not retry") };
        assert!(matches!(
            read_with(config, invalid, forbidden_retry).await,
            Err(PolicyReadError::InvalidRules)
        ));
    }
}
