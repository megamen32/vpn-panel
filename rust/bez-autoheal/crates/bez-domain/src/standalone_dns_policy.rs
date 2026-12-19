//! Strict projection of the canonical panel Smart DNS policy snapshot to the
//! rule fields of a standalone Go resolver config. The input is the inner
//! `policy` object produced by the panel, not its gateway sync envelope,
//! account/client records, nor the older desktop Xray rule projection.
//!
//! Scope approval, provenance and freshness belong to the caller. A correctly
//! shaped revision is not proof of authenticity or freshness. This module
//! returns no listener, upstream, fallback, credential or transport settings.

use serde::de::{value::MapAccessDeserializer, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::value::RawValue;
use std::collections::BTreeSet;
use std::{fmt, marker::PhantomData};
use thiserror::Error;

pub const MAX_POLICY_SNAPSHOT_BYTES: usize = 1024 * 1024;
/// Match the existing installed client's download limit for the full envelope.
pub const MAX_DESKTOP_RESPONSE_BYTES: usize = 1024 * 1024;
pub const MAX_REVIEWED_DESKTOP_RULES_BYTES: usize = 256 * 1024;

#[derive(Debug, Error, Eq, PartialEq)]
pub enum PolicyProjectionError {
    #[error("Smart DNS policy snapshot exceeds the size limit")]
    TooLarge,
    #[error("desktop client-policy response exceeds the size limit")]
    DesktopResponseTooLarge,
    #[error("reviewed desktop Smart DNS snapshot exceeds the size limit")]
    DesktopSnapshotTooLarge,
    #[error("invalid desktop client-policy response")]
    InvalidDesktopResponse,
    #[error("invalid canonical Smart DNS policy snapshot")]
    InvalidSnapshot,
    #[error("invalid canonical Smart DNS policy revision")]
    InvalidRevision,
    #[error("canonical Smart DNS policy rules must not be empty")]
    EmptyRules,
    #[error("invalid or unsupported canonical Smart DNS policy row at index {0}")]
    InvalidRow(usize),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicySnapshot {
    revision: String,
    #[serde(deserialize_with = "object_rules")]
    rules: Vec<CanonicalRule>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CanonicalRule {
    id: String,
    text: String,
    #[serde(rename = "match")]
    selector: Selector,
    through: Vec<Target>,
    conditions: Vec<Condition>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Selector {
    Exact,
    Suffix,
    Set,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum Target {
    Direct,
    Vpn2,
    Vusa,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase")]
enum Condition {
    ExternalDns,
    InternalDns,
    Vpn,
}

/// Overlay for the owned Go process's config, not an independently runnable
/// config. Go remains the only interpreter of rule precedence and fallbacks.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GoPolicyFragment {
    policy_revision: String,
    rules: Vec<CanonicalRule>,
}

fn has_duplicates<T: Copy + Ord>(values: &[T]) -> bool {
    let mut seen = BTreeSet::new();
    values.iter().copied().any(|value| !seen.insert(value))
}

fn is_domain(text: &str) -> bool {
    text.len() <= 253
        && text.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'-' | b'_')
                })
        })
}

fn is_vpn_set(text: &str) -> bool {
    text.split_once(':').is_some_and(|(kind, name)| {
        matches!(kind, "geosite" | "geoip")
            && (1..=253).contains(&name.len())
            && name.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'-' | b'_' | b'.')
            })
    })
}

fn valid_rule(rule: &CanonicalRule) -> bool {
    (1..=256).contains(&rule.id.len())
        && rule.id.trim() == rule.id
        && !rule.id.chars().any(char::is_control)
        && !rule.through.is_empty()
        && !has_duplicates(&rule.through)
        && (!rule.through.contains(&Target::Direct) || rule.through.len() == 1)
        && !rule.conditions.is_empty()
        && !has_duplicates(&rule.conditions)
        && match rule.selector {
            Selector::Exact | Selector::Suffix => is_domain(&rule.text),
            Selector::Set => rule.conditions == [Condition::Vpn] && is_vpn_set(&rule.text),
        }
}

/// Accept exact canonical rows, or reject the entire snapshot. Never reorder,
/// deduplicate, reconstruct from proxy/direct/block tuples, or silently drop a
/// condition. In particular, two different rows with the same match are legal
/// because their order can determine the existing Go resolver's selection.
pub fn project_go_policy(input: &[u8]) -> Result<GoPolicyFragment, PolicyProjectionError> {
    if input.len() > MAX_POLICY_SNAPSHOT_BYTES {
        return Err(PolicyProjectionError::TooLarge);
    }
    let Object(snapshot): Object<PolicySnapshot> =
        serde_json::from_slice(input).map_err(|_| PolicyProjectionError::InvalidSnapshot)?;
    if snapshot.revision.len() != 64
        || !snapshot
            .revision
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(PolicyProjectionError::InvalidRevision);
    }
    if snapshot.rules.is_empty() {
        return Err(PolicyProjectionError::EmptyRules);
    }
    let mut ids = BTreeSet::new();
    for (index, rule) in snapshot.rules.iter().enumerate() {
        if !valid_rule(rule) || !ids.insert(rule.id.as_str()) {
            return Err(PolicyProjectionError::InvalidRow(index));
        }
    }
    Ok(GoPolicyFragment {
        policy_revision: snapshot.revision,
        rules: snapshot.rules,
    })
}

// Deserialize JSON objects without accepting Serde's positional struct fallback.
// Passing through MapAccess preserves duplicate field rejection in the DTO.
struct Object<T>(T);

impl<'de, T> Deserialize<'de> for Object<T>
where
    T: Deserialize<'de>,
{
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.write_str("a JSON object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }

        input.deserialize_map(ObjectVisitor(PhantomData))
    }
}

fn object_rules<'de, D>(input: D) -> Result<Vec<CanonicalRule>, D::Error>
where
    D: Deserializer<'de>,
{
    Vec::<Object<CanonicalRule>>::deserialize(input)
        .map(|objects| objects.into_iter().map(|Object(row)| row).collect())
}

// We need to distinguish omission (an older or unapproved response) from
// explicit null (malformed). Keep the exact nested bytes for its own limit.
fn present_raw<'de, D>(input: D) -> Result<Option<Box<RawValue>>, D::Error>
where
    D: Deserializer<'de>,
{
    Box::<RawValue>::deserialize(input).map(Some)
}

#[derive(Deserialize)]
struct DesktopResponse {
    #[serde(rename = "desktopSmartDns", default, deserialize_with = "present_raw")]
    snapshot: Option<Box<RawValue>>,
}

/// Extract only the explicit reviewed field in a schema=2 client-policy
/// response. The caller must own transport authentication and account scope;
/// this parser does not fetch, authenticate, apply, or recover from legacy
/// top-level rules. Unrelated legacy envelope fields are intentionally ignored.
pub fn project_desktop_policy_response(
    input: &[u8],
) -> Result<Option<GoPolicyFragment>, PolicyProjectionError> {
    if input.len() > MAX_DESKTOP_RESPONSE_BYTES {
        return Err(PolicyProjectionError::DesktopResponseTooLarge);
    }
    let Object(response): Object<DesktopResponse> =
        serde_json::from_slice(input).map_err(|_| PolicyProjectionError::InvalidDesktopResponse)?;
    response
        .snapshot
        .map(|snapshot| {
            let bytes = snapshot.get().as_bytes();
            if bytes.len() > MAX_REVIEWED_DESKTOP_RULES_BYTES {
                return Err(PolicyProjectionError::DesktopSnapshotTooLarge);
            }
            project_go_policy(bytes)
        })
        .transpose()
}
