//! Persistence formats and recovery decisions for the BezVPN migration.
//!
//! This module deliberately stops at a typed plan boundary.  Adapters may
//! execute the returned file and update plans, while this module performs no
//! filesystem, process, network, clock, or random-number operations.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::cmp::Ordering;
use std::fmt;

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
