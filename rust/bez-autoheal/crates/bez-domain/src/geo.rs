//! Functional policy for the general US/DE/FI/WORLD gateway.
//! Endpoint parsing, catalogue I/O, network probes and stream ownership stay in adapters.

use crate::telegram::{fresh, is_known_country, MAX_CHOICES, MAX_GEO_AGE_MS};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const MAX_CANDIDATES: usize = 1024;
pub const MAX_VPS: usize = 32;
pub const MAX_PROBES: usize = 120;
const HISTORY_LIMIT: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GeoFamily {
    GeoRoute,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GeoOperation {
    #[default]
    View,
    Record,
    Sample,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GeoKind {
    Vps,
    Proxy5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
pub enum GeoGroup {
    #[serde(rename = "US")]
    Us,
    #[serde(rename = "DE")]
    De,
    #[serde(rename = "FI")]
    Fi,
    #[serde(rename = "WORLD")]
    World,
}

impl GeoGroup {
    const ALL: [Self; 4] = [Self::Us, Self::De, Self::Fi, Self::World];

    fn country(self) -> Option<&'static str> {
        match self {
            Self::Us => Some("US"),
            Self::De => Some("DE"),
            Self::Fi => Some("FI"),
            Self::World => None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GeoCandidate {
    pub id: String,
    pub kind: GeoKind,
    pub catalog_country: String,
    pub failover_tier: Option<u8>,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GeoObservation {
    pub id: String,
    pub fingerprint: String,
    pub ok: bool,
    pub country: Option<String>,
    pub latency_ms: Option<f64>,
    pub observed_at_ms: u64,
    /// Strictly increasing per endpoint; time.time_ns() is suitable for the adapter.
    pub sample_id: u64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeoScore {
    pub history: Vec<u8>,
    pub last_success_ms: Option<u64>,
    pub last_checked_at_ms: Option<u64>,
    pub latency_ms: Option<f64>,
    pub country: Option<String>,
    pub ok: bool,
    pub last_sample_id: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeoState {
    pub context: String,
    pub bindings: BTreeMap<String, String>,
    pub scores: BTreeMap<String, GeoScore>,
    pub selected: BTreeMap<GeoGroup, Option<String>>,
    pub cursor: u32,
    pub updated_ms: Option<u64>,
}

fn default_sample_size() -> u16 {
    24
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GeoPlanRequest {
    pub family: GeoFamily,
    pub schema_version: u32,
    #[serde(default)]
    pub operation: GeoOperation,
    pub now_ms: u64,
    pub context: String,
    pub candidates: Vec<GeoCandidate>,
    #[serde(default = "default_sample_size")]
    pub sample_size: u16,
    pub state: Option<GeoState>,
    #[serde(default)]
    pub observations: Vec<GeoObservation>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GeoEntry {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: GeoKind,
    pub country: Option<String>,
    pub latency_ms: Option<f64>,
    pub stability: f64,
    #[serde(rename = "failoverTier")]
    pub failover_tier: u8,
    pub last_success: Option<f64>,
    pub eligible: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GeoGroupPlan {
    pub ready: bool,
    pub selected: Option<String>,
    pub candidates: Vec<GeoEntry>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GeoSummary {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    pub mode: String,
    #[serde(rename = "updatedAt")]
    pub updated_at: Option<f64>,
    /// Catalogue source_stale is separate adapter I/O state.
    pub stale: bool,
    pub ready: bool,
    pub verified_us_exits: usize,
    pub eligible_candidates: usize,
    pub checked_candidates: usize,
    pub last_verified_seconds_ago: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GeoPlan {
    pub family: GeoFamily,
    pub schema_version: u32,
    pub groups: BTreeMap<GeoGroup, GeoGroupPlan>,
    pub choices: BTreeMap<GeoGroup, Vec<String>>,
    pub probes: Vec<String>,
    pub telegram_probe_order: Vec<String>,
    pub summary: GeoSummary,
    pub best_id: Option<String>,
    /// Cache deadline for decisions/staleness; age text describes this request's now_ms.
    pub valid_until_ms: Option<u64>,
    pub state: GeoState,
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum PlanError {
    #[error("unsupported schema_version; expected 1")]
    Schema,
    #[error("invalid time or context")]
    Context,
    #[error("invalid candidate identity, geography, tier, duplicate or bound")]
    Candidates,
    #[error("invalid saved state envelope")]
    State,
    #[error("invalid observation or operation bound")]
    Operation,
}

fn valid_key(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && value.bytes().all(|byte| byte.is_ascii_graphic())
}
fn allowed_country(country: &str) -> bool {
    country != "RU" && is_known_country(country)
}
fn valid_latency(latency: f64) -> bool {
    latency.is_finite() && (0.0..60_000.0).contains(&latency)
}
fn country_text(value: &str) -> bool {
    value.len() <= 8 && value.bytes().all(|byte| byte.is_ascii_graphic())
}
fn seconds(value: u64) -> f64 {
    value as f64 / 1_000.0
}

/// Preserve Python's ties-to-even rounding, including history fractions such as 1/16.
fn rounded_ratio(numerator: u64, denominator: u64) -> u64 {
    let quotient = numerator / denominator;
    let remainder = numerator % denominator;
    quotient
        + u64::from(
            remainder * 2 > denominator || (remainder * 2 == denominator && quotient % 2 == 1),
        )
}
fn stability(score: &GeoScore) -> f64 {
    if score.history.is_empty() {
        return 0.0;
    }
    let successes: u64 = score.history.iter().map(|value| u64::from(*value)).sum();
    rounded_ratio(successes * 1_000, score.history.len() as u64) as f64 / 1_000.0
}

fn valid_score(score: &GeoScore, now: u64) -> bool {
    let timestamps_valid = [score.last_success_ms, score.last_checked_at_ms]
        .into_iter()
        .all(|at| at.is_none_or(|at| at > 0 && at <= now));
    let order_valid = score.last_success_ms.is_none_or(|success| {
        score
            .last_checked_at_ms
            .is_some_and(|checked| success <= checked)
    });
    timestamps_valid
        && order_valid
        && score.history.len() <= HISTORY_LIMIT
        && score.history.iter().all(|value| *value <= 1)
        && score.latency_ms.is_none_or(valid_latency)
        && score.country.as_deref().is_none_or(country_text)
        && score.last_sample_id != Some(0)
        && (!score.ok
            || (score.last_success_ms.is_some()
                && score.latency_ms.is_some()
                && score.country.as_deref().is_some_and(allowed_country)
                && score.history.last() == Some(&1)))
}

fn tier(candidate: &GeoCandidate) -> u8 {
    if let Some(tier) = candidate.failover_tier {
        return tier;
    }
    let id = candidate.id.as_str();
    if candidate.kind == GeoKind::Proxy5 || id == "to-fi-ssh-via-us" {
        3
    } else if id.ends_with("-tailnet") {
        1
    } else if matches!(
        id,
        "to-de-httpupgrade" | "to-us-cdn2" | "to-fi-hysteria2" | "to-us-hysteria2"
    ) {
        0
    } else if id.starts_with("to-") {
        2
    } else {
        0
    }
}

fn record(state: &mut GeoState, sample: &GeoObservation) {
    let score = state.scores.entry(sample.id.clone()).or_default();
    if score
        .last_checked_at_ms
        .is_some_and(|last| sample.observed_at_ms < last)
        || score
            .last_sample_id
            .is_some_and(|last| sample.sample_id <= last)
    {
        return;
    }
    let ok = sample.ok
        && sample.country.as_deref().is_some_and(allowed_country)
        && sample.latency_ms.is_some_and(valid_latency);
    score.history.push(u8::from(ok));
    if score.history.len() > HISTORY_LIMIT {
        score.history.remove(0);
    }
    score.ok = ok;
    score.last_checked_at_ms = Some(sample.observed_at_ms);
    score.last_sample_id = Some(sample.sample_id);
    if let Some(country) = &sample.country {
        score.country = (!country.is_empty() && country_text(country)).then(|| country.clone());
    }
    if ok {
        let latency = sample.latency_ms.expect("qualified latency");
        score.latency_ms = Some(
            score
                .latency_ms
                .map_or(latency, |previous| previous * 0.7 + latency * 0.3),
        );
        score.last_success_ms = Some(sample.observed_at_ms);
    }
    state.updated_ms = Some(state.updated_ms.unwrap_or(0).max(sample.observed_at_ms));
}

fn cost(entry: &GeoEntry) -> f64 {
    entry.latency_ms.unwrap_or(f64::INFINITY) + 500.0 * (1.0 - entry.stability)
}
fn ranked(entries: &[GeoEntry]) -> Vec<&GeoEntry> {
    let mut ranked: Vec<_> = entries
        .iter()
        .filter(|entry| entry.eligible && entry.latency_ms.is_some())
        .collect();
    ranked.sort_by(|a, b| {
        a.failover_tier
            .cmp(&b.failover_tier)
            .then_with(|| cost(a).total_cmp(&cost(b)))
            .then_with(|| a.id.cmp(&b.id))
    });
    ranked
}

pub fn plan(request: &GeoPlanRequest) -> Result<GeoPlan, PlanError> {
    if request.schema_version != 1 {
        return Err(PlanError::Schema);
    }
    if request.now_ms == 0 || !valid_key(&request.context, 256) {
        return Err(PlanError::Context);
    }
    if !(1..=64).contains(&request.sample_size)
        || request.observations.len() > MAX_CANDIDATES
        || (request.operation != GeoOperation::Record && !request.observations.is_empty())
    {
        return Err(PlanError::Operation);
    }
    if request.candidates.len() > MAX_CANDIDATES
        || request
            .candidates
            .iter()
            .filter(|candidate| candidate.kind == GeoKind::Vps)
            .count()
            > MAX_VPS
    {
        return Err(PlanError::Candidates);
    }
    let mut candidates = BTreeMap::new();
    for candidate in &request.candidates {
        if !valid_key(&candidate.id, 128)
            || !valid_key(&candidate.fingerprint, 256)
            || !allowed_country(&candidate.catalog_country)
            || candidate.failover_tier.is_some_and(|tier| tier > 3)
            || (candidate.kind == GeoKind::Vps
                && !matches!(candidate.catalog_country.as_str(), "US" | "DE" | "FI"))
            || candidates
                .insert(candidate.id.as_str(), candidate)
                .is_some()
        {
            return Err(PlanError::Candidates);
        }
    }
    if request.state.as_ref().is_some_and(|state| {
        state.bindings.len() > MAX_CANDIDATES || state.scores.len() > MAX_CANDIDATES
    }) {
        return Err(PlanError::State);
    }
    let mut state = match &request.state {
        Some(state) if state.context == request.context => state.clone(),
        _ => GeoState {
            context: request.context.clone(),
            ..GeoState::default()
        },
    };
    if state
        .updated_ms
        .is_some_and(|at| at == 0 || at > request.now_ms)
        || state
            .selected
            .values()
            .flatten()
            .any(|id| !valid_key(id, 128))
    {
        return Err(PlanError::State);
    }
    // Per-record rejection preserves valid peers when one persisted observation is bad.
    state.scores.retain(|id, score| {
        candidates.get(id.as_str()).is_some_and(|candidate| {
            state.bindings.get(id) == Some(&candidate.fingerprint)
                && valid_score(score, request.now_ms)
        })
    });
    state.bindings = candidates
        .iter()
        .map(|(id, candidate)| ((*id).to_owned(), candidate.fingerprint.clone()))
        .collect();
    for sample in &request.observations {
        if !valid_key(&sample.id, 128) || !valid_key(&sample.fingerprint, 256) {
            return Err(PlanError::Operation);
        }
        if sample.sample_id == 0
            || sample.observed_at_ms == 0
            || sample.observed_at_ms > request.now_ms
            || !candidates
                .get(sample.id.as_str())
                .is_some_and(|candidate| candidate.fingerprint == sample.fingerprint)
        {
            continue;
        }
        record(&mut state, sample);
    }
    let mut groups = BTreeMap::new();
    let mut choices = BTreeMap::new();
    for group in GeoGroup::ALL {
        let mut entries = Vec::new();
        for (id, candidate) in &candidates {
            let score = state.scores.get(*id);
            let country = score.and_then(|score| score.country.as_deref());
            if group.country().is_some_and(|group_country| {
                country.unwrap_or(&candidate.catalog_country) != group_country
            }) {
                continue;
            }
            let eligible = score.is_some_and(|score| {
                score.ok
                    && fresh(score.last_success_ms, request.now_ms, MAX_GEO_AGE_MS)
                    && country.is_some_and(allowed_country)
                    && group
                        .country()
                        .is_none_or(|group_country| country == Some(group_country))
            });
            entries.push(GeoEntry {
                id: (*id).to_owned(),
                kind: candidate.kind,
                country: country.map(str::to_owned),
                latency_ms: score.and_then(|score| score.latency_ms),
                stability: score.map_or(0.0, stability),
                failover_tier: tier(candidate),
                last_success: score.and_then(|score| score.last_success_ms).map(seconds),
                eligible,
            });
        }
        let available = ranked(&entries);
        let mut selected = available.first().map(|entry| entry.id.clone());
        if let Some(current) = state
            .selected
            .get(&group)
            .and_then(Option::as_ref)
            .and_then(|current| available.iter().find(|entry| entry.id == *current))
        {
            if let Some(best) = available.first() {
                if current.failover_tier == best.failover_tier
                    && cost(current) <= cost(best) * 1.15 + 10.0
                {
                    selected = Some(current.id.clone());
                }
            }
        }
        let mut ordered = Vec::new();
        if let Some(selected) = &selected {
            ordered.push(selected.clone());
            ordered.extend(
                available
                    .iter()
                    .filter(|entry| entry.id != *selected)
                    .take(MAX_CHOICES - 1)
                    .map(|entry| entry.id.clone()),
            );
        }
        state.selected.insert(group, selected.clone());
        choices.insert(group, ordered);
        groups.insert(
            group,
            GeoGroupPlan {
                ready: selected.is_some(),
                selected,
                candidates: entries,
            },
        );
    }
    let mut probes = Vec::new();
    if request.operation == GeoOperation::Sample {
        let mut seen = BTreeSet::new();
        let mut add = |id: &str| {
            if seen.insert(id.to_owned()) {
                probes.push(id.to_owned());
            }
        };
        for (id, candidate) in &candidates {
            if candidate.kind == GeoKind::Vps {
                add(id);
            }
        }
        for group in GeoGroup::ALL {
            let group = &groups[&group];
            if let Some(selected) = &group.selected {
                add(selected);
            }
            for entry in ranked(&group.candidates)
                .into_iter()
                .filter(|entry| Some(&entry.id) != group.selected.as_ref())
                .take(5)
            {
                add(&entry.id);
            }
        }
        let discovery: Vec<_> = candidates
            .iter()
            .filter(|(_, candidate)| candidate.kind == GeoKind::Proxy5)
            .map(|(id, _)| *id)
            .collect();
        if !discovery.is_empty() {
            let start = state.cursor as usize % discovery.len();
            let count = usize::from(request.sample_size).min(discovery.len());
            for offset in 0..count {
                add(discovery[(start + offset) % discovery.len()]);
            }
            state.cursor = ((start + count) % discovery.len()) as u32;
        }
        debug_assert!(probes.len() <= MAX_PROBES);
    }
    let world = &groups[&GeoGroup::World];
    let mut telegram: Vec<_> = world
        .candidates
        .iter()
        .filter(|entry| entry.eligible && entry.latency_ms.is_some())
        .collect();
    telegram.sort_by(|a, b| {
        a.failover_tier
            .cmp(&b.failover_tier)
            .then_with(|| {
                a.latency_ms
                    .unwrap_or(f64::INFINITY)
                    .total_cmp(&b.latency_ms.unwrap_or(f64::INFINITY))
            })
            .then_with(|| a.id.cmp(&b.id))
    });
    let telegram_probe_order = telegram.iter().map(|entry| entry.id.clone()).collect();
    let last = state
        .scores
        .values()
        .filter_map(|score| score.last_success_ms)
        .max();
    let us = &groups[&GeoGroup::Us];
    let summary = GeoSummary {
        schema_version: 1,
        mode: "geo-auto".into(),
        updated_at: state.updated_ms.map(seconds),
        stale: !fresh(last, request.now_ms, MAX_GEO_AGE_MS),
        ready: us.ready,
        verified_us_exits: us.candidates.iter().filter(|entry| entry.eligible).count(),
        eligible_candidates: candidates.len(),
        checked_candidates: state.scores.len(),
        last_verified_seconds_ago: last.map(|at| rounded_ratio(request.now_ms - at, 1_000)),
    };
    let valid_until_ms = world
        .candidates
        .iter()
        .filter(|entry| entry.eligible)
        .filter_map(|entry| {
            state
                .scores
                .get(&entry.id)
                .and_then(|score| score.last_success_ms)
        })
        .chain(last)
        .filter_map(|at| at.checked_add(MAX_GEO_AGE_MS)?.checked_add(1))
        .filter(|deadline| *deadline > request.now_ms)
        .min();
    let best_id = us.selected.clone();
    Ok(GeoPlan {
        family: GeoFamily::GeoRoute,
        schema_version: 1,
        groups,
        choices,
        probes,
        telegram_probe_order,
        summary,
        best_id,
        valid_until_ms,
        state,
    })
}
