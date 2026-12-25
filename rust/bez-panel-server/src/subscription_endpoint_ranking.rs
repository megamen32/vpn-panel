//! Imported assignment ranking: legacy precedence, not an ordinary total sort.
#[path = "subscription_ranking_snapshots.rs"]
pub mod snapshots;
use crate::{
    subscription_sqlx::{ExistingEndpointRanking, SqlxScopedEndpointProvider},
    subscription_token::EndpointScope,
};
use serde_json::Value;
use sqlx::{postgres::PgRow, types::Json, PgPool, Row};
use std::{cmp::Ordering, collections::HashMap, future::Future};

const FRESH_MS: i64 = 75 * 60_000;
const MIN_OBSERVATIONS: i32 = 20;
const MIN_SCORE: f64 = 50.0;
const QUIC_PENALTY: f64 = 2.0;
/// The small single-run V8 sort (initial monotonic run + stable binary
/// insertion) is verified across the supported Node oracle versions.
pub const MAX_VERIFIED_SELECTED: usize = 63;

/// Named columns from the existing assignment query. Deliberately neither
/// Debug nor Display: forwarding data can be credential-bearing.
pub struct AssignedEndpoint {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub address: String,
    pub port: i32,
    pub profile_id: String,
    pub enabled: bool,
    pub sort_order: i32,
    pub config: Value,
}

impl AssignedEndpoint {
    pub fn from_pg_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            label: row.try_get("label")?,
            kind: row.try_get("kind")?,
            address: row.try_get("address")?,
            port: row.try_get("port")?,
            profile_id: row.try_get("profile_id")?,
            enabled: row.try_get("enabled")?,
            sort_order: row.try_get("sort_order")?,
            config: row.try_get::<Json<Value>, _>("config")?.0,
        })
    }
}

/// Already projected by the existing endpoint-score engine. This boundary
/// applies only the legacy ranking penalty, never an alternative quality score.
pub struct EndpointScore {
    pub endpoint_id: String,
    pub effective_observations: i32,
    pub score: Option<f64>,
}

pub struct EndpointHealth {
    pub endpoint_id: String,
    pub pass_count: i32,
    pub fail_count: i32,
    /// Legacy Date.parse(checked_at), not the raw column in milliseconds.
    /// The default node-postgres timestamptz parser returns a Date, whose
    /// implicit string conversion truncates fractional seconds before parse.
    pub checked_at_ms: Option<i64>,
    pub latency_ms: Option<f64>,
}

pub struct RankingEvidence {
    pub now_ms: i64,
    pub scores: Vec<EndpointScore>,
    pub health: Vec<EndpointHealth>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RankingError {
    UnverifiedRunSize { selected: usize },
}

fn fresh(health: &EndpointHealth, now: i64) -> bool {
    health
        .checked_at_ms
        .and_then(|time| now.checked_sub(time))
        .is_some_and(|age| (0..=FRESH_MS).contains(&age))
}

fn total(health: &EndpointHealth) -> i64 {
    i64::from(health.pass_count) + i64::from(health.fail_count)
}

fn verified(health: Option<&EndpointHealth>, now: i64) -> bool {
    health.is_some_and(|h| {
        fresh(h, now)
            && total(h) >= 3
            && h.pass_count >= 2
            && f64::from(h.pass_count) / total(h) as f64 >= 0.7
    })
}

fn tier(health: Option<&EndpointHealth>, score: Option<&EndpointScore>, now: i64) -> u8 {
    if verified(health, now) {
        5
    } else if health
        .is_some_and(|h| fresh(h, now) && h.pass_count > 0 && h.pass_count >= h.fail_count)
    {
        4
    } else if score.is_some_and(|s| {
        s.effective_observations >= MIN_OBSERVATIONS && s.score.is_some_and(|v| v >= MIN_SCORE)
    }) {
        3
    } else if health.is_some_and(|h| h.pass_count > 0) {
        2
    } else if health.is_some_and(|h| fresh(h, now) && h.fail_count >= 3)
        || score.is_some_and(|s| {
            s.effective_observations >= MIN_OBSERVATIONS && s.score.is_some_and(|v| v < MIN_SCORE)
        })
    {
        0
    } else {
        1
    }
}

fn rating(endpoint: &AssignedEndpoint, score: Option<&EndpointScore>) -> Option<f64> {
    let v = score?.score?;
    Some(if endpoint.kind == "hysteria2" {
        v - QUIC_PENALTY
    } else {
        v
    })
}

fn numeric_sign(value: f64) -> Ordering {
    // JavaScript sort treats a NaN comparison result as equality.
    value.partial_cmp(&0.0).unwrap_or(Ordering::Equal)
}

struct RankedEndpoint {
    assigned: AssignedEndpoint,
    tier: u8,
    rating: Option<f64>,
    pass_rate: Option<f64>,
    latency: f64,
}

fn compare(
    a: &RankedEndpoint,
    b: &RankedEndpoint,
    legacy_id_cmp: &impl Fn(&str, &str) -> Ordering,
) -> Ordering {
    let stronger = b.tier.cmp(&a.tier);
    if stronger != Ordering::Equal {
        return stronger;
    }
    if let (Some(a), Some(b)) = (a.rating, b.rating) {
        if a != b {
            return numeric_sign(b - a);
        }
    }
    if let (Some(a), Some(b)) = (a.pass_rate, b.pass_rate) {
        if a != b {
            return numeric_sign(b - a);
        }
    }
    match (a.rating.is_some(), b.rating.is_some()) {
        (true, false) => return Ordering::Less,
        (false, true) => return Ordering::Greater,
        _ => {}
    }
    numeric_sign(a.latency - b.latency)
        .then_with(|| a.assigned.sort_order.cmp(&b.assigned.sort_order))
        .then_with(|| legacy_id_cmp(&a.assigned.id, &b.assigned.id))
}

fn legacy_small_sort<T>(mut rows: Vec<T>, compare: impl Fn(&T, &T) -> Ordering) -> Vec<T> {
    if rows.len() < 2 {
        return rows;
    }
    let less = |a: &T, b: &T| compare(a, b) == Ordering::Less;
    let descending = less(&rows[1], &rows[0]);
    let run = (2..rows.len())
        .find(|&i| less(&rows[i], &rows[i - 1]) != descending)
        .unwrap_or(rows.len());
    if descending {
        rows[..run].reverse();
    }
    for i in run..rows.len() {
        let mut lo = 0;
        let mut hi = i;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if less(&rows[i], &rows[mid]) {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        rows[lo..=i].rotate_right(1);
    }
    rows
}

/// Returns the same small-run sequence for the same DB input order and
/// explicit deployed collation. No Rust total sort is correct here: between
/// different pairs, either score, health or latency may decide the order.
pub fn rank_assigned_endpoints(
    rows: Vec<AssignedEndpoint>,
    evidence: &RankingEvidence,
    scope: EndpointScope,
    legacy_id_cmp: &impl Fn(&str, &str) -> Ordering,
) -> Result<Vec<AssignedEndpoint>, RankingError> {
    let health: HashMap<_, _> = evidence
        .health
        .iter()
        .map(|h| (h.endpoint_id.as_str(), h))
        .collect();
    let scores: HashMap<_, _> = evidence
        .scores
        .iter()
        .map(|s| (s.endpoint_id.as_str(), s))
        .collect();
    // Working never publishes an empty subscription: with no freshly
    // verified route (stale prober, broad outage) it falls back to All,
    // matching the Node panel since 2026-12-23.
    let scope = if scope == EndpointScope::Working
        && !rows.iter().any(|row| {
            row.enabled && verified(health.get(row.id.as_str()).copied(), evidence.now_ms)
        }) {
        EndpointScope::All
    } else {
        scope
    };
    let selected: Vec<_> = rows
        .into_iter()
        .filter_map(|row| {
            let h = health.get(row.id.as_str()).copied();
            if !row.enabled || (scope == EndpointScope::Working && !verified(h, evidence.now_ms)) {
                return None;
            }
            let s = scores.get(row.id.as_str()).copied();
            Some(RankedEndpoint {
                tier: tier(h, s, evidence.now_ms),
                rating: rating(&row, s),
                pass_rate: h.map(|h| f64::from(h.pass_count) / total(h).max(1) as f64),
                latency: h.and_then(|h| h.latency_ms).unwrap_or(f64::INFINITY),
                assigned: row,
            })
        })
        .collect();
    if selected.len() > MAX_VERIFIED_SELECTED {
        return Err(RankingError::UnverifiedRunSize {
            selected: selected.len(),
        });
    }
    Ok(
        legacy_small_sort(selected, |a, b| compare(a, b, legacy_id_cmp))
            .into_iter()
            .map(|r| r.assigned)
            .collect(),
    )
}

/// Required effects: the real legacy health/score snapshots and wall-clock
/// input. There is intentionally no empty-snapshot production fallback.
pub trait SubscriptionRankingEvidence: Send + Sync {
    fn load(
        &self,
        primary: &PgPool,
    ) -> impl Future<Output = Result<RankingEvidence, sqlx::Error>> + Send;
}

pub struct AccountEndpointRanking<S, C> {
    evidence: S,
    legacy_id_cmp: C,
}

impl<S, C> AccountEndpointRanking<S, C>
where
    S: SubscriptionRankingEvidence,
    C: Fn(&str, &str) -> Ordering + Send + Sync,
{
    /// Compose with the existing named-column assignment SQL and policy.
    /// The caller must supply a comparator matching its deployed Node locale.
    pub fn scoped_provider(evidence: S, legacy_id_cmp: C) -> SqlxScopedEndpointProvider<Self> {
        SqlxScopedEndpointProvider(Self {
            evidence,
            legacy_id_cmp,
        })
    }
}

impl<S, C> ExistingEndpointRanking for AccountEndpointRanking<S, C>
where
    S: SubscriptionRankingEvidence,
    C: Fn(&str, &str) -> Ordering + Send + Sync,
{
    type Endpoint = AssignedEndpoint;

    fn decode_assignment(&self, row: PgRow) -> Result<Self::Endpoint, sqlx::Error> {
        AssignedEndpoint::from_pg_row(&row)
    }

    async fn rank_scoped(
        &self,
        primary: &PgPool,
        rows: Vec<Self::Endpoint>,
        scope: EndpointScope,
    ) -> Result<Vec<Self::Endpoint>, sqlx::Error> {
        let evidence = self.evidence.load(primary).await?;
        rank_assigned_endpoints(rows, &evidence, scope, &self.legacy_id_cmp).map_err(|error| {
            let RankingError::UnverifiedRunSize { selected } = error;
            sqlx::Error::Protocol(format!(
                "subscription ranking not qualified for {selected} selected assignments"
            ))
        })
    }
}
