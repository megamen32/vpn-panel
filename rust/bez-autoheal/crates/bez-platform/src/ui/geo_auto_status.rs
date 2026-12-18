//! Read-only projection of the geo-auto controller status for panel adapters.
//! No fetching, clock reads, locale formatting, or route selection occurs here.
use serde::Serialize;
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::BTreeSet;

const MAX_CANDIDATES: usize = 1_000;
const HIGHLIGHT_LIMIT: usize = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum GroupId {
    Us,
    De,
    Fi,
    World,
}

impl GroupId {
    pub const ALL: [Self; 4] = [Self::Us, Self::De, Self::Fi, Self::World];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Us => "US",
            Self::De => "DE",
            Self::Fi => "FI",
            Self::World => "WORLD",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Freshness {
    Fresh,
    Stale,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Vps,
    Proxy5,
}

/// Deliberately excludes controller identifiers, addresses, and arbitrary extra fields.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Candidate {
    pub country: Option<String>,
    pub transport: Transport,
    pub eligible: bool,
    pub latency_ms: Option<f64>,
    pub stability: f64,
    pub last_success: Option<f64>,
    pub selected: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Group {
    pub id: GroupId,
    pub ready: bool,
    pub candidates: Vec<Candidate>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoAutoStatus {
    pub updated_at: Option<f64>,
    pub freshness: Freshness,
    pub groups: [Group; 4],
}

fn finite(value: &Value) -> Option<f64> {
    value.as_f64().filter(|n| n.is_finite())
}

fn nullable(value: &Value, parser: impl FnOnce(&Value) -> Option<f64>) -> Option<Option<f64>> {
    if value.is_null() {
        Some(None)
    } else {
        parser(value).map(Some)
    }
}

fn candidates(value: &Value, selected: Option<&str>) -> Option<Vec<Candidate>> {
    let source = value
        .as_array()
        .filter(|rows| rows.len() <= MAX_CANDIDATES)?;
    let rows = source
        .iter()
        .map(|row| candidate(row, selected))
        .collect::<Option<Vec<_>>>()?;
    let unique = rows.iter().map(|(id, _)| *id).collect::<BTreeSet<_>>();
    if unique.len() != source.len()
        || selected.is_some() && !rows.iter().any(|(_, row)| row.selected && row.eligible)
    {
        return None;
    }
    Some(rows.into_iter().map(|(_, row)| row).collect())
}

fn candidate<'a>(value: &'a Value, selected: Option<&str>) -> Option<(&'a str, Candidate)> {
    let id = value.get("id")?.as_str()?;
    let country = match value.get("country")? {
        Value::Null => None,
        value => Some(
            value
                .as_str()
                .filter(|code| {
                    code.len() == 2 && code.bytes().all(|byte| byte.is_ascii_uppercase())
                })?
                .to_owned(),
        ),
    };
    let transport = match value.get("type")?.as_str()? {
        "vps" => Transport::Vps,
        "proxy5" => Transport::Proxy5,
        _ => return None,
    };
    let nonnegative = |value: &Value| finite(value).filter(|n| *n >= 0.0);
    Some((
        id,
        Candidate {
            country,
            transport,
            eligible: value.get("eligible")?.as_bool()?,
            latency_ms: nullable(value.get("latency_ms")?, nonnegative)?,
            stability: finite(value.get("stability")?).filter(|n| (0.0..=1.0).contains(n))?,
            last_success: nullable(value.get("last_success")?, nonnegative)?,
            selected: selected == Some(id),
        },
    ))
}

fn group(id: GroupId, source: &Value) -> Option<Group> {
    let ready = source.get("ready")?.as_bool()?;
    let selected = match source.get("selected")? {
        Value::Null if !ready => None,
        value => Some(value.as_str()?),
    };
    Some(Group {
        id,
        ready,
        candidates: candidates(source.get("candidates")?, selected)?,
    })
}

/// Parse the existing schema, discard private identifiers, and classify freshness.
/// Timestamps and the caller-provided clock are seconds since the Unix epoch.
pub fn parse_geo_auto_status(source: &Value, now_seconds: f64) -> Option<GeoAutoStatus> {
    if !now_seconds.is_finite()
        || finite(source.get("schemaVersion")?) != Some(1.0)
        || source.get("mode")?.as_str()? != "geo-auto"
    {
        return None;
    }
    let stale = match source.get("stale") {
        None => None,
        Some(value) => Some(value.as_bool()?),
    };
    let updated_at = nullable(source.get("updatedAt").unwrap_or(&Value::Null), finite)?;
    let freshness = match (stale, updated_at) {
        (Some(true), _) => Freshness::Stale,
        (_, Some(timestamp)) if timestamp > now_seconds => Freshness::Stale,
        (Some(false), Some(_)) => Freshness::Fresh,
        _ => Freshness::Unknown,
    };
    let groups = source.get("groups")?;
    let parsed = GroupId::ALL
        .into_iter()
        .map(|id| group(id, groups.get(id.as_str())?))
        .collect::<Option<Vec<_>>>()?;
    Some(GeoAutoStatus {
        updated_at,
        freshness,
        groups: parsed.try_into().ok()?,
    })
}

#[derive(Debug, PartialEq, Serialize)]
pub struct CandidateCounts {
    pub vps: usize,
    pub proxy5: usize,
    pub eligible: usize,
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Highlighted<'a> {
    pub candidate: &'a Candidate,
    pub last_success_in_future: bool,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct GroupView<'a> {
    pub id: GroupId,
    pub ready: bool,
    pub selected: Option<&'a Candidate>,
    pub counts: CandidateCounts,
    pub highlighted: Vec<Highlighted<'a>>,
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoAutoView<'a> {
    pub freshness: Freshness,
    pub updated_at: Option<f64>,
    pub updated_at_in_future: bool,
    pub groups: [GroupView<'a>; 4],
}

fn display_score(candidate: &Candidate) -> f64 {
    candidate.latency_ms.unwrap_or(f64::INFINITY) + 500.0 * (1.0 - candidate.stability)
}

fn project_group(group: &Group, now_seconds: f64) -> GroupView<'_> {
    let vps = group
        .candidates
        .iter()
        .filter(|c| c.transport == Transport::Vps)
        .count();
    let eligible = group.candidates.iter().filter(|c| c.eligible).count();
    let mut ranked = group.candidates.iter().collect::<Vec<_>>();
    // Stable sort preserves gateway order on equal score (including two missing measurements).
    ranked.sort_by(|a, b| {
        b.eligible.cmp(&a.eligible).then_with(|| {
            display_score(a)
                .partial_cmp(&display_score(b))
                .unwrap_or(Ordering::Equal)
        })
    });
    GroupView {
        id: group.id,
        ready: group.ready,
        selected: group.candidates.iter().find(|candidate| candidate.selected),
        counts: CandidateCounts {
            vps,
            proxy5: group.candidates.len() - vps,
            eligible,
        },
        highlighted: ranked
            .into_iter()
            .take(HIGHLIGHT_LIMIT)
            .map(|candidate| Highlighted {
                candidate,
                last_success_in_future: candidate
                    .last_success
                    .is_some_and(|date| date > now_seconds),
            })
            .collect(),
    }
}

/// Display-only projection. Ranking highlights never choose or mutate the route.
pub fn project_geo_auto_status(status: &GeoAutoStatus, now_seconds: f64) -> GeoAutoView<'_> {
    GeoAutoView {
        freshness: status.freshness,
        updated_at: status.updated_at,
        updated_at_in_future: status.updated_at.is_some_and(|date| date > now_seconds),
        groups: std::array::from_fn(|index| project_group(&status.groups[index], now_seconds)),
    }
}
