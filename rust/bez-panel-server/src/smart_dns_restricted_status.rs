//! Read-only restricted-service saved status for the native page candidate.
//! The existing authorized caller supplies paths and syntax semantics. No
//! probe, URL fetch, catalog read, time lookup, environment or write here.
use crate::presentation::SmartDnsRestricted;
use serde_json::{json, Number, Value};
use std::{collections::BTreeSet, io, path::Path};

pub const STATUS_READ_WARNING: &str =
    "Could not read the runtime status; the catalog is shown without measurements.";

/// Preserve the caller's existing timestamp and URL syntax acceptance. In
/// particular do not replace WHATWG URL / Date.parse with ad-hoc regexes.
/// Implementations are pure predicates; an HTTPS URL is data, never fetched.
pub trait RestrictedStatusSyntax {
    fn timestamp_ms(&self, value: &str) -> Option<i64>;
    fn is_https_url(&self, value: &str) -> bool;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestrictedStatusReadError {
    InvalidPath,
    Unreadable,
    MalformedJson,
    InvalidStatus(&'static str),
}

type Checked<T> = Result<T, RestrictedStatusReadError>;

pub struct ValidatedRestrictedServicesStatus {
    value: Value,
    generated_at_ms: i64,
}

impl ValidatedRestrictedServicesStatus {
    pub fn value(&self) -> &Value {
        &self.value
    }
    pub fn generated_at_ms(&self) -> i64 {
        self.generated_at_ms
    }
}

fn invalid(field: &'static str) -> RestrictedStatusReadError {
    RestrictedStatusReadError::InvalidStatus(field)
}

fn require(condition: bool, field: &'static str) -> Checked<()> {
    condition.then_some(()).ok_or_else(|| invalid(field))
}

fn array<'a>(input: &'a Value, field: &'static str) -> Checked<&'a [Value]> {
    input
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| invalid(field))
}

fn object<'a>(
    input: &'a Value,
    field: &'static str,
) -> Checked<&'a serde_json::Map<String, Value>> {
    input.as_object().ok_or_else(|| invalid(field))
}

fn string<'a>(input: &'a Value, field: &'static str) -> Checked<&'a str> {
    input
        .as_str()
        .filter(|value| {
            !value
                .trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
                .is_empty()
        })
        .ok_or_else(|| invalid(field))
}

fn time(input: &Value, syntax: &impl RestrictedStatusSyntax, field: &'static str) -> Checked<i64> {
    syntax
        .timestamp_ms(string(input, field)?)
        .ok_or_else(|| invalid(field))
}

fn natural(input: &Value) -> Option<f64> {
    input
        .as_f64()
        .filter(|n| n.is_finite() && *n >= 0.0 && n.fract() == 0.0)
}

fn partial(input: &Value, field: &'static str, valid: impl FnOnce(&Value) -> bool) -> Checked<()> {
    require(
        input
            .get(field)
            .is_some_and(|value| value.is_null() || valid(value)),
        field,
    )
}

fn counts(input: &Value, keys: &[&'static str]) -> Checked<()> {
    for &key in keys {
        require(natural(&input[key]).is_some(), key)?;
    }
    Ok(())
}

fn choices(input: &Value, choices: &[&str], field: &'static str) -> Checked<()> {
    require(
        input.as_str().is_some_and(|value| choices.contains(&value)),
        field,
    )
}

fn observation(input: &Value) -> Checked<()> {
    require(input["reachable"].is_boolean(), "reachable")?;
    partial(input, "httpCode", |value| natural(value).is_some())?;
    partial(input, "latencyMs", |value| {
        value.as_f64().is_some_and(|n| n.is_finite() && n >= 0.0)
    })?;
    partial(input, "remoteIp", Value::is_string)?;
    partial(input, "error", Value::is_string)
}

fn evidence(input: &Value, syntax: &impl RestrictedStatusSyntax) -> Checked<()> {
    object(input, "probe evidence")?;
    require(
        natural(&input["attempt"]).is_some_and(|count| count > 0.0),
        "evidence.attempt",
    )?;
    time(&input["startedAt"], syntax, "evidence.startedAt")?;
    counts(input, &["durationMs"])?;
    partial(input, "curlExitCode", |value| natural(value).is_some())?;
    observation(input)
}

fn probe_result(input: &Value, syntax: &impl RestrictedStatusSyntax) -> Checked<()> {
    object(input, "probe result")?;
    observation(input)?;
    choices(
        &input["stability"],
        &["stable", "flaky", "down", "skipped"],
        "stability",
    )?;
    let attempts = natural(&input["attempts"]).ok_or_else(|| invalid("attempts"))?;
    require(
        natural(&input["successes"]).is_some_and(|count| count <= attempts),
        "successes",
    )?;
    let items = array(&input["evidence"], "evidence")?;
    require(items.len() as f64 == attempts, "evidence count")?;
    require(
        (attempts == 0.0) == (input["stability"] == "skipped"),
        "zero attempt stability",
    )?;
    for item in items {
        evidence(item, syntax)?;
    }
    Ok(())
}

fn feed(input: &Value, syntax: &impl RestrictedStatusSyntax) -> Checked<()> {
    object(input, "feed")?;
    string(&input["id"], "feed.id")?;
    require(
        syntax.is_https_url(string(&input["url"], "feed.url")?),
        "feed.url",
    )?;
    choices(&input["state"], &["ok", "error", "skipped"], "feed.state")?;
    partial(input, "fetchedAt", |value| {
        time(value, syntax, "fetchedAt").is_ok()
    })?;
    counts(input, &["durationMs", "ruleCount"])?;
    partial(input, "error", Value::is_string)
}

fn validate(input: &Value, syntax: &impl RestrictedStatusSyntax) -> Checked<i64> {
    object(input, "restricted services status")?;
    require(
        natural(&input["schemaVersion"]) == Some(2.0),
        "schemaVersion",
    )?;
    let generated = time(&input["generatedAt"], syntax, "generatedAt")?;
    time(&input["catalogUpdatedAt"], syntax, "catalogUpdatedAt")?;
    counts(input, &["durationMs"])?;
    require(input["observationalOnly"] == true, "observationalOnly")?;
    let run = &input["run"];
    object(run, "run")?;
    require(
        run["probes"].is_boolean() && run["externalFeeds"].is_boolean(),
        "run flags",
    )?;
    counts(run, &["attempts", "laneConcurrency"])?;
    let source_summary = &input["sourceSummary"];
    object(source_summary, "sourceSummary")?;
    counts(
        source_summary,
        &["configured", "fetched", "failed", "skipped", "rules"],
    )?;
    for item in array(&input["feeds"], "feeds")? {
        feed(item, syntax)?;
    }

    let mut lane_ids = BTreeSet::new();
    for lane in array(&input["laneDefinitions"], "laneDefinitions")? {
        object(lane, "lane")?;
        let id = string(&lane["id"], "lane.id")?;
        string(&lane["label"], "lane.label")?;
        choices(
            &lane["kind"],
            &["direct", "sni", "http-proxy", "consumer"],
            "lane.kind",
        )?;
        require(lane_ids.insert(id), "duplicate lane id")?;
    }
    require(!lane_ids.is_empty(), "empty laneDefinitions")?;

    let mut row_ids = BTreeSet::new();
    for row in array(&input["rows"], "rows")? {
        object(row, "row")?;
        let id = string(&row["id"], "row.id")?;
        require(row_ids.insert(id), "duplicate row id")?;
        string(&row["label"], "row.label")?;
        string(&row["restriction"], "row.restriction")?;
        choices(
            &row["route"],
            &["local-proxy", "proxy", "vusa-proxy", "monitor"],
            "row.route",
        )?;
        require(
            array(&row["externalFeeds"], "row.externalFeeds")?
                .iter()
                .all(Value::is_string),
            "row.externalFeeds",
        )?;
        for (lane_id, result) in object(&row["lanes"], "row.lanes")? {
            require(lane_ids.contains(lane_id.as_str()), "unknown row lane")?;
            probe_result(result, syntax)?;
        }
    }

    let summary = object(&input["summary"], "summary")?;
    for id in lane_ids {
        let lane = summary
            .get(id)
            .ok_or_else(|| invalid("missing lane summary"))?;
        object(lane, "lane summary")?;
        counts(
            lane,
            &[
                "reachable",
                "stable",
                "flaky",
                "down",
                "skipped",
                "total",
                "attempts",
                "successes",
            ],
        )?;
    }
    Ok(generated)
}

/// JavaScript JSON.parse treats integer-valued float spellings as integers.
/// Normalize those scalar representations for the existing native renderer,
/// but keep original strings, row ordering, optional evidence and extra keys.
fn normalize_integer_shapes(value: &mut Value) {
    match value {
        Value::Array(values) => values.iter_mut().for_each(normalize_integer_shapes),
        Value::Object(values) => values.values_mut().for_each(normalize_integer_shapes),
        Value::Number(number) if number.is_f64() => {
            if let Some(value) = number
                .as_f64()
                .filter(|value| value.fract() == 0.0 && value.abs() <= 9_007_199_254_740_991.0)
            {
                *number = Number::from(value as i64);
            }
        }
        _ => {}
    }
}

/// Only a missing explicit file is absent. Any malformed or unreadable
/// document is an error; no default path or partial evidence is manufactured.
pub async fn read_restricted_services_status(
    path: &Path,
    syntax: &impl RestrictedStatusSyntax,
) -> Checked<Option<ValidatedRestrictedServicesStatus>> {
    if !path.is_absolute() {
        return Err(RestrictedStatusReadError::InvalidPath);
    }
    let bytes = match tokio::fs::read(path).await {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(RestrictedStatusReadError::Unreadable),
    };
    let mut value = serde_json::from_str(&String::from_utf8_lossy(&bytes))
        .map_err(|_| RestrictedStatusReadError::MalformedJson)?;
    let generated_at_ms = validate(&value, syntax)?;
    normalize_integer_shapes(&mut value);
    Ok(Some(ValidatedRestrictedServicesStatus {
        value,
        generated_at_ms,
    }))
}

/// Error vs missing is represented explicitly, using the existing warning
/// and preserving the caller's catalog and observation clock.
pub struct PreparedRestrictedStatus {
    pub view: Value,
    pub status_warning: Option<&'static str>,
    pub generated_ms: Option<i64>,
    pub now_ms: i64,
}

impl PreparedRestrictedStatus {
    pub fn as_restricted(&self) -> SmartDnsRestricted<'_> {
        SmartDnsRestricted {
            view: Some(&self.view),
            status_error: self.status_warning,
            now_ms: self.now_ms,
            generated_ms: self.generated_ms,
        }
    }
}

pub fn restricted_status_page_view(
    catalog: Value,
    observation: Checked<Option<ValidatedRestrictedServicesStatus>>,
    now_ms: i64,
) -> PreparedRestrictedStatus {
    let (status, generated_ms, status_warning) = match observation {
        Ok(Some(loaded)) => (loaded.value, Some(loaded.generated_at_ms), None),
        Ok(None) => (Value::Null, None, None),
        Err(_) => (Value::Null, None, Some(STATUS_READ_WARNING)),
    };
    PreparedRestrictedStatus {
        view: json!({"catalog":catalog,"status":status}),
        status_warning,
        generated_ms,
        now_ms,
    }
}
