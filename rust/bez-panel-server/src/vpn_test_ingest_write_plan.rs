//! Pure write projection for the disposable native telemetry writer.
//! Recognition remains the shared Node parser; storage constraints and
//! conflicting payload authority are checked before any DB effect.
use crate::vpn_test_contract::parse_event;
use serde_json::Value;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidWrite {
    Event,
    TargetOverride,
    SequenceRange,
    ArtifactUrl,
    Root,
}
#[derive(Debug, Clone, PartialEq)]
pub enum SummaryPlan {
    None,
    Supplied(Value),
    Aggregate,
}
#[derive(Debug, Clone, PartialEq)]
pub struct WritePlan {
    pub(crate) event: Value,
    pub sequence: i32,
    pub payload: Value,
    pub engine: Option<String>,
    pub summary: SummaryPlan,
    pub artifact_url: Option<String>,
}
fn normalize(path: &Path) -> PathBuf {
    let mut result = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::Normal(value) => result.push(value),
            Component::ParentDir => {
                result.pop();
            }
            _ => {}
        }
    }
    result
}
fn encoded_segment(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 15)]));
        }
    }
    out
}
fn artifact_url(event: &Value, root: &Path) -> Result<Option<String>, InvalidWrite> {
    if !root.is_absolute() {
        return Err(InvalidWrite::Root);
    }
    let root = normalize(root);
    let route = format!(
        "/api/admin/vpn-tests/runs/{}/artifact",
        encoded_segment(event["runId"].as_str().ok_or(InvalidWrite::Event)?)
    );
    let payload = &event["payload"];
    if let Some(value) = payload.get("artifactUrl").and_then(Value::as_str) {
        return if value == route {
            Ok(Some(route))
        } else {
            Err(InvalidWrite::ArtifactUrl)
        };
    }
    let Some(value) = payload.get("artifactPath").and_then(Value::as_str) else {
        return Ok(None);
    };
    if value.contains('\0') {
        return Ok(None);
    }
    let resolved = normalize(&root.join(value));
    let allowed = [root.join("bench-results"), root.join("vpn-testing/results")];
    Ok(
        if allowed
            .iter()
            .any(|base| resolved.starts_with(base) && resolved != *base)
        {
            Some(route)
        } else {
            None
        },
    )
}
pub fn prepare(input: &Value, root: &Path) -> Result<WritePlan, InvalidWrite> {
    let event = parse_event(input).map_err(|_| InvalidWrite::Event)?;
    let sequence = i32::try_from(event["sequence"].as_u64().ok_or(InvalidWrite::Event)?)
        .map_err(|_| InvalidWrite::SequenceRange)?;
    let mut payload = event["payload"].clone();
    if payload
        .get("target")
        .is_some_and(|target| target != &event["target"])
    {
        return Err(InvalidWrite::TargetOverride);
    }
    payload["target"] = event["target"].clone();
    let engine = payload
        .get("engine")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let summary = if event["type"] != "run_finished" {
        SummaryPlan::None
    } else {
        match payload
            .get("summary")
            .filter(|value| value.is_array() || value.is_object())
        {
            Some(value) => SummaryPlan::Supplied(value.clone()),
            None => SummaryPlan::Aggregate,
        }
    };
    let artifact_url = artifact_url(&event, root)?;
    Ok(WritePlan {
        event,
        sequence,
        payload,
        engine,
        summary,
        artifact_url,
    })
}
