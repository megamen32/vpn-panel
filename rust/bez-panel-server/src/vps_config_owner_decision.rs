//! Pure VPS configuration planning. No path, lock, credential read or file write.
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

type Revision = [u8; 32];

/// Evidence supplied by the future protected-file coordinator, not a feature flag.
/// Verify exclusive ownership and the revision under the one canonical writer lock
/// before constructing VerifiedNativeExclusive. This module cannot establish it.
#[derive(Clone, Copy)]
pub enum OwnerEvidence {
    LegacyOrUnknown,
    VerifiedNativeExclusive {
        expected: Revision,
        observed: Revision,
    },
}

#[derive(Clone, Copy)]
pub enum Change {
    Create,
    Update,
    Delete,
    /// Startup migration only; never an HTTP operation.
    MigrateLegacy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reject {
    pub status: u16,
    pub message: &'static str,
}

const fn reject(status: u16, message: &'static str) -> Reject {
    Reject { status, message }
}
const INVALID_REQUEST: Reject = reject(400, "Invalid VPS payload");
const INVALID_CONFIG: Reject = reject(409, "Invalid VPS config projection");
const REVISION_CONFLICT: Reject = reject(409, "Secure config revision changed");

fn checked_revision(owner: OwnerEvidence) -> Result<Revision, Reject> {
    match owner {
        OwnerEvidence::LegacyOrUnknown => {
            Err(reject(409, "Native secure config owner not verified"))
        }
        OwnerEvidence::VerifiedNativeExclusive { expected, observed } if expected == observed => {
            Ok(expected)
        }
        OwnerEvidence::VerifiedNativeExclusive { .. } => Err(REVISION_CONFLICT),
    }
}

/// Not Debug/Serialize: the candidate contains protected values, never a response.
/// The only public transport projection is response(); consume candidate only
/// inside the protected-file coordinator with fresh ownership/revision evidence.
pub struct VpsPlan {
    revision: Revision,
    candidate: Option<Value>,
    response: Value,
}
impl VpsPlan {
    pub fn response(&self) -> &Value {
        &self.response
    }
    pub fn candidate_for_commit(self, owner: OwnerEvidence) -> Result<Option<Value>, Reject> {
        if checked_revision(owner)? != self.revision {
            return Err(REVISION_CONFLICT);
        }
        Ok(self.candidate)
    }
}

fn object(value: &Value, error: Reject) -> Result<&Map<String, Value>, Reject> {
    value.as_object().ok_or(error)
}
fn text<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
    error: Reject,
) -> Result<Option<&'a str>, Reject> {
    obj.get(key).map(|v| v.as_str().ok_or(error)).transpose()
}
fn nonempty(value: Option<&str>) -> Option<&str> {
    value.filter(|v| !v.is_empty())
}
fn safe_integer(value: i64) -> bool {
    (-9_007_199_254_740_991..=9_007_199_254_740_991).contains(&value)
}
fn port(obj: &Map<String, Value>) -> Result<Option<i64>, Reject> {
    obj.get("port")
        .map(|v| {
            v.as_i64()
                .filter(|n| safe_integer(*n))
                .ok_or(INVALID_REQUEST)
        })
        .transpose()
}

/// Node's host.replace(/[^a-zA-Z0-9-]/g, "-").toLowerCase() uses UTF-16
/// code units, not Unicode scalar values. An astral character yields two "-".
fn node_id(host: &str) -> String {
    host.encode_utf16()
        .map(|code| {
            if code <= 127 && ((code as u8).is_ascii_alphanumeric() || code == u16::from(b'-')) {
                char::from((code as u8).to_ascii_lowercase())
            } else {
                '-'
            }
        })
        .collect()
}
fn rows(raw: &Value) -> Result<Vec<Value>, Reject> {
    let root = object(raw, INVALID_CONFIG)?;
    let list = match root.get("vps_list") {
        None => Vec::new(),
        Some(value) => value.as_array().cloned().ok_or(INVALID_CONFIG)?,
    };
    let mut ids = BTreeSet::new();
    for row in &list {
        let v = object(row, INVALID_CONFIG)?;
        let id = text(v, "id", INVALID_CONFIG)?.ok_or(INVALID_CONFIG)?;
        text(v, "host", INVALID_CONFIG)?.ok_or(INVALID_CONFIG)?;
        text(v, "label", INVALID_CONFIG)?.ok_or(INVALID_CONFIG)?;
        if !ids.insert(id) {
            return Err(INVALID_CONFIG);
        }
    }
    Ok(list)
}
fn find_id(rows: &[Value], id: &str) -> Option<usize> {
    rows.iter().position(|row| row["id"].as_str() == Some(id))
}

fn create(rows: &mut Vec<Value>, body: &Map<String, Value>) -> Result<Value, Reject> {
    let host = nonempty(text(body, "host", INVALID_REQUEST)?);
    let label = nonempty(text(body, "label", INVALID_REQUEST)?);
    let (host, label) = match (host, label) {
        (Some(host), Some(label)) => (host, label),
        _ => return Err(reject(400, "Host and label are required")),
    };
    let id = node_id(host);
    if find_id(rows, &id).is_some() {
        return Err(reject(400, "VPS with this host already exists"));
    }
    let port = port(body)?.filter(|n| *n != 0).unwrap_or(22);
    let username = nonempty(text(body, "username", INVALID_REQUEST)?).unwrap_or("root");
    let password = text(body, "password", INVALID_REQUEST)?.unwrap_or("");
    let private_key = text(body, "private_key", INVALID_REQUEST)?.unwrap_or("");
    rows.push(json!({"id":id,"host":host,"label":label,"port":port,
        "username":username,"password":password,"private_key":private_key,"passphrase":""}));
    Ok(json!({"ok":true,"id":id}))
}
fn target(rows: &[Value], body: &Map<String, Value>) -> Result<usize, Reject> {
    let id =
        nonempty(text(body, "id", INVALID_REQUEST)?).ok_or(reject(400, "VPS id is required"))?;
    find_id(rows, id).ok_or(reject(404, "VPS not found"))
}

fn update(rows: &mut [Value], body: &Map<String, Value>) -> Result<Value, Reject> {
    let index = target(rows, body)?;
    let existing = rows[index].as_object_mut().ok_or(INVALID_CONFIG)?;
    // Node's || keeps existing values for these four fields.
    for field in ["label", "host", "username"] {
        if let Some(value) = nonempty(text(body, field, INVALID_REQUEST)?) {
            existing.insert(field.to_owned(), json!(value));
        }
    }
    if let Some(value) = port(body)?.filter(|n| *n != 0) {
        existing.insert("port".to_owned(), json!(value));
    }
    // Node checks !== undefined: explicit empty string clears, absence keeps.
    for field in ["password", "private_key"] {
        if let Some(value) = text(body, field, INVALID_REQUEST)? {
            existing.insert(field.to_owned(), json!(value));
        }
    }
    // Do not regenerate id, clear passphrase, or rebuild the raw VPS object.
    Ok(json!({"ok":true}))
}

fn delete(rows: &mut Vec<Value>, body: &Map<String, Value>) -> Result<Value, Reject> {
    let index = target(rows, body)?;
    if rows.len() <= 1 {
        return Err(reject(400, "Cannot delete the last VPS"));
    }
    rows.remove(index);
    Ok(json!({"ok":true}))
}
fn legacy_port(body: &Map<String, Value>) -> Result<i64, Reject> {
    let result = match body.get("port") {
        None => Some(22),
        Some(value) if value.is_string() => value.as_str().and_then(|v| {
            if v.trim().is_empty() {
                Some(0)
            } else {
                v.trim().parse::<i64>().ok()
            }
        }),
        Some(value) => value.as_i64(),
    };
    result.filter(|n| safe_integer(*n)).ok_or(INVALID_CONFIG)
}
fn migrate_legacy(raw: &Value, rows: &mut Vec<Value>) -> Result<Value, Reject> {
    if !rows.is_empty() {
        return Ok(json!({"ok":true}));
    }
    let Some(legacy) = raw.get("vps") else {
        return Ok(json!({"ok":true}));
    };
    let legacy = object(legacy, INVALID_CONFIG)?;
    let Some(host) = nonempty(text(legacy, "host", INVALID_CONFIG)?) else {
        return Ok(json!({"ok":true}));
    };
    let port = legacy_port(legacy)?;
    let username = text(legacy, "username", INVALID_CONFIG)?.unwrap_or("root");
    let password = text(legacy, "password", INVALID_CONFIG)?.unwrap_or("");
    let private_key = text(legacy, "private_key", INVALID_CONFIG)?.unwrap_or("");
    let passphrase = text(legacy, "passphrase", INVALID_CONFIG)?.unwrap_or("");
    let label = nonempty(text(legacy, "label", INVALID_CONFIG)?).unwrap_or("VPS");
    rows.push(
        json!({"id":node_id(host),"host":host,"label":label,"port":port,
        "username":username,"password":password,"private_key":private_key,"passphrase":passphrase}),
    );
    Ok(json!({"ok":true}))
}

/// The caller must parse the actual protected JSON snapshot and authenticate
/// admin (where applicable) before planning. Values outside the supported
/// typed Node request/schema subset are rejected rather than corrupting disk.
pub fn plan_vps_change(
    raw: &Value,
    change: Change,
    request: &Value,
    owner: OwnerEvidence,
) -> Result<VpsPlan, Reject> {
    plan_at_revision(raw, change, request, checked_revision(owner)?)
}

fn plan_at_revision(
    raw: &Value,
    change: Change,
    request: &Value,
    revision: Revision,
) -> Result<VpsPlan, Reject> {
    let before = rows(raw)?;
    let mut after = before.clone();
    let response = match change {
        Change::Create => create(&mut after, object(request, INVALID_REQUEST)?)?,
        Change::Update => update(&mut after, object(request, INVALID_REQUEST)?)?,
        Change::Delete => delete(&mut after, object(request, INVALID_REQUEST)?)?,
        Change::MigrateLegacy => migrate_legacy(raw, &mut after)?,
    };
    let candidate = if after == before {
        None
    } else {
        let mut candidate = raw.clone();
        let root = candidate.as_object_mut().ok_or(INVALID_CONFIG)?;
        root.insert("vps_list".to_owned(), Value::Array(after));
        Some(candidate)
    };
    Ok(VpsPlan {
        revision,
        candidate,
        response,
    })
}

/// Preview markers are deliberately distinct from verified owner evidence.
/// They cannot produce a writable candidate or authorize a shared mutation.
#[derive(Clone, Copy)]
pub enum PreviewMode {
    LegacyOrUnknown,
    HypotheticalNativeExclusive,
}

pub fn preview_vps_change(
    raw: &Value,
    change: Change,
    request: &Value,
    mode: PreviewMode,
    expected: Revision,
    observed: Revision,
) -> Result<bool, Reject> {
    match mode {
        PreviewMode::LegacyOrUnknown => Err(reject(409, "Native secure config owner not verified")),
        PreviewMode::HypotheticalNativeExclusive if expected == observed => {
            Ok(plan_at_revision(raw, change, request, expected)?
                .candidate
                .is_some())
        }
        PreviewMode::HypotheticalNativeExclusive => Err(REVISION_CONFLICT),
    }
}
