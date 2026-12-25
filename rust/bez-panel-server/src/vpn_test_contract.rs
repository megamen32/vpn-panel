//! Shared pure legacy VPN test read/ingress contract. No database or
//! request authority is opened here. Event recognition preserves target
//! passthrough and top-level field stripping from the original Node schema.
use serde_json::{json, Map, Value};

pub(crate) const NETWORK_CLASSES: &[&str] = &[
    "lan",
    "external-wired",
    "external-wireless",
    "external-mobile",
    "external-unknown",
];
pub(crate) const CLIENTS: &[&str] = &["xray", "sing-box", "smartdns"];
pub(crate) const ACCESS_METHODS: &[&str] = &["http-proxy", "socks-proxy", "smart-http", "dns"];
pub(crate) const WIRE_METHODS: &[&str] =
    &["4g", "wifi", "wire-internal", "wire-external", "unknown"];
pub(crate) const HOST_ROLES: &[&str] = &["server-44", "server-88", "server-100", "mac", "android"];
pub(crate) const PROFILES: &[&str] = &["quick", "health", "benchmark"];
const EVENT_TYPES: &[&str] = &[
    "run_started",
    "endpoint_started",
    "stage_started",
    "stage_finished",
    "endpoint_finished",
    "run_finished",
];

pub(crate) fn iso_utc(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() < 17
        || !value.is_ascii()
        || !value.ends_with('Z')
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
    {
        return false;
    }
    let number = |a: usize, z: usize| {
        if b[a..z].iter().all(u8::is_ascii_digit) {
            value[a..z].parse::<u32>().ok()
        } else {
            None
        }
    };
    let (Some(y), Some(m), Some(d), Some(h), Some(min)) = (
        number(0, 4),
        number(5, 7),
        number(8, 10),
        number(11, 13),
        number(14, 16),
    ) else {
        return false;
    };
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        2 => 28,
        _ => 0,
    };
    if d == 0 || d > days || h >= 24 || min >= 60 {
        return false;
    }
    if b.len() == 17 {
        return true;
    }
    b.len() >= 20
        && b[16] == b':'
        && number(17, 19).is_some_and(|sec| sec < 60)
        && (b.len() == 20
            || (b.len() > 21 && b[19] == b'.' && b[20..b.len() - 1].iter().all(u8::is_ascii_digit)))
}

pub(crate) fn js_number(value: &str) -> f64 {
    let value=value.trim_matches(|c:char|matches!(c,'\u{0009}'..='\u{000d}'|' '|'\u{00a0}'|'\u{1680}'|'\u{2000}'..='\u{200a}'|'\u{2028}'|'\u{2029}'|'\u{202f}'|'\u{205f}'|'\u{3000}'|'\u{feff}'));
    if value.is_empty() {
        return 0.;
    }
    let radix = if value.starts_with("0x") || value.starts_with("0X") {
        16
    } else if value.starts_with("0b") || value.starts_with("0B") {
        2
    } else if value.starts_with("0o") || value.starts_with("0O") {
        8
    } else {
        0
    };
    if radix != 0 {
        if value.len() == 2 {
            return f64::NAN;
        }
        return value[2..]
            .chars()
            .try_fold(0., |acc, c| {
                c.to_digit(radix).map(|d| acc * radix as f64 + d as f64)
            })
            .unwrap_or(f64::NAN);
    }
    value.parse().unwrap_or(f64::NAN)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidEvent;
type Result<T> = std::result::Result<T, InvalidEvent>;

fn bounded<'a>(input: &'a Value, key: &str, max: usize) -> Result<&'a str> {
    input
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| (1..=max).contains(&s.encode_utf16().count()))
        .ok_or(InvalidEvent)
}
fn choice<'a>(input: &'a Value, key: &str, values: &[&str]) -> Result<&'a str> {
    input
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| values.contains(value))
        .ok_or(InvalidEvent)
}
fn target(value: &Value) -> Result<Value> {
    bounded(value, "id", 100)?;
    let network = choice(value, "networkClass", NETWORK_CLASSES)?;
    choice(value, "client", CLIENTS)?;
    choice(value, "accessMethod", ACCESS_METHODS)?;
    let wire = choice(value, "wireMethod", WIRE_METHODS)?;
    choice(value, "hostRole", HOST_ROLES)?;
    let expected = match wire {
        "4g" => "external-mobile",
        "wifi" => "external-wireless",
        "wire-external" => "external-wired",
        "unknown" => "external-unknown",
        "wire-internal" => "lan",
        _ => return Err(InvalidEvent),
    };
    if network != expected {
        return Err(InvalidEvent);
    }
    match (
        value.get("executionHostAddress"),
        value.get("executionLocality"),
    ) {
        (None, None) => {}
        (Some(address), Some(locality)) => {
            let address = address.as_str().ok_or(InvalidEvent)?;
            let expected = if address == "10.77.0.43" {
                "local"
            } else {
                "non-local"
            };
            if locality.as_str() != Some(expected) {
                return Err(InvalidEvent);
            }
        }
        _ => return Err(InvalidEvent),
    }
    Ok(value.clone())
}
/// This returns the exact recognized event projection, not a DB write
/// permit; conflicting arbitrary payload metadata needs a writer policy.
pub fn parse_event(input: &Value) -> Result<Value> {
    if input.get("schemaVersion").and_then(Value::as_f64) != Some(1.0) {
        return Err(InvalidEvent);
    }
    let sequence = input
        .get("sequence")
        .and_then(Value::as_f64)
        .filter(|value| value.fract() == 0.0 && (1.0..=9_007_199_254_740_991.0).contains(value))
        .ok_or(InvalidEvent)?;
    let timestamp = input
        .get("timestamp")
        .and_then(Value::as_str)
        .filter(|value| iso_utc(value))
        .ok_or(InvalidEvent)?;
    let payload = input
        .get("payload")
        .and_then(Value::as_object)
        .ok_or(InvalidEvent)?;
    let mut result = Map::new();
    result.insert("schemaVersion".into(), json!(1));
    result.insert("eventId".into(), json!(bounded(input, "eventId", 100)?));
    result.insert("runId".into(), json!(bounded(input, "runId", 100)?));
    result.insert("sequence".into(), json!(sequence as u64));
    result.insert("timestamp".into(), json!(timestamp));
    result.insert("type".into(), json!(choice(input, "type", EVENT_TYPES)?));
    result.insert("profile".into(), json!(choice(input, "profile", PROFILES)?));
    result.insert(
        "target".into(),
        target(input.get("target").ok_or(InvalidEvent)?)?,
    );
    for (field, max) in [("endpoint", 200), ("stage", 100)] {
        if input.get(field).is_some() {
            result.insert(field.into(), json!(bounded(input, field, max)?));
        }
    }
    result.insert("payload".into(), Value::Object(payload.clone()));
    Ok(Value::Object(result))
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventStatus {
    Passed,
    Degraded,
    Failed,
    Error,
}

fn js_array_string(values: &[Value]) -> String {
    values
        .iter()
        .map(|value| match value {
            Value::Null => String::new(),
            Value::String(value) => value.clone(),
            Value::Array(values) => js_array_string(values),
            Value::Object(_) => "[object Object]".into(),
            other => other.to_string(),
        })
        .collect::<Vec<_>>()
        .join(",")
}
fn numeric(value: Option<&Value>) -> f64 {
    match value {
        None | Some(Value::Null) => 0.0,
        Some(Value::Bool(value)) => {
            if *value {
                1.0
            } else {
                0.0
            }
        }
        Some(Value::Number(value)) => value.as_f64().unwrap_or(f64::NAN),
        Some(Value::String(value)) => js_number(value),
        Some(Value::Array(values)) => js_number(&js_array_string(values)),
        Some(Value::Object(_)) => f64::NAN,
    }
}
/// Legacy finished-status precedence; no inference from a missing final
/// summary (the database's endpoint aggregate is a separate effect).
pub fn finish_status(summary: &Value) -> EventStatus {
    let total = numeric(summary.get("total"));
    let eligible = numeric(summary.get("eligible"));
    let errors = numeric(summary.get("errors"));
    if errors > 0.0 {
        EventStatus::Error
    } else if total > 0.0 && eligible == total {
        EventStatus::Passed
    } else if eligible > 0.0 {
        EventStatus::Degraded
    } else {
        EventStatus::Failed
    }
}
