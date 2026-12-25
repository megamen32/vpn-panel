//! Functional private DNS suffix projection; all configuration effects stay in the adapter.
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{self, Read};
use std::net::IpAddr;

const MAX_BYTES: usize = 64 * 1024;
const ARRAY_ERROR: &str = "privateDnsSuffixes must be an array of DNS suffixes";
const ENTRY_ERROR: &str = "privateDnsSuffixes entries must be DNS suffixes";
const IP_ERROR: &str = "privateDnsSuffixes cannot contain literal IP addresses";

fn trim(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch as u32, 0x1c..=0x1f)
}

fn normalize(value: &Value) -> Result<String, &'static str> {
    let value = value.as_str().ok_or(ENTRY_ERROR)?.trim_matches(trim);
    let value = value.strip_prefix('.').unwrap_or(value);
    let value = value.strip_suffix('.').unwrap_or(value).to_lowercase();
    if value.is_empty()
        || value.len() > 253
        || value.split('.').any(|label| {
            let bytes = label.as_bytes();
            bytes.is_empty()
                || bytes.len() > 63
                || !bytes[0].is_ascii_alphanumeric()
                || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
                || !bytes
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        })
    {
        return Err(ENTRY_ERROR);
    }
    if value.parse::<IpAddr>().is_ok() {
        return Err(IP_ERROR);
    }
    Ok(value)
}

fn project(input: &Value) -> Result<Vec<String>, &'static str> {
    let infra = &input["infrastructure"];
    let mut values = &input["base"];
    if !infra.is_null() {
        if infra["version"].as_u64() != Some(1) {
            return Err("infrastructure version must be 1");
        }
        if let Some(routing) = infra.get("routing") {
            let routing = routing
                .as_object()
                .ok_or("infrastructure routing must be an object")?;
            if let Some(override_values) = routing.get("privateDnsSuffixes") {
                values = override_values;
            }
        }
    }

    let mut seen = BTreeSet::new();
    let mut suffixes = Vec::new();
    for value in values.as_array().ok_or(ARRAY_ERROR)? {
        let normalized = normalize(value)?;
        if seen.insert(normalized.clone()) {
            suffixes.push(normalized);
        }
    }
    Ok(suffixes)
}

pub fn execute(flags: &[String], reader: impl Read) -> Result<String, Box<dyn std::error::Error>> {
    if flags != ["--json"] {
        return Err(io::Error::other("expected haos-private-suffix --json").into());
    }
    let mut bytes = Vec::new();
    reader
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BYTES {
        return Err(io::Error::other("HAOS private suffix input exceeds byte limit").into());
    }
    let value = serde_json::from_slice(&bytes)?;
    let result = match project(&value) {
        Ok(suffixes) => json!({"suffixes": suffixes}),
        Err(error) => json!({"error": error}),
    };
    Ok(format!("{result}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_override_and_keeps_first_normalized_occurrence() {
        let payload = json!({
            "base": ["base.internal"],
            "infrastructure": {"version":1,"routing":{"privateDnsSuffixes":[" .B.test. ","a.test","b.test"]}}
        });
        assert_eq!(project(&payload).unwrap(), ["b.test", "a.test"]);
        assert_eq!(
            project(&json!({"base": ["192.0.2.1"],"infrastructure": {"version":1,"routing":{"privateDnsSuffixes":[]}}})).unwrap(),
            Vec::<String>::new(),
        );
    }

    #[test]
    fn rejects_invalid_and_literal_suffixes_and_caps_native_input() {
        assert_eq!(normalize(&json!(" .127.0.0.1. ")), Err(IP_ERROR));
        for value in [
            json!("..bad.test"),
            json!("bad.test.."),
            json!("-bad.test"),
            json!(null),
        ] {
            assert_eq!(normalize(&value), Err(ENTRY_ERROR));
        }
        assert_eq!(normalize(&json!(" K.test. ")).unwrap(), "k.test");
        assert!(execute(&["--json".to_owned()], &vec![b' '; MAX_BYTES + 1][..]).is_err());
    }
}
