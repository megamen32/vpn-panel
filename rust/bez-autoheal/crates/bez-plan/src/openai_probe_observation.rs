//! Functional decoding of the HAOS adapter's bounded curl observations.
use serde_json::{json, Value};
use std::io::{self, Read};

const MAX_INPUT_BYTES: usize = 4096;

#[derive(Debug, Eq, PartialEq)]
enum Health {
    Success(u64),
    Failed,
    Unknown,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn http_health(returncode: i64, parts: &[Value]) -> Health {
    let [code, elapsed] = parts else {
        return Health::Failed;
    };
    if returncode != 0 {
        return Health::Failed;
    }
    let Some(code) = code.as_str().and_then(|code| code.parse::<i64>().ok()) else {
        return Health::Unknown;
    };
    let Some(seconds) = elapsed
        .as_str()
        .and_then(|elapsed| elapsed.parse::<f64>().ok())
    else {
        return Health::Unknown;
    };
    if (200..300).contains(&code) && seconds.is_finite() && seconds > 0.0 {
        let millis = (1000.0 * seconds).round_ties_even();
        if millis.is_finite() && millis < u64::MAX as f64 {
            return Health::Success((millis as u64).max(1));
        }
        // Impossible at the configured six-second curl deadline; fail conservatively.
        return Health::Unknown;
    }
    if code == 429 || (500..600).contains(&code) {
        Health::Unknown
    } else {
        Health::Failed
    }
}

fn country(returncode: i64, locations: &[Value]) -> &str {
    let [candidate] = locations else {
        return "unknown";
    };
    if returncode == 0 {
        if let Some(code) = candidate.as_str().filter(|code| {
            code.len() == 2
                && code.bytes().all(|b| b.is_ascii_uppercase())
                && !matches!(*code, "XX" | "ZZ")
        }) {
            return code;
        }
    }
    "unknown"
}

fn project(input: &Value) -> io::Result<Value> {
    let returncode = input["returncode"]
        .as_i64()
        .ok_or_else(|| invalid("invalid HAOS observation return code"))?;
    match input["kind"].as_str() {
        Some("http") => {
            let parts = input["parts"]
                .as_array()
                .filter(|parts| parts.len() <= 3)
                .ok_or_else(|| invalid("malformed HAOS HTTP observation"))?;
            Ok(match http_health(returncode, parts) {
                Health::Success(ms) => json!({"ok":true,"latency_ms":ms}),
                Health::Failed => json!({"ok":false,"latency_ms":null}),
                Health::Unknown => json!({"ok":null,"latency_ms":null}),
            })
        }
        Some("country") => {
            let locations = input["locations"]
                .as_array()
                .filter(|locations| locations.len() <= 2)
                .ok_or_else(|| invalid("malformed HAOS location observation"))?;
            Ok(json!(country(returncode, locations)))
        }
        _ => Err(invalid("unexpected HAOS observation kind")),
    }
}

pub fn execute(flags: &[String], reader: impl Read) -> Result<String, Box<dyn std::error::Error>> {
    if flags != ["--json"] {
        return Err(invalid("expected openai-probe-observation --json").into());
    }
    let mut bytes = Vec::new();
    reader
        .take((MAX_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(invalid("HAOS observation exceeds byte limit").into());
    }
    let output = project(&serde_json::from_slice(&bytes)?)?;
    Ok(format!("{output}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_http_and_rounding_contract() {
        let cases = [
            (0, "200", "0.0025", Health::Success(2)),
            (0, "200", "0.0035", Health::Success(4)),
            (0, "200", "0.0001", Health::Success(1)),
            (0, "200", "NaN", Health::Failed),
            (0, "200", "inf", Health::Failed),
            (0, "200", "?", Health::Unknown),
            (0, "200", "0", Health::Failed),
            (0, "429", "0.200", Health::Unknown),
            (0, "503", "0.200", Health::Unknown),
            (0, "403", "0.200", Health::Failed),
            (28, "200", "0.200", Health::Failed),
        ];
        for (returncode, code, elapsed, expected) in cases {
            assert_eq!(
                http_health(returncode, &[json!(code), json!(elapsed)]),
                expected
            );
        }
    }

    #[test]
    fn accepts_one_unambiguous_country_and_caps_input() {
        assert_eq!(country(0, &[json!("US")]), "US");
        assert_eq!(country(0, &[json!("US"), json!("US")]), "unknown");
        assert_eq!(country(0, &[json!("XX")]), "unknown");
        assert_eq!(country(0, &[Value::Null]), "unknown");
        assert_eq!(country(1, &[json!("US")]), "unknown");
        let flags = ["--json".to_owned()];
        assert!(execute(&flags, &vec![b' '; MAX_INPUT_BYTES + 1][..]).is_err());
    }
}
