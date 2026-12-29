//! Schema v2 evidence. No network or filesystem access.
use regex::Regex;
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub fn sanitize(s: &str) -> String {
    let auth = Regex::new(r"(?i)([a-z][a-z0-9+.-]*://)[^\s/@]+@").unwrap();
    let keys = Regex::new(r"(?i)\b(token|password|passwd|secret|api[_-]?key)=[^\s&]+").unwrap();
    let clean = auth.replace_all(s, "${1}[redacted]@");
    keys.replace_all(&clean, "${1}=[redacted]")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(500)
        .collect()
}
pub fn classify(exit: Option<i32>, out: &str, err: &str) -> Value {
    let mut fields = out.trim().split('\t');
    let code = fields
        .next()
        .and_then(|v| v.parse::<u16>().ok())
        .filter(|n| (100..600).contains(n));
    let ms = fields
        .next()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|n| n.is_finite())
        .map(|n| (n * 1000.).round() as u64);
    let ip = fields.next().map(str::trim).filter(|s| !s.is_empty());
    let ok = exit == Some(0) && matches!(code, Some(200..=499));
    let error = (!ok).then(|| match (exit, code) {
        _ if !err.trim().is_empty() => sanitize(err),
        (Some(0), Some(n)) => format!("HTTP {n}"),
        (Some(n), _) => format!("curl exit {n}"),
        _ => "curl exit unknown".into(),
    });
    json!({"curlExitCode":exit,"reachable":ok,"httpCode":code,"latencyMs":ms,"remoteIp":ip,"error":error})
}
pub fn consumer(
    mut result: Value,
    server: &str,
    answers: &[String],
    dns_ms: u64,
    total: u64,
) -> Value {
    let ok = result["reachable"] == true && matches!(result["httpCode"].as_u64(), Some(200..=399));
    if !ok && result["error"].is_null() {
        result["error"] = json!(format!("Unexpected HTTP {}", result["httpCode"]));
    }
    result["reachable"] = json!(ok);
    result["latencyMs"] = json!(total);
    result["dnsServer"] = json!(server);
    result["dnsAnswers"] = json!(answers);
    result["dnsCode"] = json!("NOERROR");
    result["dnsDurationMs"] = json!(dns_ms);
    result
}
pub fn aggregate(items: &[Value]) -> Value {
    let n = items.len();
    let success = items.iter().filter(|x| x["reachable"] == true);
    let count = success.clone().count();
    let best = success
        .min_by_key(|x| x["latencyMs"].as_u64().unwrap_or(u64::MAX))
        .or(items.last())
        .unwrap_or(&Value::Null);
    let state = if n == 0 {
        "skipped"
    } else if n == count {
        "stable"
    } else if count > 0 || n == 1 {
        "flaky"
    } else {
        "down"
    };
    let error = if n == 0 {
        Some("live probing disabled".into())
    } else if n == count {
        None
    } else {
        let suffix = items
            .iter()
            .rev()
            .find(|x| x["reachable"] == false)
            .and_then(|x| x["error"].as_str())
            .map(|s| format!(": {s}"))
            .unwrap_or_default();
        Some(format!("{}/{n} attempts failed{suffix}", n - count))
    };
    json!({"reachable":count>0,"stability":state,"attempts":n,"successes":count,"httpCode":best["httpCode"],"latencyMs":best["latencyMs"],"remoteIp":best["remoteIp"],"error":error,"evidence":items})
}
pub fn summary(items: &[Value]) -> Value {
    let count = |state: &str| items.iter().filter(|x| x["stability"] == state).count();
    let sum = |key: &str| items.iter().filter_map(|x| x[key].as_u64()).sum::<u64>();
    json!({"reachable":items.iter().filter(|x|x["reachable"]==true).count(),"stable":count("stable"),"flaky":count("flaky"),"down":count("down"),"skipped":count("skipped"),"total":items.len(),"attempts":sum("attempts"),"successes":sum("successes")})
}
pub fn rules(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| {
            let s = line.trim().to_ascii_lowercase();
            let d = s
                .strip_prefix("domain:")
                .or_else(|| s.strip_prefix("full:"))
                .unwrap_or(&s)
                .trim_matches('.');
            (!d.is_empty()
                && d.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
            .then(|| d.to_owned())
        })
        .collect()
}
pub fn related(a: &str, b: &str) -> bool {
    let sub = |x: &str, y: &str| x.strip_suffix(y).is_some_and(|s| s.ends_with('.'));
    a == b || sub(a, b) || sub(b, a)
}
