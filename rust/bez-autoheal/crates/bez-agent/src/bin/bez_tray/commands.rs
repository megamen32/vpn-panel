//! The engine has one configuration lock. Keep only the last exit requested
//! behind a write. Stop supersedes that exit and cannot be overtaken.
use serde_json::Value;

pub fn is_stop(p: &Value) -> bool {
    p["action"] == "off" || (p["action"] == "connection" && p["value"] == "off")
}

pub fn is_probe(p: &Value) -> bool {
    matches!(p["action"].as_str(), Some("check" | "check-smart"))
}

pub fn pending(current: Option<&Value>, next: &Value) -> Option<Value> {
    if current.is_some_and(is_stop) {
        return current.cloned();
    }
    match next["action"].as_str() {
        Some(
            "endpoint" | "endpoint-auto-ping" | "endpoint-auto-speed" | "endpoint-auto-balanced",
        ) => Some(next.clone()),
        _ if is_stop(next) => Some(next.clone()),
        _ => current.cloned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn stop_wins_over_both_earlier_and_later_choices() {
        let first = json!({"action":"endpoint","value":"fi"});
        let last = json!({"action":"endpoint","value":"us"});
        let stop = json!({"action":"off"});
        assert_eq!(pending(Some(&first), &last), Some(last.clone()));
        assert_eq!(pending(Some(&first), &stop), Some(stop.clone()));
        assert_eq!(pending(Some(&stop), &last), Some(stop));
        assert!(is_probe(&json!({"action":"check-smart"})));
        assert_eq!(pending(None, &json!({"action":"check"})), None);
    }
}
