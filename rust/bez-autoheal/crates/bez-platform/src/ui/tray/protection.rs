//! Groups that the country guard keeps closed, as its own receipt says.
use serde_json::Value;

pub(super) fn groups(state: &Value) -> Vec<String> {
    let guard = &state["autoHeal"]["state"]["egressGuard"];
    if guard["enabled"] != true {
        return Vec::new();
    }
    guard["groups"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| row["state"] == "blocked")
        .filter_map(|row| row["id"].as_str().map(str::to_owned))
        .collect()
}
