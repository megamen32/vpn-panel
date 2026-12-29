//! Names the network a phone is on. The kernel's tables are closed to programs
//! on Android, so the application writes down what the system tells it.
use crate::runtime_update::hash_bytes;
use serde::Deserialize;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

/// The application keeps this file next to the settings.
pub const FILE: &str = "network.json";

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Seen {
    /// `wifi`, `mobile`, `ethernet`; empty without any network.
    kind: String,
    interface: String,
    gateway: String,
    /// Routers and resolvers of Wi-Fi, the operator of a mobile network: what
    /// stays the same when the phone comes back to this network.
    place: String,
}

fn unknown() -> Value {
    json!({"key":"unknown","kind":"unknown","label":"Сеть не определена","evidence":"unknown","path":"unknown"})
}
fn label(kind: &str) -> &'static str {
    match kind {
        "wifi" => "Wi-Fi",
        "mobile" => "Мобильный интернет",
        "ethernet" => "Ethernet",
        _ => "Другая сеть",
    }
}
fn short(words: &Value) -> String {
    hash_bytes(words.to_string().as_bytes())[..24].to_owned()
}

pub fn identify(written: &str) -> Value {
    let seen = serde_json::from_str::<Seen>(written).unwrap_or_default();
    if seen.kind.is_empty() {
        return unknown();
    }
    let key = format!("android:{}", short(&json!([seen.kind, seen.place])));
    json!({
        "key":key,"kind":seen.kind,"label":label(&seen.kind),"evidence":"system",
        "path":short(&json!([key, seen.interface, seen.gateway])),
        "interface":seen.interface,"observedRouteInterface":seen.interface,
    })
}
pub fn observe(root: &Path) -> Value {
    identify(&fs::read_to_string(root.join(FILE)).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(kind: &str, interface: &str, place: &str) -> Value {
        identify(&json!({"kind":kind,"interface":interface,"gateway":"","place":place}).to_string())
    }

    #[test]
    fn a_network_keeps_its_name_when_the_phone_comes_back() {
        let first = seen("mobile", "rmnet0", "25001");
        let again = seen("mobile", "rmnet3", "25001");
        assert_eq!(first["key"], again["key"]);
        assert_ne!(first["path"], again["path"]);
        assert_eq!(first["label"], "Мобильный интернет");
        assert_ne!(first["key"], seen("mobile", "rmnet0", "25002")["key"]);
        assert_ne!(first["key"], seen("wifi", "wlan0", "25001")["key"]);
    }

    #[test]
    fn without_a_network_nothing_is_guessed() {
        assert_eq!(identify("")["key"], "unknown");
        assert_eq!(identify("{}")["key"], "unknown");
        assert_eq!(identify("broken")["kind"], "unknown");
    }
}
