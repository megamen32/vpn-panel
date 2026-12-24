//! Read-only compatibility model shared by desktop panel entry points.
use serde_json::{json, Map, Value};

/// All observed facts required to render the existing status contract.
/// Callers gather these at the edge; this module never reads live state.
pub struct LegacyStatusInput<'a> {
    pub state: Value,
    pub config: &'a Value,
    pub base: &'a Value,
    pub policy: &'a Value,
    pub recommended: &'a Value,
    pub proxy_configured: bool,
}

#[derive(Debug, PartialEq)]
pub struct LegacyStatusView {
    pub state: Value,
    pub manual: bool,
}

fn array(value: &Value) -> Vec<Value> {
    value.as_array().cloned().unwrap_or_default()
}

fn legacy_routes(routes: &Value) -> Vec<Value> {
    // Rich v1 rows preserve unavailable readback explicitly. The older page
    // concatenates tag directly, so it only receives observed string tags.
    // Preserve the legacy observation shape that predates the verified flag.
    array(routes)
        .into_iter()
        .filter(|row| {
            row["verified"] != false
                && row["tag"]
                    .as_str()
                    .is_some_and(|tag| !tag.trim().is_empty())
        })
        .collect()
}

fn group_metadata(
    policy: &Value,
    recommended: &Value,
) -> (Map<String, Value>, Map<String, Value>, Map<String, Value>) {
    let mut names = Map::new();
    let mut strategies = Map::new();
    let mut enabled = Map::new();
    // Recommendations retain names for a removed preset's existing history.
    // Effective rows override display names and also include disabled groups.
    for (source, active) in [(recommended, false), (policy, true)] {
        for group in array(&source["groups"]) {
            let Some(id) = group["id"].as_str() else {
                continue;
            };
            let tag = group["routingTag"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| format!("bez-user-{id}"));
            names.insert(tag.clone(), group["name"].clone());
            strategies.insert(tag.clone(), group["strategy"].clone());
            enabled.insert(tag, json!(active && group["enabled"] != false));
        }
    }
    (names, strategies, enabled)
}
/// Preserve the existing status wire format without making a routing decision.
pub fn legacy_status_view(input: LegacyStatusInput<'_>) -> LegacyStatusView {
    let LegacyStatusInput {
        mut state,
        config,
        base,
        policy,
        recommended,
        proxy_configured,
    } = input;
    let (names, strategies, enabled) = group_metadata(policy, recommended);
    let candidates = array(&state["endpoint"]["candidates"]);
    let mut measurements = Map::new();
    for row in &candidates {
        if let Some(id) = row["id"].as_str() {
            measurements.insert(id.to_owned(), row.clone());
        }
    }
    let selected = state["endpoint"]["selected"]
        .as_str()
        .unwrap_or("unknown")
        .to_owned();
    let manual = ![
        "auto",
        "auto-maxspeed",
        "auto-balanced",
        "auto-leastping",
        "unknown",
        "",
    ]
    .contains(&selected.as_str());
    let primary = state["endpoint"]["active"].clone();
    let mut active = Map::new();
    let mut routes = legacy_routes(&state["endpoint"]["routes"]);
    for row in &mut routes {
        row["primary"] = json!(row["group"].as_str().or(row["balancer"].as_str()).map_or(
            row["role"] == "Main",
            |group| ["bez-de", "bez-all", "manual"].contains(&group)
        ));
        if let (Some(group), Some(tag)) = (
            row["group"].as_str().or(row["balancer"].as_str()),
            row["tag"].as_str(),
        ) {
            active.insert(group.to_owned(), json!(tag));
        }
    }
    // Older native observations used the role but omitted the group identifier.
    if active.is_empty() {
        for group in array(&config["routing"]["balancers"]) {
            let Some(name) = group["tag"].as_str() else {
                continue;
            };
            let role = if ["bez-de", "bez-all", "manual"].contains(&name) {
                "Main"
            } else {
                names.get(name).and_then(Value::as_str).unwrap_or(name)
            };
            if let Some(tag) = routes
                .iter()
                .find(|row| row["role"] == role)
                .and_then(|row| row["tag"].as_str())
            {
                active.insert(name.into(), json!(tag));
            }
        }
    }
    state["endpoint"]["mode"] = json!(if manual { "manual" } else { "auto" });
    state["endpoint"]["primary"] = primary;
    state["endpoint"]["active"] = Value::Object(active);
    state["endpoint"]["routes"] = json!(routes);
    state["endpoint"]["candidates"] = json!(candidates
        .iter()
        .filter_map(|row| row["id"].as_str())
        .collect::<Vec<_>>());
    let mut transports = Map::new();
    for outbound in array(&base["outbounds"]) {
        if let Some(tag) = outbound["tag"].as_str() {
            transports.insert(tag.into(),json!({"protocol":outbound["protocol"],"network":outbound["streamSettings"]["network"],"security":outbound["streamSettings"]["security"]}));
        }
    }
    state["endpoint"]["transports"] = Value::Object(transports);
    state["endpoint"]["labels"] = Value::Object(
        candidates
            .iter()
            .filter_map(|row| Some((row["id"].as_str()?.to_owned(), row.get("label")?.clone())))
            .collect(),
    );
    state["measurements"] = Value::Object(measurements);
    let connection = state["connection"].as_str().unwrap_or("unknown").to_owned();
    state["scope"] = json!(if connection == "local" {
        "local"
    } else if ["global", "vpn", "smart-dns"].contains(&connection.as_str()) || proxy_configured {
        "global"
    } else {
        "local"
    });
    state["proxyMode"] = state["transport"].clone();
    state["activeProxy"] = if connection == "global" {
        state["transport"].clone()
    } else if connection == "vpn" {
        json!("vpn")
    } else if connection == "unknown" {
        Value::Null
    } else {
        json!("off")
    };
    for key in ["http", "socks"] {
        if let Some(value) = state["proxy"][key].as_str() {
            state["proxy"][key] = json!(value.split_once("://").map_or(value, |(_, tail)| tail));
        }
    }
    if connection == "global" {
        state["connection"] = state["transport"].clone();
    }
    state["siteGroupNames"] = Value::Object(names);
    state["siteGroupStrategies"] = Value::Object(strategies);
    state["siteGroupEnabled"] = Value::Object(enabled);
    LegacyStatusView { state, manual }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_status_keeps_verified_primary_separate_from_route_selection_and_scope() {
        let config = json!({"routing":{"balancers":[{"tag":"bez-de"},{"tag":"bez-news"}]}});
        let base = json!({"outbounds":[{"tag":"relay","protocol":"vless","streamSettings":{"network":"tcp","security":"tls"}}]});
        let policy = json!({"groups":[{"id":"news","routingTag":"bez-news","name":"News","strategy":"leastping"}]});
        let recommended = json!({"groups":[{"id":"old","routingTag":"bez-old","name":"Old","strategy":"maxspeed"}]});
        let snapshot = json!({
            "profile": "smart", "connection": "global", "transport": "socks",
            "proxy": {"socks":"socks5://127.0.0.1:1080"},
            "endpoint": {
                "selected": "auto-maxspeed", "active": null,
                "routes": [{"role":"Main","tag":"relay"},{"role":"News","tag":"reserve"}],
                "candidates": [{"id":"relay","label":"Primary"},{"id":"reserve","latencyMs":11}]
            }
        });
        let result = legacy_status_view(LegacyStatusInput {
            state: snapshot.clone(),
            config: &config,
            base: &base,
            policy: &policy,
            recommended: &recommended,
            proxy_configured: false,
        });
        let view = &result.state;
        assert!(!result.manual);
        assert!(view["endpoint"]["primary"].is_null());
        assert_eq!(
            view["endpoint"]["active"],
            json!({"bez-de":"relay","bez-news":"reserve"})
        );
        assert_eq!(view["endpoint"]["routes"][0]["primary"], true);
        assert_eq!(view["endpoint"]["routes"][1]["primary"], false);
        assert_eq!(view["endpoint"]["candidates"], json!(["relay", "reserve"]));
        assert_eq!(view["measurements"]["reserve"]["latencyMs"], 11);
        assert_eq!(view["endpoint"]["labels"]["relay"], "Primary");
        assert_eq!(
            view["endpoint"]["transports"]["relay"],
            json!({"protocol":"vless","network":"tcp","security":"tls"})
        );
        assert_eq!(view["siteGroupNames"]["bez-old"], "Old");
        assert_eq!(view["siteGroupEnabled"]["bez-old"], false);
        assert_eq!(view["siteGroupEnabled"]["bez-news"], true);
        assert_eq!(view["scope"], "global");
        assert_eq!(view["connection"], "socks");
        assert_eq!(view["activeProxy"], "socks");
        assert_eq!(view["proxy"]["socks"], "127.0.0.1:1080");
        assert_eq!(snapshot["connection"], "global");
    }

    #[test]
    fn legacy_status_prefers_measured_group_keys_and_keeps_local_scope_local() {
        let snapshot = json!({"connection":"local","endpoint":{"selected":"manual-route",
            "active":"manual-route","routes":[{"group":"bez-news","tag":"actual","role":"Main"}]}});
        let null = Value::Null;
        let result = legacy_status_view(LegacyStatusInput {
            state: snapshot,
            config: &null,
            base: &null,
            policy: &null,
            recommended: &null,
            proxy_configured: true,
        });
        assert!(result.manual);
        assert_eq!(result.state["scope"], "local");
        assert_eq!(result.state["endpoint"]["primary"], "manual-route");
        assert_eq!(
            result.state["endpoint"]["active"],
            json!({"bez-news":"actual"})
        );
        assert_eq!(result.state["endpoint"]["routes"][0]["primary"], false);
    }
    #[test]
    fn legacy_tray_routes_do_not_render_rich_unknown_rows_as_null() {
        let rich = json!([
            {"group":"main","role":"Main","tag":"fi-a","verified":true},
            {"group":"ai","role":"AI","tag":null,"verified":false},
            {"group":"stale","role":"Stale","tag":"old-a","verified":false},
            {"role":"Legacy","tag":"legacy-observed"}
        ]);
        let legacy = legacy_routes(&rich);
        assert_eq!(legacy.len(), 2);
        assert_eq!(legacy[0]["tag"], "fi-a");
        assert_eq!(legacy[1]["tag"], "legacy-observed");
        assert_eq!(
            rich.as_array().unwrap().len(),
            4,
            "v1 unknown rows are preserved"
        );
        assert!(legacy.iter().all(|row| row["tag"].as_str().is_some()));
    }
}
