//! What the pages and subscriptions know besides the database: the order of
//! servers, the default groups and the greetings. All of it follows from the
//! infrastructure file and from data kept in the repository, so nothing has to
//! be rendered beforehand and nothing can fall behind.
use super::happ::Catalog;
use serde_json::{json, Value};
use std::collections::HashMap;

const GROUPS: &str = include_str!("../../../config/client-groups.json");
const GREETINGS: &str = include_str!("../../../config/greetings.json");
/// The AI services are listed once, for the home network and the clients alike.
const AI: &str = include_str!("../../../deploy/haos/transparent-smart-edge-addon/rootfs/etc/transparent-smart-edge/openai-us-policy.json");

/// The same file as the older server reads.
pub(super) fn file() -> std::ffi::OsString {
    std::env::var_os("VPN_PANEL_INFRA_CONFIG")
        .unwrap_or_else(|| "/home/vpnuser/apps/vpn-panel/private/infrastructure.json".into())
}

pub(super) struct Greetings {
    pub(super) pools: HashMap<String, Vec<String>>,
    pub(super) names: HashMap<String, String>,
}

fn strings(value: &Value) -> Option<Vec<String>> {
    value
        .as_array()?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect()
}

fn optional(value: &Value) -> Option<Vec<String>> {
    if value.is_null() {
        return Some(Vec::new());
    }
    strings(value)
}

pub(super) fn greetings(infra: &Value) -> Option<Greetings> {
    let names = match &infra["announceNameOverrides"] {
        Value::Null => HashMap::new(),
        names => serde_json::from_value(names.clone()).ok()?,
    };
    Some(Greetings {
        pools: serde_json::from_str(GREETINGS).ok()?,
        names,
    })
}

/// The groups with the services each of them starts with.
fn groups() -> Option<(Vec<Value>, Value)> {
    let shared: Value = serde_json::from_str(GROUPS).ok()?;
    let ai: Value = serde_json::from_str(AI).ok()?;
    let marked = |kind: &str, list: &Value| {
        Some(
            strings(list)?
                .into_iter()
                .map(|name| json!(format!("{kind}:{name}")))
                .collect::<Vec<_>>(),
        )
    };
    let services = [
        marked("domain", &ai["suffixes"])?,
        marked("full", &ai["domains"])?,
    ]
    .concat();
    let presets: Vec<Value> = shared["presets"]
        .as_array()?
        .iter()
        .cloned()
        .map(|mut preset| {
            if preset["id"] == "bez-ai-us" {
                preset["domainSelectors"] = json!(services);
            }
            preset
        })
        .collect();
    let groups = shared["groups"]
        .as_array()?
        .iter()
        .cloned()
        .map(|mut group| {
            let preset = presets.iter().find(|preset| preset["id"] == group["id"])?;
            let domains = strings(&preset["domainSelectors"])?;
            group["domains"] = domains
                .iter()
                .map(|value| {
                    value
                        .split_once(':')
                        .map_or(value.as_str(), |(_, name)| name)
                })
                .collect();
            Some(group)
        })
        .collect::<Option<Vec<_>>>()?;
    let publication =
        json!({"schema": 2, "revision": shared["revision"], "sites": {}, "groups": groups});
    Some((presets, publication))
}

/// The managed servers under every name a stored route may use for them, then
/// the exits that somebody else runs.
fn inventory(infra: &Value) -> Option<Vec<Value>> {
    let managed = infra["vpsRegistry"].as_array()?.iter().map(|server| {
        let aliases: Vec<&Value> = ["id", "domain", "publicIp", "sshHost"]
            .iter()
            .map(|key| &server[*key])
            .chain(server["aliases"].as_array().into_iter().flatten())
            .collect();
        json!({
            "id": server["id"], "aliases": aliases, "publicIp": server["publicIp"],
            "countryCode": server["countryCode"], "clientAddress": server["clientAddress"],
            "clientPort": server["clientPort"], "relay": !server["clientVia"].is_null(),
        })
    });
    let foreign = infra["catalog"]["additionalDeclaredExits"]
        .as_array()
        .into_iter()
        .flatten()
        .cloned()
        .map(|mut exit| {
            exit["aliases"] = json!([exit["id"]]);
            exit
        });
    Some(managed.chain(foreign).collect())
}

pub(super) fn catalog(infra: &Value) -> Option<Catalog> {
    let lists = &infra["catalog"];
    let (presets, publication) = groups()?;
    Some(Catalog {
        products: strings(&lists["endpointOrder"])?,
        inventory: inventory(infra)?,
        order: [
            strings(&lists["macosDirectEndpointOrder"])?,
            strings(&lists["macosRelayFallbackOrder"])?,
        ]
        .concat(),
        addresses: serde_json::from_value(infra["macosIpByHost"].clone()).ok()?,
        control: optional(&infra["routing"]["controlDirectCidrs"])?,
        local: ["domain:local", "domain:lan", "full:localhost"]
            .map(str::to_owned)
            .into_iter()
            .chain(
                optional(&infra["routing"]["subscriptionDirectDomains"])?
                    .iter()
                    .map(|name| format!("domain:{name}")),
            )
            .collect(),
        pinned: strings(&lists["subscriptionEndpointOrder"])?,
        presets,
        publication,
    })
}

#[cfg(test)]
mod tests {
    // Protects: a server added to the infrastructure file reaches the
    // subscriptions by itself, and the groups are those of the clients.
    use super::*;

    fn example() -> Value {
        serde_json::from_str(include_str!("../../../config/infrastructure.example.json")).unwrap()
    }

    #[test]
    fn everything_follows_from_the_infrastructure_file() {
        let mut infra = example();
        infra["routing"]["controlDirectCidrs"] = json!(["192.0.2.1/32"]);
        infra["routing"]["subscriptionDirectDomains"] = json!(["home.example"]);
        infra["announceNameOverrides"] = json!({"login": "Name"});
        infra["catalog"]["additionalDeclaredExits"] =
            json!([{"id": "else", "publicIp": "192.0.2.99", "countryCode": "SE"}]);
        let known = catalog(&infra).unwrap();
        assert_eq!(known.control, ["192.0.2.1/32"]);
        assert_eq!(known.local.last().unwrap(), "domain:home.example");
        assert_eq!(known.products[0], "smart-de-relay");
        assert_eq!(known.order[0], "de-hysteria2-direct");
        assert!(known.order.iter().any(|id| id == "de-hysteria2"));
        assert_eq!(known.order.last().unwrap(), "full-us-relay-mobile");
        assert_eq!(known.inventory.len(), 4);
        assert_eq!(known.inventory[0]["relay"], true);
        assert_eq!(known.inventory[1]["relay"], false);
        assert_eq!(known.inventory[3]["aliases"], json!(["else"]));
        assert_eq!(greetings(&infra).unwrap().names["login"], "Name");

        infra["catalog"]["endpointOrder"] = json!("broken");
        assert!(catalog(&infra).is_none());
    }

    #[test]
    fn default_groups_carry_their_services() {
        let (presets, publication) = groups().unwrap();
        assert_eq!(presets.len(), 2);
        for group in publication["groups"].as_array().unwrap() {
            assert!(!group["domains"].as_array().unwrap().is_empty());
        }
        let ai = &publication["groups"][0]["domains"];
        assert!(ai.as_array().unwrap().contains(&json!("chatgpt.com")));
    }

    #[test]
    fn every_time_of_the_week_has_greetings() {
        let known = greetings(&example()).unwrap();
        for kind in [
            "monday", "friday", "weekend", "morning", "day", "evening", "night", "general", "oleg",
        ] {
            assert!(!known.pools[kind].is_empty(), "{kind}");
        }
    }
}
