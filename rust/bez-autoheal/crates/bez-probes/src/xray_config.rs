//! Read-only discovery of the independent, local Xray canary listeners.
use crate::ProbeError;
use bez_domain::{CandidateId, ErrorClass};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;

fn invalid() -> ProbeError {
    ProbeError::Failed(ErrorClass::Protocol)
}

pub fn read_probe_map(path: &Path) -> Result<BTreeMap<CandidateId, SocketAddr>, ProbeError> {
    let metadata = std::fs::metadata(path).map_err(|_| ProbeError::Unavailable)?;
    if !metadata.is_file() || metadata.len() > 4 * 1024 * 1024 {
        return Err(invalid());
    }
    let bytes = std::fs::read(path).map_err(|_| ProbeError::Unavailable)?;
    if bytes.len() > 4 * 1024 * 1024 {
        return Err(invalid());
    }
    let config: Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    probe_map(&config)
}

// Xray v26.6.1 applies the first matching rule. A network-only TCP rule
// without an inbound restriction certainly matches a TCP canary, independent
// of its destination. Do not treat other scoped rules (e.g. private IPs)
// as a proven catch-all.
fn shadows_tcp_canary(rule: &Value, candidate: &str) -> bool {
    let Some(keys) = rule.as_object() else {
        return false;
    };
    if keys.keys().any(|key| {
        !matches!(
            key.as_str(),
            "ruleTag" | "type" | "network" | "outboundTag" | "balancerTag"
        )
    }) || rule["type"] != "field"
        || rule["outboundTag"].as_str() == Some(candidate)
    {
        return false;
    }
    let network = &rule["network"];
    network.as_str().is_some_and(|value| {
        value
            .split(',')
            .any(|name| name.eq_ignore_ascii_case("tcp"))
    }) || network.as_array().is_some_and(|values| {
        values.iter().any(|value| {
            value
                .as_str()
                .is_some_and(|name| name.eq_ignore_ascii_case("tcp"))
        })
    })
}

pub fn probe_map(config: &Value) -> Result<BTreeMap<CandidateId, SocketAddr>, ProbeError> {
    let inbounds = config["inbounds"].as_array().ok_or_else(invalid)?;
    let outbounds = config["outbounds"].as_array().ok_or_else(invalid)?;
    let rules = config["routing"]["rules"].as_array().ok_or_else(invalid)?;
    let mut endpoints = BTreeMap::new();
    let mut sockets = BTreeSet::new();
    for inbound in inbounds {
        let Some(tag) = inbound["tag"].as_str() else {
            continue;
        };
        let Some(candidate) = tag.strip_prefix("bez-canary-node-") else {
            continue;
        };
        if candidate.is_empty()
            || inbound["listen"].as_str() != Some("127.0.0.1")
            || inbound["protocol"].as_str() != Some("socks")
            || inbound["settings"]["auth"].as_str() != Some("noauth")
        {
            return Err(invalid());
        }
        let port = inbound["port"]
            .as_u64()
            .and_then(|value| u16::try_from(value).ok())
            .filter(|value| *value != 0)
            .ok_or_else(invalid)?;
        // A per-node listener is valid only when its explicit routing rule
        // selects that very outbound, never a balancer or the shared proxy.
        let matching_outbounds = outbounds
            .iter()
            .filter(|outbound| outbound["tag"].as_str() == Some(candidate))
            .collect::<Vec<_>>();
        let ordinary = matching_outbounds
            .first()
            .is_some_and(|outbound| bez_domain::is_server_protocol(outbound["protocol"].as_str()));
        let system=matching_outbounds.first().is_some_and(|outbound|candidate=="bez-system"
            && **outbound==serde_json::json!({"tag":"bez-system","protocol":"freedom","settings":{"domainStrategy":"UseIPv4"}}));
        if matching_outbounds.len() != 1 || !(ordinary || system) {
            return Err(invalid());
        }
        let matching_rules = rules
            .iter()
            .enumerate()
            .filter(|(_, rule)| {
                rule["inboundTag"]
                    .as_array()
                    .is_some_and(|tags| tags.iter().any(|value| value.as_str() == Some(tag)))
            })
            .collect::<Vec<_>>();
        if matching_rules.len() != 1 {
            return Err(invalid());
        }
        let (rule_index, rule) = matching_rules[0];
        if rules[..rule_index]
            .iter()
            .any(|earlier| shadows_tcp_canary(earlier, candidate))
        {
            return Err(invalid());
        }
        let keys = rule.as_object().ok_or_else(invalid)?;
        if rule["outboundTag"].as_str() != Some(candidate)
            || rule["type"].as_str() != Some("field")
            || rule["inboundTag"].as_array().map(Vec::len) != Some(1)
            || keys.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "ruleTag" | "type" | "inboundTag" | "outboundTag"
                )
            })
        {
            return Err(invalid());
        }
        if inbounds
            .iter()
            .filter(|other| other["port"].as_u64() == Some(u64::from(port)))
            .count()
            != 1
        {
            return Err(invalid());
        }
        let socket = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        if !sockets.insert(socket) || endpoints.insert(candidate.to_owned(), socket).is_some() {
            return Err(invalid());
        }
    }
    if endpoints.is_empty() {
        return Err(ProbeError::Unavailable);
    }
    Ok(endpoints)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn config() -> Value {
        json!({
            "inbounds":[
                {"tag":"socks-in","listen":"127.0.0.1","port":28108,"protocol":"socks"},
                {"tag":"bez-canary-bez-de","listen":"127.0.0.1","port":49160,"protocol":"socks"},
                {"tag":"bez-canary-node-de-grpc","listen":"127.0.0.1","port":49161,"protocol":"socks","settings":{"auth":"noauth"}},
                {"tag":"bez-canary-node-us-hysteria2","listen":"127.0.0.1","port":49162,"protocol":"socks","settings":{"auth":"noauth"}}
            ],
            "outbounds":[{"tag":"de-grpc","protocol":"vless"},{"tag":"us-hysteria2","protocol":"hysteria2"}],
            "routing":{"rules":[
                {"type":"field","inboundTag":["bez-canary-bez-de"],"balancerTag":"bez-de"},
                {"type":"field","inboundTag":["bez-canary-node-de-grpc"],"outboundTag":"de-grpc"},
                {"type":"field","inboundTag":["bez-canary-node-us-hysteria2"],"outboundTag":"us-hysteria2"}
            ]}
        })
    }

    #[test]
    fn system_route_probe_accepts_only_the_reserved_unbound_ipv4_outbound() {
        let mut value = config();
        value["outbounds"].as_array_mut().unwrap().push(json!({"tag":"bez-system","protocol":"freedom","settings":{"domainStrategy":"UseIPv4"}}));
        value["inbounds"].as_array_mut().unwrap().push(json!({"tag":"bez-canary-node-bez-system","listen":"127.0.0.1","port":49163,"protocol":"socks","settings":{"auth":"noauth"}}));
        value["routing"]["rules"].as_array_mut().unwrap().push(json!({"type":"field","inboundTag":["bez-canary-node-bez-system"],"outboundTag":"bez-system"}));
        assert_eq!(
            probe_map(&value).unwrap()["bez-system"],
            "127.0.0.1:49163".parse().unwrap()
        );
        for mutation in [
            json!({"tag":"bez-system","protocol":"freedom","settings":{"domainStrategy":"UseIPv4"},"sendThrough":"192.168.1.1"}),
            json!({"tag":"bez-system","protocol":"freedom","settings":{"domainStrategy":"AsIs"}}),
            json!({"tag":"bez-system","protocol":"freedom","settings":{"domainStrategy":"UseIPv4"},"streamSettings":{"sockopt":{"interface":"en0"}}}),
        ] {
            let mut changed = value.clone();
            changed["outbounds"][2] = mutation;
            assert!(probe_map(&changed).is_err());
        }
        let mut arbitrary = value;
        arbitrary["outbounds"][2]["tag"] = json!("direct");
        arbitrary["inbounds"][4]["tag"] = json!("bez-canary-node-direct");
        arbitrary["routing"]["rules"][3]["inboundTag"] = json!(["bez-canary-node-direct"]);
        arbitrary["routing"]["rules"][3]["outboundTag"] = json!("direct");
        assert!(probe_map(&arbitrary).is_err());
    }
    #[test]
    fn actual_node_ports_are_distinct_and_group_and_shared_ports_are_excluded() {
        let map = probe_map(&config()).unwrap();
        assert_eq!(map.len(), 2);
        assert_eq!(map["de-grpc"], "127.0.0.1:49161".parse().unwrap());
        assert_eq!(map["us-hysteria2"], "127.0.0.1:49162".parse().unwrap());
    }

    #[test]
    fn earlier_unscoped_tcp_route_cannot_shadow_the_canary() {
        let baseline = probe_map(&config()).unwrap();
        for network in [json!("tcp"), json!("tcp,udp"), json!(["udp", "TCP"])] {
            let rule = json!({"type":"field","network":network,"outboundTag":"us-hysteria2"});
            let mut shadowed = config();
            shadowed["routing"]["rules"]
                .as_array_mut()
                .unwrap()
                .insert(0, rule.clone());
            assert!(
                probe_map(&shadowed).is_err(),
                "earlier TCP route changes the actual first match"
            );
            let mut later = config();
            later["routing"]["rules"].as_array_mut().unwrap().push(rule);
            assert_eq!(probe_map(&later).unwrap(), baseline);
        }
        // These rules cannot match the ordinary TCP canary, or are not a
        // proven catch-all: preserve the generated private-network rule.
        for rule in [
            json!({"type":"field","network":"udp","outboundTag":"us-hysteria2"}),
            json!({"type":"field","network":"tcp","inboundTag":["socks-in"],"outboundTag":"us-hysteria2"}),
            json!({"type":"field","ip":["10.0.0.0/8"],"outboundTag":"direct"}),
        ] {
            let mut ordinary = config();
            ordinary["routing"]["rules"]
                .as_array_mut()
                .unwrap()
                .insert(0, rule);
            assert_eq!(probe_map(&ordinary).unwrap(), baseline);
        }
    }

    #[test]
    fn reject_shared_or_mislabeled_probe_routes() {
        let mut value = config();
        value["inbounds"][3]["port"] = json!(49161);
        assert!(probe_map(&value).is_err());
        let mut value = config();
        value["inbounds"][2]["port"] = json!(28108);
        assert!(probe_map(&value).is_err());
        let mut value = config();
        value["routing"]["rules"][1]["outboundTag"] = json!("us-hysteria2");
        assert!(probe_map(&value).is_err());
        let mut value = config();
        value["inbounds"][2]["listen"] = json!("0.0.0.0");
        assert!(probe_map(&value).is_err());
        let mut value = config();
        value["routing"]["rules"][1]["domain"] = json!(["example.com"]);
        assert!(probe_map(&value).is_err());
    }
}
