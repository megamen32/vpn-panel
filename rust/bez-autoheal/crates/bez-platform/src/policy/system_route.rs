//! Optional observed system exit. Automatic Xray selectors remain VPN-only.
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub const TAG: &str = "bez-system";
pub const CANARY: &str = "bez-canary-node-bez-system";

pub fn canonical_outbound() -> Value {
    json!({"tag":TAG,"protocol":"freedom","settings":{"domainStrategy":"UseIPv4"}})
}
fn validate_reserved(config: &Value) -> Result<(), String> {
    let rows = config["outbounds"]
        .as_array()
        .ok_or("missing system-route outbounds")?;
    let reserved = rows
        .iter()
        .filter(|row| row["tag"].as_str().is_some_and(|tag| tag.starts_with(TAG)))
        .collect::<Vec<_>>();
    if reserved.len() > 1
        || reserved
            .first()
            .is_some_and(|row| **row != canonical_outbound())
    {
        return Err("reserved system outbound conflicts with existing configuration".into());
    }
    Ok(())
}
fn remove_managed(config: &mut Value) -> Result<(), String> {
    if let Some(inbounds) = config.get_mut("inbounds").and_then(Value::as_array_mut) {
        inbounds.retain(|row| row["tag"] != CANARY);
    }
    let mut needs_block = false;
    if let Some(rules) = config
        .get_mut("routing")
        .and_then(|routing| routing.get_mut("rules"))
        .and_then(Value::as_array_mut)
    {
        rules.retain(|row| {
            row["ruleTag"] != CANARY
                && !row["inboundTag"]
                    .as_array()
                    .is_some_and(|tags| tags.iter().any(|tag| tag == CANARY))
        });
        for rule in rules.iter_mut().filter(|row| row["outboundTag"] == TAG) {
            rule["outboundTag"] = json!("bez-egress-block");
            needs_block = true;
        }
    }
    if let Some(balancers) = config
        .get_mut("routing")
        .and_then(|routing| routing.get_mut("balancers"))
        .and_then(Value::as_array_mut)
    {
        for balancer in balancers {
            let removed = balancer["selector"]
                .as_array_mut()
                .map(|selectors| {
                    let count = selectors.len();
                    selectors.retain(|value| value != TAG);
                    count != selectors.len()
                })
                .unwrap_or(false);
            if balancer["fallbackTag"] == TAG {
                balancer["fallbackTag"] = json!("bez-egress-block");
                needs_block = true;
            }
            if removed && balancer["selector"].as_array().is_some_and(Vec::is_empty) {
                balancer["selector"] = json!(["bez-egress-block"]);
                needs_block = true;
            }
        }
    }
    if let Some(outbounds) = config.get_mut("outbounds").and_then(Value::as_array_mut) {
        outbounds.retain(|row| row["tag"] != TAG);
        if needs_block {
            match outbounds
                .iter()
                .find(|row| row["tag"] == "bez-egress-block")
            {
                Some(row) if row["protocol"] != "blackhole" => {
                    return Err("system fallback blocker conflicts with existing outbound".into())
                }
                Some(_) => {}
                None => outbounds.push(json!({"tag":"bez-egress-block","protocol":"blackhole"})),
            }
        }
    } else if needs_block {
        return Err("missing system fallback outbounds".into());
    }
    Ok(())
}
pub fn materialize(
    config: &mut Value,
    groups: &BTreeSet<String>,
    canary_port: Option<u16>,
) -> Result<(), String> {
    validate_reserved(config)?;
    let mut prepared = config.clone();
    remove_managed(&mut prepared)?;
    if groups.is_empty() {
        *config = prepared;
        return Ok(());
    }
    let port = canary_port
        .filter(|port| *port >= 1024)
        .ok_or("missing private system canary port")?;
    let inbounds = prepared["inbounds"]
        .as_array_mut()
        .ok_or("missing system-route inbounds")?;
    if inbounds.iter().any(|row| row["port"] == u64::from(port)) {
        return Err("private system canary port is already in use".into());
    }
    inbounds.push(json!({"tag":CANARY,"listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"noauth","udp":false}}));
    prepared["outbounds"]
        .as_array_mut()
        .ok_or("missing system-route outbounds")?
        .push(canonical_outbound());
    let balancers = prepared["routing"]["balancers"]
        .as_array()
        .ok_or("missing system-route balancers")?;
    if groups
        .iter()
        .any(|group| !balancers.iter().any(|row| row["tag"] == group.as_str()))
    {
        return Err("system candidate group is missing".into());
    }
    let rules = prepared["routing"]["rules"]
        .as_array_mut()
        .ok_or("missing system-route rules")?;
    let position = rules
        .iter()
        .position(|row| {
            let tag = row["ruleTag"].as_str().unwrap_or("");
            !(matches!(tag, "bez-api" | "bez-control-direct") || tag.starts_with("bez-canary-"))
        })
        .unwrap_or(rules.len());
    rules.insert(
        position,
        json!({"ruleTag":CANARY,"type":"field","inboundTag":[CANARY],"outboundTag":TAG}),
    );
    *config = prepared;
    Ok(())
}
/// Policy-only selector expansion for verified native autoheal commits.
/// The source Xray file is deliberately left with VPN-only automatic selectors.
pub fn planning_config(config: &Value, groups: &BTreeSet<String>) -> Result<Value, String> {
    validate_reserved(config)?;
    if !groups.is_empty()
        && !config["outbounds"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|row| *row == canonical_outbound())
    {
        return Err("system candidate has no managed outbound".into());
    }
    let mut planned = config.clone();
    let balancers = planned["routing"]["balancers"]
        .as_array_mut()
        .ok_or("missing system-route balancers")?;
    for balancer in balancers {
        let enabled = balancer["tag"]
            .as_str()
            .is_some_and(|tag| groups.contains(tag));
        let selectors = balancer["selector"]
            .as_array_mut()
            .ok_or("missing system-route selectors")?;
        selectors.retain(|tag| tag != TAG);
        if enabled {
            selectors.push(json!(TAG));
        }
    }
    Ok(planned)
}
pub fn suppress_for_native_tun(config: &mut Value) -> Result<(), String> {
    remove_managed(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn source() -> Value {
        json!({
         "inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":28108}],
         "outbounds":[{"tag":"de-route","protocol":"vless"},{"tag":"us-route","protocol":"vless"},{"tag":"direct","protocol":"freedom"}],
         "routing":{"rules":[{"type":"field","balancerTag":"docs","domain":["domain:claude.ai"]},{"type":"field","balancerTag":"other","domain":["domain:example.org"]}],
           "balancers":[{"tag":"docs","selector":["de-route","us-route"],"fallbackTag":"de-route"},{"tag":"other","selector":["us-route"],"fallbackTag":"us-route"}]}
        })
    }
    #[test]
    fn system_route_is_private_and_never_automatically_selected() {
        let mut config = source();
        let groups = BTreeSet::from(["docs".to_owned()]);
        materialize(&mut config, &groups, Some(49190)).unwrap();
        assert!(config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|out| out["tag"] == TAG
                && out["protocol"] == "freedom"
                && out["settings"]["domainStrategy"] == "UseIPv4"));
        assert_eq!(
            config["routing"]["balancers"][0]["selector"],
            json!(["de-route", "us-route"])
        );
        assert_eq!(
            config["routing"]["balancers"][1]["selector"],
            json!(["us-route"])
        );
        let inbound = config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["tag"] == CANARY)
            .unwrap();
        assert_eq!(inbound["listen"], "127.0.0.1");
        assert_eq!(inbound["port"], 49190);
        let planning = planning_config(&config, &groups).unwrap();
        assert_eq!(
            planning["routing"]["balancers"][0]["selector"],
            json!(["de-route", "us-route", TAG])
        );
        assert_eq!(
            planning["routing"]["balancers"][1]["selector"],
            json!(["us-route"])
        );
        assert_eq!(
            config["routing"]["balancers"][0]["selector"],
            json!(["de-route", "us-route"])
        );
    }
    #[test]
    fn system_route_disable_removes_only_managed_resources_and_rejects_conflicts() {
        let mut config = source();
        let groups = BTreeSet::from(["docs".to_owned()]);
        materialize(&mut config, &groups, Some(49190)).unwrap();
        materialize(&mut config, &BTreeSet::new(), None).unwrap();
        assert!(!config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["tag"] == TAG));
        assert_eq!(config, source());
        let mut collision = source();
        collision["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({"tag":"bez-system-other","protocol":"vless"}));
        assert!(materialize(&mut collision, &groups, Some(49190)).is_err());
        assert!(materialize(&mut source(), &groups, Some(28108)).is_err());
    }
    #[test]
    fn system_route_planner_requires_managed_outbound_and_explicit_group_opt_in() {
        let groups = BTreeSet::from(["docs".to_owned()]);
        assert!(planning_config(&source(), &groups).is_err());
        let mut config = source();
        materialize(&mut config, &groups, Some(49190)).unwrap();
        let plain = planning_config(&config, &BTreeSet::new()).unwrap();
        assert_eq!(
            plain["routing"]["balancers"][0]["selector"],
            json!(["de-route", "us-route"])
        );
    }
}
