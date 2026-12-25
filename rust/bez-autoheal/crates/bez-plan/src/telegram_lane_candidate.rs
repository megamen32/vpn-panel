use serde_json::{json, Value};

const TELEGRAM: &str = "vpn-panel:telegram-transparent-lane";
const GITHUB: &str = "vpn-panel:github-transparent-route";

fn string<'a>(input: &'a Value, key: &str) -> Result<&'a str, &'static str> {
    input[key]
        .as_str()
        .ok_or("expected Telegram candidate string")
}

fn array<'a>(input: &'a Value, key: &str) -> Result<&'a [Value], &'static str> {
    input[key]
        .as_array()
        .map(Vec::as_slice)
        .ok_or("expected Telegram candidate list")
}

pub fn overlay(input: &Value) -> Result<Value, &'static str> {
    let inbound = string(input, "inboundTag")?;
    let outbound = string(input, "outboundTag")?;
    let has_outbounds = input["hasOutbounds"]
        .as_bool()
        .ok_or("expected hasOutbounds boolean")?;
    let outbound_tags = array(input, "outboundTags")?;
    if has_outbounds
        && !outbound_tags
            .iter()
            .any(|tag| tag.as_str() == Some(outbound))
    {
        return Err("Telegram transparent lane requires selected outbound or balancer");
    }
    let listen = string(input, "listenAddress")?;
    let port = input["listenPort"]
        .as_u64()
        .ok_or("expected Telegram candidate port")?;
    let network = string(input, "mode")?.replacen('+', ",", 1);
    let retained_inbounds = array(input, "inboundTags")?
        .iter()
        .enumerate()
        .filter_map(|(index, tag)| (tag.as_str() != Some(inbound)).then_some(index))
        .collect::<Vec<_>>();
    let retained_rules = array(input, "routeComments")?
        .iter()
        .enumerate()
        .filter_map(|(index, comment)| {
            (!matches!(comment.as_str(), Some(TELEGRAM | GITHUB))).then_some(index)
        })
        .collect::<Vec<_>>();
    Ok(json!({
        "retainedInbounds": retained_inbounds, "retainedRules": retained_rules,
        "inbound": {
            "tag": inbound, "listen": listen, "port": port, "protocol": "dokodemo-door",
            "settings": { "network": network, "followRedirect": true },
            "streamSettings": { "sockopt": { "tproxy": "tproxy" } },
            "sniffing": { "enabled": true, "destOverride": ["http", "tls"], "routeOnly": false }
        },
        "rule": { "type": "field", "inboundTag": [inbound], "network": "tcp,udp",
            "balancerTag": outbound, "comment": TELEGRAM },
        "metadata": { "lane": "telegram-transparent", "liveApply": false,
            "routerMode": "ipset+policy-routing", "rollbackRequired": true }
    }))
}

fn labels(items: &[Value], key: &str) -> Result<Vec<Value>, &'static str> {
    items
        .iter()
        .map(|item| {
            if item.is_null() {
                Err("invalid null entry in Xray candidate input")
            } else {
                Ok(item[key].as_str().map_or(Value::Null, |v| json!(v)))
            }
        })
        .collect()
}

fn pick(items: &[Value], indexes: &Value) -> Result<Vec<Value>, &'static str> {
    let bad = "invalid native Telegram overlay indices";
    indexes
        .as_array()
        .ok_or(bad)?
        .iter()
        .map(|index| {
            let n = index
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or(bad)?;
            items.get(n).cloned().ok_or(bad)
        })
        .collect()
}

fn assemble(mut base: Value, lane: &Value) -> Result<Value, &'static str> {
    crate::telegram_validation::render(lane)?;
    let inbounds = base["inbounds"]
        .as_array()
        .ok_or("server-88 Xray config is missing inbounds")?;
    let routing = base["routing"]
        .as_object()
        .ok_or("server-88 Xray config is missing routing rules")?;
    let rules = routing
        .get("rules")
        .and_then(Value::as_array)
        .ok_or("server-88 Xray config is missing routing rules")?;
    let outbounds = base["outbounds"].as_array();
    let balancers = routing.get("balancers").and_then(Value::as_array);
    let mut outbound_tags = labels(outbounds.map(Vec::as_slice).unwrap_or(&[]), "tag")?;
    outbound_tags.extend(labels(balancers.map(Vec::as_slice).unwrap_or(&[]), "tag")?);
    let overlay = overlay(&json!({
        "inboundTag": lane["target"]["candidate"]["inboundTag"],
        "outboundTag": lane["target"]["candidate"]["outboundTag"],
        "hasOutbounds": outbounds.is_some(), "outboundTags": outbound_tags,
        "listenAddress": lane["tproxy"]["listenAddress"], "listenPort": lane["tproxy"]["listenPort"],
        "mode": lane["tproxy"]["mode"],
        "inboundTags": labels(inbounds, "tag")?, "routeComments": labels(rules, "comment")?
    }))?;
    let mut new_inbounds = pick(inbounds, &overlay["retainedInbounds"])?;
    new_inbounds.push(overlay["inbound"].clone());
    let mut new_rules = vec![overlay["rule"].clone()];
    new_rules.extend(pick(rules, &overlay["retainedRules"])?);
    base["inbounds"] = Value::Array(new_inbounds);
    base["routing"]["rules"] = Value::Array(new_rules);
    base["metadata"] = overlay["metadata"].clone();
    Ok(base)
}

fn read_local_json(
    path: &str,
    name: &str,
    limit: u64,
) -> Result<Value, Box<dyn std::error::Error>> {
    use std::{
        fs::File,
        io::{self, Read},
    };
    let file = File::open(path)
        .map_err(|error| io::Error::other(format!("cannot read {name} ({})", error.kind())))?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other(format!("{name} exceeds safe local input limit")).into());
    }
    serde_json::from_slice(&bytes)
        .map_err(|error| io::Error::other(format!("invalid {name} JSON: {error}")).into())
}

pub fn read_canonical_candidate() -> Result<String, Box<dyn std::error::Error>> {
    let base = read_local_json(
        "deploy/server-88/xray/config.json",
        "Xray candidate base",
        16 * 1024 * 1024,
    )?;
    let lane = read_local_json(
        "deploy/server-88/telegram-transparent-lane.json",
        "Telegram lane config",
        64 * 1024,
    )?;
    let candidate = assemble(base, &lane).map_err(std::io::Error::other)?;
    Ok(format!("{}\n", serde_json::to_string_pretty(&candidate)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_complement_and_no_missing_outbound_candidate() {
        let mut input = json!({
            "inboundTag": "tg", "outboundTag": "proxy", "listenAddress": "0.0.0.0",
            "listenPort": 12345, "mode": "tcp+udp", "hasOutbounds": true, "outboundTags": ["proxy"],
            "inboundTags": ["retain", "tg", null], "routeComments": [null, TELEGRAM, "keep", GITHUB]
        });
        let result = overlay(&input).unwrap();
        assert_eq!(result["retainedInbounds"], json!([0, 2]));
        assert_eq!(result["retainedRules"], json!([0, 2]));
        assert_eq!(result["metadata"]["liveApply"], false);
        assert_eq!(result["inbound"]["settings"]["network"], "tcp,udp");
        input["outboundTags"] = json!(["unrelated"]);
        assert!(overlay(&input).is_err());
        input["hasOutbounds"] = json!(false);
        assert!(overlay(&input).is_ok());
    }
}
