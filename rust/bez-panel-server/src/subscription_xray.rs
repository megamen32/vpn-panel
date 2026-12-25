//! Xray JSON wire projection over already authorized and rendered endpoints.
//! No token checks, diagnostic widening, rules compilation, or active probes.
use serde_json::{json, Value};

#[derive(Debug, PartialEq, Eq)]
pub enum ShapeError {
    NoCompatibleEndpoints,
    MissingEndpointTag,
}

pub struct PreparedXray<'a> {
    pub outbounds: Vec<Value>,
    pub domain_strategy: &'a str,
    pub rules: Vec<Value>,
    pub probe_url: &'a str,
    pub probe_interval: &'a str,
}

pub fn xray_document(input: PreparedXray<'_>) -> Result<Value, ShapeError> {
    let tags: Vec<String> = input
        .outbounds
        .iter()
        .map(|value| {
            value
                .get("tag")
                .and_then(Value::as_str)
                .filter(|tag| !tag.is_empty())
                .map(str::to_owned)
                .ok_or(ShapeError::MissingEndpointTag)
        })
        .collect::<Result<_, _>>()?;
    let first = tags.first().ok_or(ShapeError::NoCompatibleEndpoints)?;
    let fallback_tag = tags
        .iter()
        .find(|tag| tag.contains("relay"))
        .unwrap_or(first);
    let mut outbounds = input.outbounds;
    outbounds.extend([
        json!({"tag":"direct","protocol":"freedom"}),
        json!({"tag":"block","protocol":"blackhole"}),
    ]);
    Ok(json!({
        "log":{"loglevel":"warning"},
        "inbounds":[
            {"tag":"socks-in","port":10808,"listen":"127.0.0.1","protocol":"socks","settings":{"auth":"noauth","udp":true}},
            {"tag":"http-in","port":10809,"listen":"127.0.0.1","protocol":"http"},
        ],
        "outbounds":outbounds,
        "observatory":{"subjectSelector": tags,"probeUrl":input.probe_url,"probeInterval":input.probe_interval,"enableConcurrency":true},
        "routing":{"domainStrategy":input.domain_strategy,"rules":input.rules,
            "balancers":[{"tag":"bez-all","selector":tags,"fallbackTag":fallback_tag,"strategy":{"type":"leastPing"}}]},
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_semantics_from_synthetic_legacy_document() {
        let wire: Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/xray-json/wire.json"))
                .unwrap();
        for case in ["plain", "diagnostic", "single"] {
            let item = &wire[case];
            let endpoints = item["outbounds"].as_array().unwrap();
            let built = xray_document(PreparedXray {
                outbounds: endpoints[..endpoints.len() - 2].to_vec(),
                domain_strategy: item["routing"]["domainStrategy"].as_str().unwrap(),
                rules: item["routing"]["rules"].as_array().unwrap().clone(),
                probe_url: item["observatory"]["probeUrl"].as_str().unwrap(),
                probe_interval: item["observatory"]["probeInterval"].as_str().unwrap(),
            })
            .unwrap();
            assert_eq!(built, *item, "{case}");
        }
    }
}
