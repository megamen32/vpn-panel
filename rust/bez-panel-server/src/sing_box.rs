use super::{Defaults, Endpoint};
use bez_panel_server::subscription_sing_box::*;
use serde_json::{json, Value};

pub(super) fn macos(
    rows: &[&Endpoint],
    uuid: &str,
    d: &Defaults,
    rules: &[super::RoutingRule],
) -> Option<Value> {
    let mut doc = document(rows, uuid, d, Mode::All, "").ok()?;
    let proxy = &mut doc["outbounds"][0];
    let names = proxy["outbounds"].as_array()?;
    proxy["default"] = names
        .iter()
        .find(|n| **n == "de-httpupgrade")
        .or_else(|| names.first())?
        .clone();
    let compiled = super::compile_vpn_routing_rules(rules);
    let domains = |direct: bool, prefix: &str| {
        compiled
            .iter()
            .filter(|r| (r.through.first() == Some(&super::RoutingTarget::Direct)) == direct)
            .flat_map(|r| &r.domain)
            .filter_map(|s| s.strip_prefix(prefix))
            .collect::<std::collections::BTreeSet<_>>()
    };
    doc["dns"] = json!({"servers":[{"type":"local","tag":"local"},{"type":"https","tag":"remote","server":"1.1.1.1","path":"/dns-query"}],"rules":[],"final":"remote"});
    doc["route"] = json!({"rules":[{"ip_is_private":true,"outbound":"direct"},{"domain_suffix":domains(false,"domain:"),"outbound":"proxy"},{"domain":domains(false,"full:"),"outbound":"proxy"},{"domain_suffix":domains(true,"domain:"),"outbound":"direct"},{"domain":domains(true,"full:"),"outbound":"direct"}],"final":"direct","default_domain_resolver":"local","auto_detect_interface":true});
    Some(doc)
}

pub(super) fn relay(e: &Endpoint) -> bool {
    e.config["relay_entry"] == true
        || matches!(
            e.id.as_str(),
            "smart-de-relay"
                | "full-de-relay"
                | "smart-us-relay"
                | "full-us-relay"
                | "fi-helsinki-relay"
        )
}
pub(super) fn automatic(e: &Endpoint) -> bool {
    e.config["public_catalog"] != false
        && (relay(e) || (e.kind == "hysteria2" && e.config["public_catalog"] == true))
}
fn field<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v[k].as_str().filter(|s| !s.is_empty())
}
pub(super) fn outbound(e: &Endpoint, uuid: &str, d: &Defaults) -> Option<Value> {
    let c = &e.config;
    let q = &c["query"];
    if e.kind == "hysteria2" {
        let sni = field(c, "sni")
            .or_else(|| field(q, "sni"))
            .unwrap_or(&e.address);
        return Some(
            json!({"type":"hysteria2","tag":e.id,"server":e.address,"server_port":e.port,"password":uuid,"tls":{"enabled":true,"server_name":sni}}),
        );
    }
    let mut out =
        json!({"type":"vless","tag":e.id,"server":e.address,"server_port":e.port,"uuid":uuid});
    if e.kind == "vless-reality" {
        out["flow"] = json!(field(c, "flow").unwrap_or(&d.flow));
        out["tls"] = json!({"enabled":true,"server_name":field(c,"sni").unwrap_or(&d.sni),"reality":{"enabled":true,"public_key":field(c,"public_key")?,"short_id":field(c,"short_id")?},"utls":{"enabled":true,"fingerprint":field(c,"fingerprint").unwrap_or(&d.fingerprint)}});
    } else {
        let path = field(q, "path").unwrap_or("/");
        out["tls"] = json!({"enabled":true,"server_name":field(q,"sni").unwrap_or(&d.sni),"utls":{"enabled":true,"fingerprint":field(q,"fp").unwrap_or(&d.fingerprint)}});
        out["transport"] = match (field(q, "type")?, field(q, "host")) {
            ("ws", Some(host)) => json!({"type":"ws","path":path,"headers":{"Host":host}}),
            ("ws", None) => json!({"type":"ws","path":path}),
            ("httpupgrade", host) => {
                json!({"type":"httpupgrade","host":host.unwrap_or(&e.address),"path":path})
            }
            _ => return None,
        };
    }
    Some(out)
}
pub(super) fn document(
    rows: &[&Endpoint],
    uuid: &str,
    d: &Defaults,
    mode: Mode,
    base: &str,
) -> Result<Value, SerializationError> {
    let endpoints = rows
        .iter()
        .filter_map(|e| {
            Some(PreparedEndpoint {
                tag: &e.id,
                automatic: automatic(e),
                output: outbound(e, uuid, d)?,
            })
        })
        .collect();
    let dns = json!({"servers":[{"type":"local","tag":"local"},{"type":"https","tag":"remote","server":"1.1.1.1","detour":"proxy"},{"type":"https","tag":"bootstrap","server":"1.1.1.1","path":"/dns-query"}],"rules":[{"ip_is_private":true,"server":"local"},{"server":"remote","strategy":"ipv4_only"}],"final":"remote"});
    let mut route = json!({"default_domain_resolver":{"server":"bootstrap","strategy":"ipv4_only"},"rules":[{"ip_is_private":true,"outbound":"direct"}],"final":"proxy","auto_detect_interface":true});
    if mode == Mode::Ru {
        let sets = [("geosite-ru", "domains"), ("geoip-ru", "ips")];
        route["rule_set"]=json!(sets.map(|(tag,kind)|json!({"type":"remote","tag":tag,"format":"source","url":format!("{base}/geo/singbox-ru-{kind}.json"),"download_detour":"direct","update_interval":"24h"})));
        route["rules"]
            .as_array_mut()
            .expect("static rule array")
            .extend(sets.map(|(tag, _)| json!({"rule_set":tag,"outbound":"direct"})));
    }
    serialize_sing_box(
        endpoints,
        mode,
        base,
        PreparedPolicy {
            dns,
            route,
            inbounds: json!([{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":2080}]),
            urltest_options: Some(UrlTestOptions {
                url: "https://www.gstatic.com/generate_204",
                interval: "30s",
                tolerance: 50,
            }),
        },
    )
}
