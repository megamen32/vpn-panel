use super::{Defaults, Endpoint};
use serde_json::{json, Value};

fn transport(query: &Value) -> Value {
    let q = |k: &str| query[k].as_str().filter(|s| !s.is_empty());
    let network = q("type").unwrap_or("tcp");
    let security = q("security").unwrap_or("tls");
    let mut stream = json!({"network":network,"security":security});
    if security != "none" {
        let mut tls = json!({});
        if let Some(sni) = q("sni") {
            tls["serverName"] = json!(sni);
        }
        if let Some(fp) = q("fp") {
            tls["fingerprint"] = json!(fp);
        }
        if let Some(alpn) = q("alpn").or((network == "ws").then_some("http/1.1")) {
            tls["alpn"] = json!([alpn]);
        }
        stream["tlsSettings"] = tls;
    }
    match network {
        "ws" | "xhttp" | "httpupgrade" => {
            let mut settings = json!({"path":q("path").unwrap_or("/")});
            if let Some(host) = q("host") {
                settings["host"] = json!(host);
            }
            if network == "xhttp" {
                settings["mode"] = json!(q("mode").unwrap_or("auto"));
                settings["h2"] = json!(matches!(q("h2"), Some("true" | "1")));
            }
            stream[format!("{network}Settings")] = settings;
        }
        "grpc" => stream["grpcSettings"] = json!({"serviceName":q("serviceName").unwrap_or("")}),
        _ => (),
    }
    stream
}
pub(super) fn outbound(e: &Endpoint, uuid: &str, d: &Defaults) -> Option<Value> {
    let query = &e.config["query"];
    let value = |field: &str, key: &str| {
        e.config[field]
            .as_str()
            .filter(|s| !s.is_empty())
            .or_else(|| query[key].as_str().filter(|s| !s.is_empty()))
    };
    let mut user = json!({"id":uuid,"encryption":"none"});
    let stream = match e.kind.as_str() {
        "hysteria2" => {
            return Some(
                json!({"tag":e.id,"protocol":"hysteria","settings":{"version":2,"address":e.address,"port":e.port},"streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":value("sni","sni").unwrap_or(&e.address)},"hysteriaSettings":{"version":2,"auth":uuid}}}),
            )
        }
        "vless-reality" => {
            user["flow"] = json!(value("flow", "flow").unwrap_or(&d.flow));
            json!({"network":"tcp","security":"reality","realitySettings":{"serverName":value("sni","sni").unwrap_or(&d.sni),"fingerprint":value("fingerprint","fp").unwrap_or(&d.fingerprint),"publicKey":value("public_key","pbk")?,"shortId":value("short_id","sid")?}})
        }
        "vless-ws" | "vless-xhttp" | "vless-httpupgrade" | "vless-grpc" => transport(query),
        _ => return None,
    };
    Some(
        json!({"tag":e.id,"protocol":"vless","settings":{"vnext":[{"address":e.address,"port":e.port,"users":[user]}]},"streamSettings":stream}),
    )
}
pub(super) fn document(
    rows: &[&Endpoint],
    uuid: &str,
    d: &Defaults,
    domains: Vec<Value>,
) -> Option<Value> {
    let mut outputs: Vec<_> = rows.iter().filter_map(|e| outbound(e, uuid, d)).collect();
    let tags: Vec<_> = outputs.iter().map(|o| o["tag"].clone()).collect();
    let fallback = tags
        .iter()
        .find(|v| v.as_str().is_some_and(|s| s.contains("relay")))
        .or_else(|| tags.first())?;
    outputs.extend([
        json!({"tag":"direct","protocol":"freedom"}),
        json!({"tag":"block","protocol":"blackhole"}),
    ]);
    let mut rules = vec![
        json!({"type":"field","ip":["geoip:private"],"outboundTag":"direct"}),
        json!({"type":"field","domain":["domain:google.com","domain:google.ru"],"outboundTag":"direct"}),
        json!({"type":"field","ip":["8.8.8.8"],"outboundTag":"direct"}),
    ];
    if !domains.is_empty() {
        rules.push(json!({"type":"field","domain":domains,"outboundTag":"direct"}));
    }
    rules.extend([
        json!({"type":"field","ip":["geoip:ru"],"outboundTag":"direct"}),
        json!({"type":"field","network":"tcp,udp","balancerTag":"bez-all"}),
    ]);
    Some(
        json!({"log":{"loglevel":"warning"},"inbounds":[{"tag":"socks-in","port":10808,"listen":"127.0.0.1","protocol":"socks","settings":{"auth":"noauth","udp":true}},{"tag":"http-in","port":10809,"listen":"127.0.0.1","protocol":"http"}],"outbounds":outputs,
        "observatory":{"subjectSelector":tags,"probeUrl":"https://www.gstatic.com/generate_204","probeInterval":"10m","enableConcurrency":true},
        "routing":{"domainStrategy":d.domain_strategy.as_deref().unwrap_or("IPIfNonMatch"),"rules":rules,"balancers":[{"tag":"bez-all","selector":tags,"fallbackTag":fallback,"strategy":{"type":"leastPing"}}]}}),
    )
}
