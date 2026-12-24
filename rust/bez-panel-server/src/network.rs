use super::*;
use bez_platform::routing::*;
use futures_util::future::join_all;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

async fn run(args: &[&str]) -> String {
    let result = tokio::process::Command::new("/usr/bin/timeout")
        .args(args)
        .env_clear()
        .envs(std::env::vars_os().filter(|(k, _)| {
            matches!(
                k.to_str(),
                Some("PATH" | "HOME" | "USER" | "LANG" | "SSH_AUTH_SOCK")
            )
        }))
        .kill_on_drop(true)
        .output()
        .await;
    result
        .ok()
        .filter(|r| r.status.success() || args[1] == "systemctl")
        .and_then(|r| String::from_utf8(r.stdout).ok())
        .unwrap_or_default()
        .trim()
        .to_owned()
}
async fn lookup(server: &str, name: &str) -> String {
    let answers = run(&[
        "5",
        "dig",
        "+time=3",
        "+tries=1",
        "+short",
        &format!("@{server}"),
        name,
        "A",
    ])
    .await
    .lines()
    .filter(|s| s.parse::<Ipv4Addr>().is_ok())
    .take(3)
    .map(str::to_owned)
    .collect::<Vec<_>>();
    if answers.is_empty() {
        "no answer".into()
    } else {
        answers.join(", ")
    }
}
async fn reverse(address: &str) -> Option<String> {
    for server in ["@127.0.0.53", "@9.9.9.9"] {
        let result = run(&[
            "4", "dig", "+time=2", "+tries=1", "+short", server, "-x", address,
        ])
        .await;
        if !result.is_empty() {
            return result
                .lines()
                .next()
                .map(|n| n.trim_end_matches('.').to_owned());
        }
    }
    None
}
async fn service(v: &Value) -> Value {
    let unit = match v["unit"].as_str().unwrap_or_default() {
        "autovpnallowip.service" => "bez-panel-server.service",
        unit => unit,
    };
    let state = match run(&["8", "systemctl", "is-active", "--", unit])
        .await
        .as_str()
    {
        "active" => "running",
        "inactive" => "stopped",
        _ => "unknown",
    };
    json!({"name":unit,"state":state,"note":v["note"]})
}
fn router(raw: &str, cfg: &Value, cache: &Value, policy: Option<dns::Policy>) -> Value {
    let pairs = raw
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect::<BTreeMap<_, _>>();
    let field = |key: &str| pairs.get(key).copied().filter(|s| !s.is_empty());
    let number = |key: &str| field(key).and_then(|s| s.parse::<u64>().ok());
    let services = pairs
        .iter()
        .filter_map(|(k, v)| Some(json!({"name":k.strip_prefix("svc_")?,"state":v,"note":""})))
        .collect::<Vec<_>>();
    let live = field("policy_list")
        .unwrap_or_default()
        .split(',')
        .filter(|s| !s.is_empty())
        .collect::<BTreeSet<_>>();
    let local = policy.map(|p| {
        compile_dns_routing_rules(&p.rules, RoutingCondition::InternalDns)
            .into_iter()
            .filter(|r| r.through.first() != Some(&RoutingTarget::Direct))
            .map(|r| r.text)
            .collect::<BTreeSet<_>>()
    });
    let missing = local
        .iter()
        .flatten()
        .filter(|s| !live.contains(s.as_str()))
        .collect::<Vec<_>>();
    let pid = field("nfqws").filter(|p| *p != "none");
    json!({"reachable":pairs.contains_key("wan"),"address":cfg["routerAddress"],"wanAddress":field("wan").unwrap_or("unknown"),"services":services,
    "dns":{"upstream":field("dns_upstream").unwrap_or("unknown"),"policyDomains":number("policy"),"policyDomainList":live,"policyDomainTotal":local.as_ref().map(BTreeSet::len),"policyMissingDomains":missing,"scopeDomains":number("scope_domains"),"scopeAddresses":number("scope_addresses")},
    "desync":{"running":if raw.is_empty(){cache["serviceRunning"]==true}else{pid.is_some()},"pid":pid,"strategy":field("strategy"),"scopeDomains":cache["scopeConfig"]["domains"].as_array().cloned().unwrap_or_default(),"addresses":cache["set"]["count"].as_u64().or_else(||number("scope_addresses")),"addressList":cache["set"]["entries"].as_array().cloned().unwrap_or_default()}})
}
fn edge(v: &Value) -> Value {
    json!({"id":v["id"],"label":v["label"],"address":v["address"],"port":v["port"],"kind":v["kind"],"enabled":v["enabled"],"latencyMs":v["latency_ms"],"speedMbps":v["speed_mbps"],"exitIp":v["exit_ip"],"sites":v["sites"].as_array().cloned().unwrap_or_default(),"checkedAt":v["checked"]})
}
fn render(cfg: &Value, status: Value) -> String {
    let registry = cfg["vpsRegistry"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|v| json!({"id":v["id"],"label":v["label"],"publicIp":v["publicIp"]}))
        .collect::<Vec<_>>();
    let network = [
        "paths",
        "serverLabel",
        "panelDisplayUrl",
        "publicDnsHost",
        "bypassAddress",
        "backupResolverAddress",
    ]
    .into_iter()
    .map(|k| (k.to_owned(), cfg["networkMap"][k].clone()))
    .collect::<serde_json::Map<_, _>>();
    let data = json!({"registry":registry,"network":network,"status":status})
        .to_string()
        .replace('<', "\\u003c");
    let html = format!(
        r#"<div id="network-view"></div><script type="application/json" id="network-data">{data}</script><script>{}</script>"#,
        include_str!("presentation_assets/network.js")
    );
    bez_panel_server::presentation::admin_page("Bez VPN — Карта сети", "/admin/network", &html)
}
pub(in crate::sessions) async fn page(State(s): State<Store>) -> Result<Response, StatusCode> {
    let file = std::env::var_os("VPN_PANEL_INFRA_CONFIG")
        .unwrap_or_else(|| "/home/vpnuser/apps/vpn-panel/private/infrastructure.json".into());
    let cfg: Value = serde_json::from_slice(&tokio::fs::read(file).await.map_err(|_| UNAVAILABLE)?)
        .map_err(|_| UNAVAILABLE)?;
    let net = &cfg["networkMap"];
    let host = std::env::var("VPN_PANEL_ROUTER_HOST")
        .unwrap_or_else(|_| net["routerHost"].as_str().unwrap_or("router").into());
    let cmd = [
        "20",
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "--",
        &host,
        include_str!("router_status.sh"),
    ];
    let services = net["services"].as_array().ok_or(UNAVAILABLE)?;
    let (raw, cache, policy, edges, units) = tokio::join!(
        run(&cmd),
        router_status(),
        dns::read_policy(&s.policy),
        routes(&s),
        join_all(services.iter().map(service))
    );
    let router = router(&raw, net, &cache, policy.ok());
    let live = router["dns"]["upstream"]
        .as_str()
        .filter(|x| x.parse::<Ipv4Addr>().is_ok());
    let upstream = live
        .or(net["backupResolverAddress"].as_str())
        .ok_or(UNAVAILABLE)?;
    let resolver = live
        .or(net["resolverAddress"].as_str())
        .ok_or(UNAVAILABLE)?;
    let checks = net["dnsChecks"]
        .as_array()
        .ok_or(UNAVAILABLE)?
        .iter()
        .map(|v| async move {
            let name = v["name"].as_str().unwrap_or_default();
            let (smart, public) = tokio::join!(lookup(upstream, name), lookup("9.9.9.9", name));
            json!({"name":name,"meaning":v["meaning"],"viaSmartDns":smart,"viaPublic":public})
        });
    let (answers, probe, ptr) = tokio::join!(
        join_all(checks),
        lookup(resolver, "api.telegram.org"),
        reverse(resolver)
    );
    let time = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now()).to_rfc3339();
    let data = json!({"checkedAt":time,"router":router,"server":{"address":net["serverAddress"],"services":units},"lanResolver":{"address":resolver,"host":ptr,"state":if probe=="no answer"{"unknown"}else{"running"}},"dnsChecks":answers,"edges":edges?.iter().map(edge).collect::<Vec<_>>()});
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Html(render(&cfg, data)),
    )
        .into_response())
}
