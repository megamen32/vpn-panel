use super::{
    clash::PRIVATE, compile_vpn_routing_rules, sing_box, xray, Context, Defaults, Endpoint,
    RoutingRule, RoutingTarget, StatusCode, UNAVAILABLE,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
#[path = "desktop.rs"]
mod desktop;
pub(super) fn routes() -> axum::Router<std::sync::Arc<Context>> {
    desktop::routes()
}

/// Built by `server_data::catalog`.
pub(super) struct Catalog {
    pub(super) products: Vec<String>,
    pub(super) inventory: Vec<Value>,
    pub(super) order: Vec<String>,
    pub(super) addresses: HashMap<String, String>,
    pub(super) control: Vec<String>,
    /// Names of the home network and of the panel itself: never tunnelled.
    pub(super) local: Vec<String>,
    pub(super) pinned: Vec<String>,
    pub(super) presets: Vec<Value>,
    pub(super) publication: Value,
}
fn quality(detail: &Value, target: Option<&str>) -> (f64, f64) {
    let row = match target {
        Some(t) => detail["matrix"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|x| x["targetId"] == t && x["client"] == "xray")
            .unwrap_or(&Value::Null),
        None => &detail["summary"],
    };
    let count = row["effectiveObservations"].as_f64().unwrap_or_default();
    let rate = if count > 0.0 {
        100.0 * row["passed"].as_f64().unwrap_or_default() / count
    } else {
        -1.0
    };
    let latency = row["stages"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|s| s["stageId"] == "telegram")
        .and_then(|s| s["medianMs"].as_f64())
        .unwrap_or(f64::INFINITY);
    (rate, latency)
}
fn inbounds(sniff: bool) -> Vec<Value> {
    let mut rows = vec![
        json!({"tag":"socks-in","port":10808,"listen":"127.0.0.1","protocol":"socks","settings":{"auth":"noauth","udp":true}}),
        json!({"tag":"http-in","port":10809,"listen":"127.0.0.1","protocol":"http"}),
    ];
    if sniff {
        for row in &mut rows {
            row["sniffing"] =
                json!({"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true});
        }
    }
    rows
}
fn direct() -> [Value; 3] {
    [
        json!({"type":"field","ip":PRIVATE,"outboundTag":"direct"}),
        json!({"type":"field","domain":["domain:google.com","domain:google.ru"],"outboundTag":"direct"}),
        json!({"type":"field","ip":["8.8.8.8"],"outboundTag":"direct"}),
    ]
}
fn ru() -> [Value; 2] {
    [
        json!({"type":"field","domain":["geosite:category-ru"],"outboundTag":"direct"}),
        json!({"type":"field","ip":["geoip:ru"],"outboundTag":"direct"}),
    ]
}
fn manual(e: &Endpoint, uuid: &str, d: &Defaults, c: &Catalog) -> Option<Value> {
    if e.config["subscription_pinned"] != true
        || sing_box::relay(e)
        || !(c.pinned.contains(&e.id) || e.config["public_catalog"] == true)
    {
        return None;
    }
    let outbound = xray::outbound(e, uuid, d)?;
    let rules: Vec<_> = direct()
        .into_iter()
        .chain(ru())
        .chain([json!({"type":"field","network":"tcp,udp","outboundTag":e.id})])
        .collect();
    Some(
        json!({"remarks":e.label,"meta":{"serverDescription":"Закреплённый профиль для ручного выбора"},"log":{"loglevel":"warning"},"inbounds":inbounds(false),"outbounds":[outbound,{"tag":"direct","protocol":"freedom"}],"routing":{"domainStrategy":"IPIfNonMatch","rules":rules}}),
    )
}
fn rules(c: &Catalog, policy: &[RoutingRule]) -> Option<Vec<Value>> {
    let mut out = ru().to_vec();
    if !c.control.is_empty() {
        out.push(json!({"type":"field","ruleTag":"bez-control-direct","ip":c.control,"outboundTag":"direct"}));
    }
    out.extend(direct());
    out.push(json!({"type":"field","domain":c.local,"outboundTag":"direct"}));
    let preset = c.presets.iter().find(|p| p["id"] == "bez-ai-us")?;
    let group = c.publication["groups"]
        .as_array()?
        .iter()
        .find(|g| g["id"] == preset["id"])?;
    let mut domains = group["domains"]
        .as_array()?
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<_>>>()?;
    domains.sort_by_key(|s| std::cmp::Reverse(s.len()));
    for (i, host) in domains.iter().enumerate() {
        let full = format!("full:{host}");
        let selector = if preset["domainSelectors"]
            .as_array()?
            .iter()
            .any(|v| *v == full)
        {
            full
        } else {
            format!("domain:{host}")
        };
        out.push(json!({"type":"field","ruleTag":format!("bez-group-bez-ai-us-domain-{i}"),"domain":[selector],"balancerTag":"bez-ai-us"}));
    }
    let compiled = compile_vpn_routing_rules(policy);
    for (target, tag) in [
        (RoutingTarget::Vusa, "bez-ai-us"),
        (RoutingTarget::Vpn2, "bez-de"),
    ] {
        for (i, rule) in compiled
            .iter()
            .filter(|r| r.through.first() == Some(&target))
            .enumerate()
        {
            let mut item = json!({"type":"field","balancerTag":tag});
            if target == RoutingTarget::Vusa {
                item["ruleTag"] = json!(format!("bez-group-bez-ai-us-source-{i}"));
            }
            if !rule.domain.is_empty() {
                item["domain"] = json!(rule.domain);
            }
            if !rule.ip.is_empty() {
                item["ip"] = json!(rule.ip);
            }
            if !rule.domain.is_empty() || !rule.ip.is_empty() {
                out.push(item);
            }
        }
    }
    out.push(json!({"type":"field","domain":["domain:cline.bot","domain:api.cline.bot"],"balancerTag":"bez-de"}));
    out.push(json!({"type":"field","network":"tcp,udp","balancerTag":"bez-all"}));
    Some(out)
}
fn auto(
    c: &Catalog,
    ranked: &[&Endpoint],
    uuid: &str,
    d: &Defaults,
    policy: &[RoutingRule],
) -> Option<Value> {
    let mut ordered = ranked.to_vec();
    ordered.sort_by_key(|e| {
        c.order
            .iter()
            .position(|id| id == &e.id)
            .unwrap_or(usize::MAX)
    });
    let mut outputs = ordered
        .iter()
        .filter_map(|e| {
            let mut out = xray::outbound(e, uuid, d)?;
            if let Some(address) = c.addresses.get(&e.address) {
                out["settings"]["address"] = json!(address);
            }
            Some(out)
        })
        .collect::<Vec<_>>();
    let tags = outputs.iter().map(|o| o["tag"].clone()).collect::<Vec<_>>();
    outputs.extend([
        json!({"tag":"direct","protocol":"freedom"}),
        json!({"tag":"block","protocol":"blackhole"}),
    ]);
    let all: Vec<_> = ranked.iter().map(|e| e.id.as_str()).collect();
    let region = |country: &str| {
        all.iter()
            .copied()
            .filter(|id| {
                id.starts_with(&format!("{country}-"))
                    || id.starts_with(&format!("smart-{country}-"))
                    || id.starts_with(&format!("full-{country}-"))
                    || (country == "de" && id.starts_with("fi-"))
            })
            .collect::<Vec<_>>()
    };
    let de = region("de");
    let de = if de.is_empty() { vec!["block"] } else { de };
    // The country of the AI group is a default of the clients, not of this file.
    let group = |id: &str| {
        c.publication["groups"]
            .as_array()?
            .iter()
            .find(|g| g["id"] == id)
    };
    let ai = match group("bez-ai-us")?["country"].as_str()? {
        "auto" => all.clone(),
        country => region(country),
    };
    let ai = if ai.is_empty() { &de } else { &ai };
    let balancers=[("bez-de",&de),("bez-ai-us",ai),("bez-all",&all)].map(|(tag,items)|json!({"tag":tag,"selector":items,"fallbackTag":items[0],"strategy":{"type":"leastPing"}}));
    Some(
        json!({"log":{"loglevel":"warning"},"inbounds":inbounds(true),"outbounds":outputs,
        "observatory":{"subjectSelector":tags,"probeUrl":"https://www.gstatic.com/generate_204","probeInterval":"10s","enableConcurrency":true},
        "routing":{"domainStrategy":"IPIfNonMatch","rules":rules(c,policy)?,"balancers":balancers},
        "remarks":"⚡ Авто · стабильный","meta":{"serverDescription":"Автоматический выбор опубликованного маршрута: история стабильности и живая проверка каждые 10 с"}}),
    )
}
pub(super) async fn render(
    ctx: &Context,
    assigned: &[&Endpoint],
    uuid: &str,
    policy: &[RoutingRule],
    target: Option<&str>,
) -> Result<Vec<Value>, StatusCode> {
    let c = &ctx.catalog;
    let d = &ctx.secure.defaults;
    let mut docs = assigned
        .iter()
        .filter_map(|e| manual(e, uuid, d, c))
        .collect::<Vec<_>>();
    let mut measured = Vec::new();
    for e in assigned
        .iter()
        .copied()
        .filter(|e| e.kind == "hysteria2" && e.config["public_catalog"] == true)
    {
        let raw = sqlx::query_scalar::<_, String>(include_str!("endpoint_summary.sql"))
            .bind(&e.id)
            .bind(3_i32)
            .fetch_one(&ctx.store.db)
            .await
            .map_err(|_| UNAVAILABLE)?;
        let detail = serde_json::from_str(&raw).map_err(|_| UNAVAILABLE)?;
        measured.push((e, quality(&detail, target)));
    }
    measured.sort_by(|(a, (ar, al)), (b, (br, bl))| {
        br.total_cmp(ar)
            .then_with(|| al.total_cmp(bl))
            .then_with(|| a.sort_order.cmp(&b.sort_order))
    });
    let ranked = measured.into_iter().map(|(e, _)| e).collect::<Vec<_>>();
    if !ranked.is_empty() {
        docs.insert(0, auto(c, &ranked, uuid, d, policy).ok_or(UNAVAILABLE)?);
    }
    if docs.is_empty() {
        return Err(UNAVAILABLE);
    }
    Ok(docs)
}
