//! One Xray configuration out of the two documents the panel already serves.
use crate::names::{exceptions, networks, ordered, sites, Name};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

#[derive(Clone, Debug, PartialEq)]
pub struct Options {
    /// The local listener and the address advertised in DNS can differ
    /// when a router sends the advertised address here via DNAT.
    pub lan: Ipv4Addr,
    pub dns_answer: Ipv4Addr,
    pub resolver: Ipv4Addr,
    pub dns_port: u16,
    pub https_port: u16,
    /// Loopback proxy for programs on the device.
    pub socks_port: u16,
    /// Loopback ports where Xray reports its probes and takes orders.
    pub report_port: u16,
    pub order_port: u16,
    pub site_rules: BTreeMap<String, bool>,
    /// A SOCKS listener is only emitted when the actual LAN subnet is known.
    pub telegram_source: Option<String>,
    /// Every server costs memory and a probe, so only a varied part is taken.
    pub servers: usize,
    pub per_address: usize,
    pub probe_seconds: u32,
}
impl Options {
    pub fn new(lan: Ipv4Addr, resolver: Ipv4Addr) -> Self {
        Self {
            lan,
            dns_answer: lan,
            resolver,
            dns_port: 53,
            https_port: 443,
            socks_port: 21808,
            report_port: 21809,
            order_port: 21810,
            site_rules: BTreeMap::new(),
            telegram_source: None,
            servers: 10,
            per_address: 2,
            probe_seconds: 20,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Composed {
    pub config: Value,
    /// Pass these back next time, so that a mere change of order in the
    /// subscription does not restart Xray.
    pub chosen: Vec<String>,
}

fn list<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    value[key].as_array().into_iter().flatten()
}
fn tag(outbound: &Value) -> &str {
    outbound["tag"].as_str().unwrap_or_default()
}
fn address(outbound: &Value) -> Option<&str> {
    let settings = &outbound["settings"];
    settings["vnext"][0]["address"]
        .as_str()
        .or_else(|| settings["address"].as_str())
}
/// Panel tags look like `de-cdn` or `full-us-relay-mobile`.
pub fn country(tag: &str) -> &str {
    let tag = tag.strip_prefix("full-").unwrap_or(tag);
    tag.split('-').next().unwrap_or_default()
}
/// `smart-` servers send part of the traffic out at home, where the site is
/// blocked. UDP transports are left out: this processor is too slow for QUIC.
fn usable(outbound: &Value) -> bool {
    outbound["protocol"] == "vless"
        && address(outbound).is_some()
        && !tag(outbound).is_empty()
        && !tag(outbound).starts_with("smart-")
}

/// The panel writes the older nested form; new Xray versions accept only the
/// flat one, with the address and the user side by side.
fn flat(outbound: &Value) -> Value {
    let mut outbound = outbound.clone();
    let place = outbound["settings"]["vnext"][0].take();
    if let Value::Object(mut place) = place {
        let user = place.remove("users").map(|mut users| users[0].take());
        if let Some(Value::Object(user)) = user {
            place.extend(user);
        }
        outbound["settings"] = Value::Object(place);
    }
    outbound
}

fn choose<'a>(all: &[&'a Value], before: &[String], o: &Options) -> Vec<&'a Value> {
    let mut chosen: Vec<&Value> = before
        .iter()
        .filter_map(|t| all.iter().copied().find(|s| tag(s) == t))
        .take(o.servers)
        .collect();
    for server in all {
        let same = |s: &&&Value| address(s) == address(server);
        let twin = chosen.iter().any(|s| {
            let sni = |v: &Value| v["streamSettings"]["realitySettings"]["serverName"].clone();
            address(s) == address(server) && !sni(s).is_null() && sni(s) == sni(server)
        });
        if chosen.len() < o.servers && !twin && chosen.iter().filter(same).count() < o.per_address {
            chosen.push(server);
        }
    }
    chosen
}

/// A declared country group is not allowed to use an unrelated exit just
/// because selection, capacity or transport filtering left it empty.
fn explicit_country(country: &str) -> bool {
    country.len() == 2 && country.bytes().all(|b| b.is_ascii_lowercase())
}

fn route_group(mut rule: Value, group: &str, members: &BTreeMap<&str, Vec<&str>>) -> Value {
    if members.get(group).is_some_and(|own| !own.is_empty()) {
        rule["balancerTag"] = json!(group);
    } else {
        rule["outboundTag"] = json!("deny");
    }
    rule
}

pub fn compose(
    servers: &Value,
    policy: &Value,
    before: &[String],
    o: &Options,
) -> Result<Composed, String> {
    let policy = match policy {
        Value::Array(profiles) => profiles
            .iter()
            .find(|p| list(&p["routing"], "balancers").next().is_some())
            .ok_or("the subscription has no profile with site groups")?,
        single => single,
    };
    let mut sites = sites(policy);
    let groups: BTreeSet<String> = sites.values().flatten().cloned().collect();
    if groups.is_empty() {
        return Err("the subscription lists no sites for the VPN".into());
    }
    let all: Vec<&Value> = list(servers, "outbounds").filter(|s| usable(s)).collect();
    let chosen = choose(&all, before, o);
    if chosen.is_empty() {
        return Err("the subscription has no usable servers".into());
    }

    let tags: Vec<&str> = chosen.iter().map(|s| tag(s)).collect();
    // A group keeps the countries the panel gave it, on the servers taken here.
    let members: BTreeMap<&str, Vec<&str>> = groups
        .iter()
        .map(|group| {
            let countries: BTreeSet<&str> = list(&policy["routing"], "balancers")
                .filter(|b| b["tag"] == group.as_str())
                .flat_map(|b| list(b, "selector"))
                .filter_map(Value::as_str)
                .map(country)
                .collect();
            let own: Vec<&str> = tags
                .iter()
                .copied()
                .filter(|t| countries.contains(country(t)))
                .collect();
            (
                group.as_str(),
                if own.is_empty() && !countries.iter().any(|c| explicit_country(c)) {
                    tags.clone()
                } else {
                    own
                },
            )
        })
        .collect();
    let balancers: Vec<Value> = members
        .iter()
        .filter(|(_, own)| !own.is_empty())
        .map(|(group, own)| {
            json!({"tag":group,"selector":own,"fallbackTag":own[0],"strategy":{"type":"leastPing"}})
        })
        .collect();

    // A site with no policy group may use an available default. Never move a
    // site already bound to a group (including an empty country group) there.
    let default_group = members
        .iter()
        .find(|(_, own)| !own.is_empty())
        .map(|(group, _)| *group)
        .unwrap_or(groups.iter().next().unwrap().as_str())
        .to_owned();
    for (host, proxy) in &o.site_rules {
        if let Some(name) = Name::parse(&format!("full:{host}")) {
            let group = ordered(&sites)
                .into_iter()
                .find_map(|(selector, group)| {
                    selector.covers(&name.host).then_some(group).flatten()
                })
                .unwrap_or(&default_group)
                .to_owned();
            sites.insert(name, proxy.then_some(group));
        }
    }
    let through: Vec<String> = sites
        .iter()
        .filter(|(_, group)| group.is_some())
        .map(|(name, _)| name.selector())
        .collect();
    let direct: Vec<String> = exceptions(&sites).into_iter().map(Name::selector).collect();
    let mut answers = vec![
        // Firefox and Apple devices ask these names before they go around the
        // DNS of the home network; "no such name" keeps them on it.
        json!({"action":"return","rCode":3,"domain":["full:use-application-dns.net","full:mask.icloud.com","full:mask-h2.icloud.com"]}),
    ];
    // Explicit, exact user rules must precede inherited DNS suffix rules.
    for (host, proxy) in &o.site_rules {
        let domain = [format!("full:{host}")];
        if *proxy {
            answers.push(json!({"action":"return","rCode":0,"qType":"28,64,65","domain":domain}));
            answers.push(json!({"action":"hijack","qType":"1","domain":domain}));
        } else {
            answers.push(json!({"action":"direct","domain":domain}));
        }
    }
    if !direct.is_empty() {
        answers.push(json!({"action":"direct","domain":direct}));
    }
    answers.extend([
        // Only IPv4 leads here. HTTPS records would offer QUIC and hidden names.
        json!({"action":"return","rCode":0,"qType":"28,64,65","domain":through}),
        json!({"action":"hijack","qType":"1","domain":through}),
        json!({"action":"direct"}),
    ]);
    let hosts: serde_json::Map<String, Value> = through
        .iter()
        .map(|name| (name.clone(), json!(o.dns_answer)))
        .collect();

    let mut rules = vec![json!({"inboundTag":["dns"],"outboundTag":"resolve"})];
    // Neighbours with the same target become one rule.
    let mut run: Vec<(Option<&str>, Vec<String>)> = vec![];
    for (name, group) in ordered(&sites) {
        match run.last_mut() {
            Some((target, names)) if *target == group => names.push(name.selector()),
            _ => run.push((group, vec![name.selector()])),
        }
    }
    rules.extend(run.into_iter().map(|(group, names)| match group {
        Some(group) => route_group(
            json!({"inboundTag":["edge","local"],"domain":names}),
            group,
            &members,
        ),
        // A device may remember the old answer after a site leaves the list.
        None => json!({"inboundTag":["edge","local"],"domain":names,"outboundTag":"direct"}),
    }));
    rules.extend(
        networks(policy)
            .into_iter()
            .filter(|(_, group)| members.contains_key(group.as_str()))
            .map(|(ip, group)| {
                route_group(json!({"inboundTag":["local"],"ip":ip}), &group, &members)
            }),
    );
    if let Some(source) = &o.telegram_source {
        let telegram_group = ordered(&sites)
            .into_iter()
            .find_map(|(name, group)| {
                if name.covers("telegram.org") {
                    group
                } else {
                    None
                }
            })
            .unwrap_or(&default_group);
        rules.extend([
            route_group(
                json!({"inboundTag":["telegram"],"sourceIP":[source]}),
                telegram_group,
                &members,
            ),
            json!({"inboundTag":["telegram"],"outboundTag":"deny"}),
        ]);
    }
    rules.extend([
        json!({"inboundTag":["edge"],"outboundTag":"deny"}),
        json!({"network":"tcp,udp","outboundTag":"direct"}),
    ]);

    let mut outbounds: Vec<Value> = chosen.iter().map(|s| flat(s)).collect();
    outbounds.extend([
        json!({"tag":"resolve","protocol":"dns","settings":{"rewriteNetwork":"udp","rules":answers}}),
        json!({"tag":"direct","protocol":"freedom"}),
        json!({"tag":"deny","protocol":"blackhole"}),
    ]);
    let mut config = json!({
        "log":{"loglevel":"error","access":"none"},
        "dns":{"hosts":hosts,"servers":[{"address":o.resolver,"port":53}]},
        "inbounds":[
            {"tag":"dns","listen":o.lan,"port":o.dns_port,"protocol":"dokodemo-door",
             "settings":{"address":o.resolver,"port":53,"network":"tcp,udp"}},
            {"tag":"edge","listen":o.lan,"port":o.https_port,"protocol":"dokodemo-door",
             "settings":{"address":"127.0.0.1","port":443,"network":"tcp"},
             "sniffing":{"enabled":true,"destOverride":["tls"]}},
            {"tag":"local","listen":"127.0.0.1","port":o.socks_port,"protocol":"socks",
             "settings":{"udp":true},
             "sniffing":{"enabled":true,"destOverride":["http","tls"],"routeOnly":true}},
        ],
        "outbounds":outbounds,
        // Ten probes are remembered; `pick` chooses by them.
        "burstObservatory":{"subjectSelector":tags,"pingConfig":{
            "destination":"https://www.gstatic.com/generate_204",
            "interval":format!("{}s", o.probe_seconds),"sampling":10,"timeout":"5s"}},
        "metrics":{"tag":"report","listen":format!("127.0.0.1:{}", o.report_port)},
        "api":{"tag":"order","listen":format!("127.0.0.1:{}", o.order_port),"services":["RoutingService"]},
        "routing":{"domainStrategy":"AsIs","rules":rules,"balancers":balancers},
    });
    if o.telegram_source.is_some() {
        config["inbounds"].as_array_mut().unwrap().push(json!({
            "tag":"telegram","listen":o.lan,"port":21908,"protocol":"socks","settings":{"udp":false}
        }));
    }
    let chosen = tags.into_iter().map(str::to_owned).collect();
    Ok(Composed { config, chosen })
}

/// Every steered name uses the same answer; the listener may be elsewhere.
pub fn dns_answer(config: &Value) -> Option<Ipv4Addr> {
    config["dns"]["hosts"]
        .as_object()?
        .values()
        .next()?
        .as_str()?
        .parse()
        .ok()
}

/// A listed site to ask about: Xray answers it without any outside resolver.
pub fn sample(config: &Value) -> Option<String> {
    let hosts = config["dns"]["hosts"].as_object()?;
    hosts
        .keys()
        .filter_map(|k| Name::parse(k))
        .map(|n| n.host)
        .find(|h| {
            h.contains('.')
                && !config["routing"]["rules"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|rule| rule["outboundTag"] == "direct")
                    .any(|rule| list(rule, "domain").any(|name| name == &format!("full:{h}")))
        })
}
