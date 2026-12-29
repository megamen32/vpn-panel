//! What Xray is told when it carries the tunnel of the full VPN and Smart DNS.
//!
//! Pure: a wish of the client goes in, the configuration of Xray comes out.
//! Every program sends its packets into the network card of the tunnel. Xray
//! answers their questions about names itself with stand-in addresses, so the
//! home network never hears the name of a site. A connection to a stand-in goes
//! by its name to the engine, a second Xray of the ordinary user, which chooses
//! the server. How packets get into the card is said in `tunnel_routes`.
use super::full_tunnel::{NameRule, Request, Way, CARD, FAR_RESOLVER, MARK, NEAR_NAMES};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::IpAddr;

/// Stand-in addresses that programs get for a site.
pub const STAND_INS: &str = "198.18.0.0/15";
pub const STAND_INS_6: &str = "fc00::/18";
/// Xray remembers that many names; the oldest give their address away.
const REMEMBERED: u32 = 65535;
/// Seconds after which a conversation about names is over. Xray keeps one for
/// every port that a program asks from, five minutes long by itself: until then
/// the port gets no answers of another resolver, and memory is taken.
const NAMES_REST: u32 = 4;
/// The level of `policy` that this holds for.
const NAMES_LEVEL: u32 = 1;
/// Networks that are never behind a VPN server.
const HOME_NETWORKS: [&str; 10] = [
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];

/// Numbers of the kinds of questions in DNS.
const A: u16 = 1;
const AAAA: u16 = 28;
/// Browsers take addresses of a site from these records as well.
const ADDRESS_HINTS: &str = "64-65";

/// Names in the words of Xray: some with everything below them, some alone.
fn names(below: &[String], alone: &[String]) -> Vec<String> {
    below
        .iter()
        .map(|name| format!("domain:{name}"))
        .chain(alone.iter().map(|name| format!("full:{name}")))
        .collect()
}
/// Names that only the home network knows, and those of the VPN servers: the
/// way to a server cannot lead through that server.
fn near_names(request: &Request) -> Vec<String> {
    let servers = request
        .servers
        .iter()
        .filter(|server| server.parse::<IpAddr>().is_err())
        .cloned()
        .collect::<Vec<_>>();
    names(&NEAR_NAMES.map(str::to_owned), &servers)
}
fn is_empty(rule: &NameRule) -> bool {
    rule.1.is_empty() && rule.2.is_empty()
}

/// Whom the tunnel asks past the VPN. A computer that names nobody outside of
/// itself still has to find its VPN server.
fn near_resolvers(resolvers: &BTreeSet<IpAddr>, ipv6: bool) -> Vec<String> {
    let known = resolvers
        .iter()
        .filter(|address| ipv6 || address.is_ipv4())
        .map(IpAddr::to_string)
        .collect::<Vec<_>>();
    if known.is_empty() {
        vec![FAR_RESOLVER.to_owned()]
    } else {
        known
    }
}

/// Who gives the address of a name. Xray takes the first entry that fits, and
/// `finalQuery` keeps it from asking any further.
fn servers(request: &Request, near: &[String]) -> Vec<Value> {
    let ask_near = |list: Vec<String>| {
        near.iter()
            .enumerate()
            .map(|(place, address)| {
                json!({"address":address,"domains":list,"skipFallback":true,
                    "finalQuery":place + 1 == near.len()})
            })
            .collect::<Vec<_>>()
    };
    let stand_in = |list: Vec<String>| json!({"address":"fakedns","domains":list,"skipFallback":true,"finalQuery":true});
    let first = ask_near(near_names(request));
    let Some(rules) = &request.names else {
        return [first, vec![json!("fakedns")]].concat();
    };
    let chosen = rules
        .iter()
        .filter(|rule| !is_empty(rule))
        .flat_map(|(way, below, alone)| match way {
            Way::Proxy => vec![stand_in(names(below, alone))],
            Way::Direct => ask_near(names(below, alone)),
            Way::Block => Vec::new(),
        });
    let others = near.iter().map(|address| json!(address));
    first.into_iter().chain(chosen).chain(others).collect()
}

/// What happens to a question, the first rule that fits decides. `hijack` asks
/// `servers`, `return` answers at once, `direct` passes the question on.
fn questions(request: &Request, ipv6: bool) -> Vec<Value> {
    let addresses = format!("{A},{AAAA}");
    let found = |list: &[String]| json!({"action":"hijack","qType":addresses,"domain":list});
    // "No such record", which is no error: a program goes on with the others.
    let nothing = |kinds: &str| json!({"action":"return","rCode":0,"qType":kinds});
    let with = |mut rule: Value, list: &[String]| {
        rule["domain"] = json!(list);
        rule
    };
    let no_six = (!ipv6).then(|| nothing(&AAAA.to_string()));
    let near = near_names(request);
    let Some(rules) = &request.names else {
        // Everything else about a near name would go to the far resolver.
        return [
            found(&near),
            json!({"action":"return","rCode":0,"domain":near}),
        ]
        .into_iter()
        .chain([nothing(ADDRESS_HINTS)])
        .chain(no_six)
        .chain([json!({"action":"hijack","qType":addresses})])
        .chain([json!({"action":"direct"})])
        .collect();
    };
    let chosen = rules
        .iter()
        .filter(|rule| !is_empty(rule))
        .flat_map(|(way, below, alone)| {
            let list = names(below, alone);
            match way {
                Way::Proxy => [nothing(ADDRESS_HINTS)]
                    .into_iter()
                    .chain(no_six.clone())
                    .map(|rule| with(rule, &list))
                    .chain([found(&list)])
                    .collect::<Vec<_>>(),
                Way::Direct => vec![found(&list), json!({"action":"direct","domain":list})],
                // NXDOMAIN: there is no such name.
                Way::Block => vec![json!({"action":"return","rCode":3,"domain":list})],
            }
        });
    [found(&near), json!({"action":"direct","domain":near})]
        .into_iter()
        .chain(chosen)
        .chain([json!({"action":"hijack","qType":addresses})])
        .chain([json!({"action":"direct"})])
        .collect()
}

/// The way out for questions that Xray passes on as they are: with Smart DNS to
/// the resolver of this computer, else through the VPN to the far one.
fn question_way(request: &Request, near: &[String], ipv6: bool) -> Value {
    let rules = questions(request, ipv6);
    if request.names.is_some() {
        let resolver = near.first().map_or(FAR_RESOLVER, String::as_str);
        json!({"tag":"names","protocol":"dns",
            "settings":{"userLevel":NAMES_LEVEL,"rewriteAddress":resolver,"rewritePort":53,"rules":rules},
            "streamSettings":{"sockopt":{"mark":MARK}}})
    } else {
        json!({"tag":"names","protocol":"dns",
            "settings":{"userLevel":NAMES_LEVEL,"rewriteNetwork":"tcp","rewriteAddress":FAR_RESOLVER,"rewritePort":53,"rules":rules},
            "streamSettings":{"sockopt":{"dialerProxy":"engine"}}})
    }
}

/// The configuration of Xray that carries the tunnel. `ipv6` is whether this
/// computer has it, `resolvers` are those it asks without us.
pub fn config(request: &Request, ipv6: bool, resolvers: &BTreeSet<IpAddr>) -> Value {
    let near = near_resolvers(resolvers, ipv6);
    let stand_ins = [Some(STAND_INS), ipv6.then_some(STAND_INS_6)]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    let pools = stand_ins
        .iter()
        .map(|pool| json!({"ipPool":pool,"poolSize":REMEMBERED}))
        .collect::<Vec<_>>();
    json!({
        "log":{"loglevel":"error","access":"none"},
        "policy":{"levels":{NAMES_LEVEL.to_string():{"connIdle":NAMES_REST}}},
        "dns":{"tag":"near","queryStrategy":if ipv6 { "UseIP" } else { "UseIPv4" },
            "servers":servers(request, &near)},
        "fakedns":pools,
        "inbounds":[{
            "tag":"programs","protocol":"tun","port":0,
            "settings":{"name":CARD,"MTU":1500},
            // The name comes back from the stand-in alone; nothing is read out
            // of what a program sends.
            "sniffing":{"enabled":true,"destOverride":["fakedns"],"metadataOnly":true},
        }],
        "outbounds":[
            {"tag":"engine","protocol":"socks",
                "settings":{"address":"127.0.0.1","port":request.socks_port}},
            {"tag":"direct","protocol":"freedom","streamSettings":{"sockopt":{"mark":MARK}}},
            question_way(request, &near, ipv6),
            {"tag":"closed","protocol":"blackhole"},
        ],
        "routing":{"domainStrategy":"AsIs","rules":[
            {"inboundTag":["near"],"outboundTag":"direct"},
            {"inboundTag":["programs"],"port":53,"outboundTag":"names"},
            // A stand-in of an earlier start has no name any more.
            {"ip":stand_ins,"outboundTag":"closed"},
            {"ip":HOME_NETWORKS,"outboundTag":"direct"},
            {"network":"tcp,udp","outboundTag":"engine"},
        ]},
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }
    fn request(names: Option<Vec<NameRule>>) -> Request {
        Request {
            socks_port: 10808,
            servers: ["203.0.113.5", "vpn.example"].map(str::to_owned).into(),
            kill_switch: false,
            names,
        }
    }
    fn home() -> BTreeSet<IpAddr> {
        ["192.168.1.1", "192.168.1.2"]
            .map(|address| address.parse().unwrap())
            .into()
    }
    /// What happens to a question by the rules, as Xray reads them.
    fn action(config: &Value, name: &str, kind: u16) -> (String, u64) {
        let fits = |rule: &&Value| {
            let kind_fits = rule["qType"].as_str().is_none_or(|kinds| {
                kinds.split(',').any(|range| {
                    let (from, to) = range.split_once('-').unwrap_or((range, range));
                    (from.parse().unwrap()..=to.parse().unwrap()).contains(&kind)
                })
            });
            let name_fits = rule["domain"].as_array().is_none_or(|list| {
                list.iter().any(|entry| {
                    let (way, wanted) = entry.as_str().unwrap().split_once(':').unwrap();
                    name == wanted || (way == "domain" && name.ends_with(&format!(".{wanted}")))
                })
            });
            kind_fits && name_fits
        };
        let rules = config["outbounds"][2]["settings"]["rules"]
            .as_array()
            .unwrap();
        let rule = rules.iter().find(fits).unwrap();
        (
            rule["action"].as_str().unwrap().to_owned(),
            rule["rCode"].as_u64().unwrap_or_default(),
        )
    }

    // Protects: names of sites leave the computer only through the VPN.
    #[test]
    fn the_home_network_hears_only_of_servers_and_its_own_names() {
        let config = config(&request(None), false, &home());
        let servers = config["dns"]["servers"].as_array().unwrap();
        assert_eq!(servers.len(), 3);
        for (place, address) in ["192.168.1.1", "192.168.1.2"].iter().enumerate() {
            assert_eq!(servers[place]["address"], *address);
            assert_eq!(servers[place]["skipFallback"], true);
            let names = servers[place]["domains"].as_array().unwrap();
            assert!(names.contains(&json!("full:vpn.example")));
            assert!(names.contains(&json!("domain:lan")));
            assert_eq!(names.len(), NEAR_NAMES.len() + 1);
        }
        assert_eq!(
            [&servers[0]["finalQuery"], &servers[1]["finalQuery"]],
            [false, true]
        );
        assert_eq!(servers[2], "fakedns");
        // What is passed on goes through the engine.
        let far = &config["outbounds"][2];
        assert_eq!(far["streamSettings"]["sockopt"]["dialerProxy"], "engine");
        assert_eq!(far["settings"]["rewriteAddress"], FAR_RESOLVER);
        assert_eq!(action(&config, "site.example", A).0, "hijack");
        assert_eq!(action(&config, "site.example", 15).0, "direct");
        assert_eq!(action(&config, "nas.lan", 15).0, "return");
    }
    // Protects: a browser gets no real address of a site in a side record, and
    // no address of a kind that this computer cannot reach.
    #[test]
    fn hints_and_missing_ipv6_are_answered_with_nothing() {
        let nothing = ("return".to_owned(), 0);
        let four = config(&request(None), false, &home());
        assert_eq!(action(&four, "site.example", 65), nothing);
        assert_eq!(action(&four, "site.example", AAAA), nothing);
        assert_eq!(four["fakedns"].as_array().unwrap().len(), 1);
        let both = config(&request(None), true, &home());
        assert_eq!(action(&both, "site.example", AAAA).0, "hijack");
        assert_eq!(both["fakedns"][1]["ipPool"], STAND_INS_6);
    }
    // Protects: with Smart DNS a site off the list keeps its own way, and the
    // order of the rules decides.
    #[test]
    fn only_chosen_sites_get_a_stand_in() {
        let rules = vec![
            (Way::Direct, list(&["open.example"]), vec![]),
            (Way::Proxy, list(&["example"]), list(&["one.test"])),
            (Way::Block, vec![], list(&["ads.test"])),
            (Way::Proxy, vec![], vec![]),
        ];
        let config = config(&request(Some(rules)), false, &home());
        let who = config["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|server| server["address"].as_str().or(server.as_str()).unwrap())
            .collect::<Vec<_>>();
        let (one, two) = ("192.168.1.1", "192.168.1.2");
        assert_eq!(who, [one, two, one, two, "fakedns", one, two]);
        assert_eq!(
            config["dns"]["servers"][4]["domains"],
            json!(["domain:example", "full:one.test"])
        );
        assert_eq!(action(&config, "ads.test", A), ("return".to_owned(), 3));
        assert_eq!(action(&config, "sub.ads.test", A).0, "hijack");
        assert_eq!(action(&config, "a.example", 65), ("return".to_owned(), 0));
        assert_eq!(action(&config, "a.open.example", 65).0, "direct");
        assert_eq!(action(&config, "other.test", 65).0, "direct");
        // The far resolver learns nothing in this mode.
        assert!(config["outbounds"][2]["streamSettings"]["sockopt"]["dialerProxy"].is_null());
        assert_eq!(config["outbounds"][2]["settings"]["rewriteAddress"], one);
    }
    // Protects: what the tunnel itself sends past the VPN never returns into it.
    #[test]
    fn everything_sent_past_the_vpn_carries_the_mark() {
        for names in [None, Some(vec![(Way::Proxy, list(&["example"]), vec![])])] {
            let config = config(&request(names), true, &home());
            for outbound in config["outbounds"].as_array().unwrap() {
                let sockopt = &outbound["streamSettings"]["sockopt"];
                let inside = outbound["tag"] == "engine"
                    || outbound["tag"] == "closed"
                    || sockopt["dialerProxy"] == "engine";
                let marked = sockopt["mark"] == MARK;
                assert_ne!(inside, marked, "{outbound}");
            }
        }
    }
    #[test]
    fn a_computer_without_a_resolver_still_finds_its_server() {
        let config = config(&request(None), false, &BTreeSet::new());
        assert_eq!(config["dns"]["servers"][0]["address"], FAR_RESOLVER);
    }
}
