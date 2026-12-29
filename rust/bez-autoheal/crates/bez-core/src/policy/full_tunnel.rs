//! Pure rules of the full VPN on systems where sing-box carries the tunnel.
//!
//! Every program goes into the tunnel, sing-box hands it to the engine's local
//! SOCKS port. A site is chosen by its name: programs get a stand-in address,
//! so the real question is asked only at the far end of the VPN and the local
//! network never hears it. The engine itself is tied to the network card and
//! therefore stays outside the tunnel.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

/// The network card of the tunnel.
pub const CARD: &str = "bezvpn0";
/// Marks what the tunnel itself sends to the local network.
pub const MARK: u32 = 0x62_7a;
/// The resolver behind the VPN server.
pub(super) const FAR_RESOLVER: &str = "1.1.1.1";
/// Names of the home and office network. No site has them, and only the
/// network itself can answer.
pub(super) const NEAR_NAMES: [&str; 5] = ["local", "lan", "home.arpa", "internal", "localdomain"];
/// An engine that restarts is back sooner. After this the ordinary internet
/// returns, unless the person asked to keep it closed.
const PATIENCE: Duration = Duration::from_secs(20);

/// What happens to a site in the Smart DNS mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Way {
    Proxy,
    Direct,
    Block,
}
/// The way, names together with everything below them, names alone.
pub type NameRule = (Way, Vec<String>, Vec<String>);

/// The longest wish that is read at all: thousands of sites fit in.
pub const LONGEST_REQUEST: u64 = 2 * 1024 * 1024;

/// What the client asks the administrator's part to do. It holds no commands
/// and no paths to write to: whoever sends it can only move their own traffic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    pub socks_port: u16,
    /// Names and addresses of the VPN servers.
    pub servers: BTreeSet<String>,
    /// Without a working connection the internet stays closed.
    pub kill_switch: bool,
    /// Smart DNS: only these sites go into the tunnel, everything else stays as
    /// it was. The first rule that fits a name decides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub names: Option<Vec<NameRule>>,
}
impl Request {
    pub fn checked(self) -> Result<Self, String> {
        if self.socks_port < 1024 {
            return Err("недопустимый порт BezVPN".into());
        }
        if self.servers.len() > 2000 || !self.servers.iter().all(|server| is_host(server)) {
            return Err("недопустимый список серверов".into());
        }
        let rules = self.names.as_deref().unwrap_or_default();
        let known = |name: &String| is_name(name);
        if rules.len() > 4096
            || (self.names.is_some() && self.kill_switch)
            || !rules
                .iter()
                .all(|(_, below, alone)| below.iter().chain(alone).all(known))
        {
            return Err("недопустимый список сайтов".into());
        }
        Ok(self)
    }
}
fn is_host(value: &str) -> bool {
    value.parse::<IpAddr>().is_ok()
        || (value.len() <= 253
            && !value.is_empty()
            && value.split('.').all(|part| {
                (1..=63).contains(&part.len())
                    && part
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            }))
}

/// The name of a site and not its address.
pub fn is_name(value: &str) -> bool {
    is_host(value) && value.parse::<IpAddr>().is_err()
}

/// Where the engine's servers live, from its own configuration.
pub fn servers(engine: &Value) -> BTreeSet<String> {
    engine["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|outbound| {
            addresses(outbound)
                .into_iter()
                .chain(bez_domain::second_engine::address(outbound))
                .map(|address| {
                    address
                        .trim_matches(|letter| matches!(letter, '[' | ']'))
                        .trim_end_matches('.')
                        .to_ascii_lowercase()
                })
                .collect::<Vec<_>>()
        })
        .filter(|address| is_host(address) && !is_this_computer(address))
        .collect()
}
fn addresses(outbound: &Value) -> Vec<&str> {
    let settings = &outbound["settings"];
    ["vnext", "servers"]
        .iter()
        .flat_map(|list| settings[*list].as_array().into_iter().flatten())
        .chain([settings])
        .filter_map(|server| server["address"].as_str())
        .collect()
}
fn is_this_computer(address: &str) -> bool {
    address
        .parse::<IpAddr>()
        .is_ok_and(|address| address.is_loopback())
}

/// Who takes the connections of the programs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stack {
    /// The system itself: fast and loses nothing, but a firewall that refuses
    /// incoming connections refuses these too.
    System,
    /// sing-box alone. No firewall sees it, now and then an answer is lost.
    Own,
}
/// A question about a name to an address from examples. The tunnel takes it for
/// itself, so the connection stands unless a firewall is in between, and nobody
/// outside ever sees it.
pub const PROBE: &str = "192.0.2.1:53";

/// Systems differ in how a tunnel keeps its own traffic apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum System {
    Linux,
    Windows,
}

/// Stand-in addresses that programs get for a site.
const STAND_INS: &str = "198.18.0.0/15";
const STAND_INS_6: &str = "fc00::/18";
/// Addresses of the tunnel's own card.
const CARD_ADDRESS: &str = "172.19.0.1/30";
const CARD_ADDRESS_6: &str = "fdfe:dcba:9876::1/126";

/// The resolvers of this computer as they are without us. The tunnel opens again
/// when they change, so its own must never be among them.
pub fn outer_resolvers(found: impl IntoIterator<Item = IpAddr>) -> BTreeSet<IpAddr> {
    found
        .into_iter()
        .filter(|address| match address {
            IpAddr::V4(four) => !four.is_loopback() && !matches!(four.octets(), [172, 19, 0, _]),
            IpAddr::V6(six) => {
                !six.is_loopback()
                    // Link-local ones, and fec0::/10, which Windows invents.
                    && six.segments()[0] & 0xff80 != 0xfe80
                    && !matches!(six.segments(), [0xfdfe, 0xdcba, 0x9876, ..])
            }
        })
        .collect()
}
/// Which questions get a stand-in, which are refused, which go on as before.
fn chosen_names(rules: &[NameRule], empty: &Value) -> Vec<Value> {
    rules
        .iter()
        .filter(|(_, below, alone)| !below.is_empty() || !alone.is_empty())
        .flat_map(|(way, below, alone)| {
            let with = |action: Value| {
                let mut rule = action;
                if !below.is_empty() {
                    rule["domain_suffix"] = json!(below);
                }
                if !alone.is_empty() {
                    rule["domain"] = json!(alone);
                }
                rule
            };
            match way {
                Way::Proxy => vec![with(empty.clone()), with(stand_in())],
                Way::Direct => vec![with(json!({"action":"route","server":"near"}))],
                Way::Block => vec![with(json!({"action":"predefined","rcode":"NXDOMAIN"}))],
            }
        })
        .collect()
}
/// Programs forget a stand-in as soon as the VPN is off.
fn stand_in() -> Value {
    json!({"query_type":["A","AAAA"],"action":"route","server":"stand-ins","rewrite_ttl":1})
}

/// The configuration of sing-box. `ipv6` is whether this computer has it.
/// `resolvers` matter to Smart DNS alone: questions to them go into the tunnel.
pub fn tunnel(
    request: &Request,
    ipv6: bool,
    stack: Stack,
    system: System,
    resolvers: &BTreeSet<IpAddr>,
) -> Value {
    let (addresses, names): (Vec<_>, Vec<_>) = request
        .servers
        .iter()
        .partition(|server| server.parse::<IpAddr>().is_ok());
    let outside = addresses
        .iter()
        .filter_map(|server| server.parse::<IpAddr>().ok())
        .filter(|address| ipv6 || address.is_ipv4())
        .map(|address| format!("{address}/{}", if address.is_ipv4() { 32 } else { 128 }))
        .collect::<Vec<_>>();
    let near = json!({"domain":names,"domain_suffix":NEAR_NAMES,"action":"route","server":"near"});
    let empty =
        |kinds: &[&str]| json!({"query_type":kinds,"action":"predefined","rcode":"NOERROR"});
    // Browsers take addresses of a site from HTTPS records as well.
    let without_address = if ipv6 {
        empty(&["HTTPS", "SVCB"])
    } else {
        empty(&["HTTPS", "SVCB", "AAAA"])
    };
    let mut card = json!([CARD_ADDRESS]);
    let mut stand_ins = json!({"type":"fakeip","tag":"stand-ins","inet4_range":STAND_INS});
    if ipv6 {
        card = json!([CARD_ADDRESS, CARD_ADDRESS_6]);
        stand_ins["inet6_range"] = json!(STAND_INS_6);
    }
    let mut config = json!({
        "log":{"level":"error"},
        "dns":{
            "servers":[
                stand_ins,
                {"type":"tcp","tag":"far","server":FAR_RESOLVER,"detour":"engine"},
                {"type":"local","tag":"near"},
            ],
            "rules":[near, without_address, stand_in()],
            "final":"far",
        },
        "inbounds":[{
            "type":"tun","tag":"programs","interface_name":CARD,"address":card,"mtu":1500,
            "auto_route":true,
            // Windows asks every network card for a name unless this forbids it.
            "strict_route":ipv6 || system == System::Windows,"route_exclude_address":outside,
            "stack":match stack { Stack::System => "mixed", Stack::Own => "gvisor" },
        }],
        "outbounds":[
            {"type":"socks","tag":"engine","server":"127.0.0.1","server_port":request.socks_port},
            {"type":"direct","tag":"direct"},
        ],
        "route":{
            "rules":[
                // sing-box now and then loses a question that comes while it still
                // opens the conversation, and the program waits for five seconds.
                // Reading the question first closes that gap.
                {"network":"udp","port":53,"action":"sniff","sniffer":["dns"]},
                {"port":53,"action":"hijack-dns"},
                {"process_name":["xray","xray.exe"],"action":"route","outbound":"direct"},
                {"ip_is_private":true,"action":"route","outbound":"direct"},
            ],
            "final":"engine","auto_detect_interface":true,"default_domain_resolver":"near",
        },
    });
    if let Some(rules) = &request.names {
        let near = config["dns"]["rules"][0].clone();
        let rest = chosen_names(rules, &config["dns"]["rules"][1]);
        config["dns"]["rules"] = [vec![near], rest].concat().into();
        config["dns"]["final"] = json!("near");
        // Everything else keeps its own way: only stand-ins, the probe and the
        // resolvers lead into the tunnel.
        let whole =
            |address: &IpAddr| format!("{address}/{}", if address.is_ipv4() { 32 } else { 128 });
        let near = resolvers
            .iter()
            .filter(|address| ipv6 || address.is_ipv4())
            .map(whole)
            .collect::<Vec<_>>();
        let probe = PROBE
            .split(':')
            .next()
            .map(|address| format!("{address}/32"));
        config["inbounds"][0]["route_address"] = [STAND_INS.to_owned()]
            .into_iter()
            .chain(ipv6.then(|| STAND_INS_6.to_owned()))
            .chain(probe)
            .chain(near.iter().cloned())
            .collect();
        config["inbounds"][0]["strict_route"] = json!(system == System::Windows);
        if !near.is_empty() {
            // A browser that asks its resolver over HTTPS falls back to the
            // ordinary question, which we answer.
            let route = config["route"]["rules"].as_array_mut();
            if let Some(route) = route {
                route.insert(
                    2,
                    json!({"ip_cidr":near,"port":[443,853],"action":"reject"}),
                );
                route.push(json!({"ip_cidr":near,"action":"route","outbound":"direct"}));
            }
        }
    }
    if system == System::Linux {
        config["route"]["default_mark"] = json!(MARK);
    }
    config
}

/// The engine's configuration while the tunnel is on: it reaches its servers
/// and the sites without a VPN through the network card, past every tunnel, and
/// asks for names at the far end.
pub fn engine(source: &Value, card: &str) -> Result<Value, String> {
    if card.is_empty() || card.len() > 256 || card.contains(char::is_control) {
        return Err("неизвестна сетевая карта с интернетом".into());
    }
    let mut config = source.clone();
    let outbounds = config["outbounds"]
        .as_array_mut()
        .ok_or("в настройках ядра нет серверов")?;
    for outbound in outbounds {
        let protocol = outbound["protocol"].as_str().unwrap_or_default();
        if matches!(protocol, "blackhole" | "dns" | "loopback") {
            continue;
        }
        if protocol == "freedom" {
            outbound["settings"]["domainStrategy"] = json!("UseIPv4");
        }
        // A program on this computer is not behind the network card.
        if addresses(outbound).into_iter().any(is_this_computer) {
            continue;
        }
        let stream = &mut outbound["streamSettings"];
        if stream["sockopt"]["dialerProxy"].is_null() {
            stream["sockopt"]["interface"] = json!(card);
        }
    }
    config["dns"] = json!({"servers":[format!("tcp://{FAR_RESOLVER}")],"queryStrategy":"UseIPv4"});
    Ok(config)
}

/// The rules of nftables that keep every question about a name off the network
/// card, also of a program that is tied to the card.
pub fn names_guard(request: &Request) -> String {
    let addresses = |four: bool| {
        request
            .servers
            .iter()
            .filter_map(|server| server.parse::<IpAddr>().ok())
            .filter(|address| address.is_ipv4() == four)
            .map(|address| address.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let servers = [("ip", addresses(true)), ("ip6", addresses(false))]
        .into_iter()
        .filter(|(_, list)| !list.is_empty())
        .map(|(family, list)| format!("    {family} daddr {{ {list} }} accept\n"))
        .collect::<Vec<_>>()
        .concat();
    format!(
        "table inet bezvpn\ndelete table inet bezvpn\ntable inet bezvpn {{\n  chain names {{\n    \
         type filter hook output priority 0; policy accept;\n    \
         oifname {{ \"lo\", \"{CARD}\" }} accept\n    meta mark {MARK} accept\n{servers}    \
         udp dport {{ 53, 853 }} reject\n    tcp dport {{ 53, 853 }} reject\n  }}\n}}\n"
    )
}
pub const NO_GUARD: &str = "table inet bezvpn\ndelete table inet bezvpn\n";

/// Places of the kill switch among the routing rules, right after the tunnel's.
pub const CLOSED: std::ops::RangeInclusive<u32> = 9100..=9104;
/// Arguments of `ip` that close every way out but the tunnel, the network card
/// for what is tied to it (the engine, DHCP) and the local network. They stay
/// when the tunnel dies, so nothing opens silently.
pub fn kill_switch(cards: &BTreeSet<String>, ipv6: bool) -> Vec<Vec<String>> {
    let rule = |family: &str, words: &str| {
        [family, "rule", "add"]
            .into_iter()
            .chain(words.split_whitespace())
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let family = |family: &str, closed: &[&str]| {
        cards
            .iter()
            .map(|card| rule(family, &format!("pref 9100 oif {card} lookup main")))
            .chain([rule(
                family,
                "pref 9101 lookup main suppress_prefixlength 0",
            )])
            .chain(
                closed
                    .iter()
                    .map(|who| rule(family, &format!("{who} unreachable"))),
            )
            .collect::<Vec<_>>()
    };
    // For IPv4 the kernel also looks here for the way back to whoever sent a
    // packet, as root and with our own address. A closed door there would drop
    // the answers of the VPN server.
    let four = family(
        "-4",
        &[
            "pref 9102 from 0.0.0.0/32 iif lo",
            "pref 9103 iif lo uidrange 1-4294967294",
            "pref 9104 not iif lo",
        ],
    );
    let six = if ipv6 {
        family("-6", &["pref 9102"])
    } else {
        Vec::new()
    };
    [four, six].concat()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    Hold,
    Open,
    Close,
}
/// Opens the tunnel once the engine answers and gives the ordinary internet
/// back when it stays silent. `silent` is how long nobody has answered.
pub fn act(open: bool, silent: Option<Duration>, kill_switch: bool) -> Act {
    match (open, silent) {
        (false, None) => Act::Open,
        (false, Some(_)) if kill_switch => Act::Open,
        (true, Some(silent)) if silent >= PATIENCE && !kill_switch => Act::Close,
        _ => Act::Hold,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Request {
        Request {
            socks_port: 10808,
            servers: ["203.0.113.5", "2001:db8::5", "vpn.example"]
                .map(str::to_owned)
                .into(),
            kill_switch: false,
            names: None,
        }
    }

    // Protects: names of sites leave the computer only through the VPN.
    #[test]
    fn only_the_server_and_home_names_are_asked_nearby() {
        let config = tunnel(
            &request(),
            true,
            Stack::System,
            System::Linux,
            &BTreeSet::new(),
        );
        let rules = config["dns"]["rules"].as_array().unwrap();
        let near = rules
            .iter()
            .filter(|rule| rule["server"] == "near")
            .collect::<Vec<_>>();
        assert_eq!(near.len(), 1);
        assert_eq!(near[0]["domain"], json!(["vpn.example"]));
        assert_eq!(config["dns"]["final"], "far");
        assert_eq!(config["dns"]["servers"][1]["detour"], "engine");
        let first = |rule: usize| config["route"]["rules"][rule]["action"].clone();
        assert_eq!([first(0), first(1)], ["sniff", "hijack-dns"]);
        assert_eq!(config["route"]["final"], "engine");
        assert_eq!(
            config["inbounds"][0]["route_exclude_address"],
            json!(["2001:db8::5/128", "203.0.113.5/32"])
        );
    }
    #[test]
    fn without_ipv6_nothing_mentions_it() {
        let config = tunnel(
            &request(),
            false,
            Stack::Own,
            System::Linux,
            &BTreeSet::new(),
        );
        assert_eq!(config["inbounds"][0]["address"], json!(["172.19.0.1/30"]));
        assert_eq!(config["inbounds"][0]["strict_route"], false);
        assert_eq!(config["inbounds"][0]["stack"], "gvisor");
        assert!(config["dns"]["servers"][0]["inet6_range"].is_null());
        assert!(!config["inbounds"][0]["route_exclude_address"]
            .to_string()
            .contains("2001"));
    }
    // Protects: Windows knows no marks and must not ask the other cards.
    #[test]
    fn windows_forbids_every_other_way_to_a_name() {
        let config = tunnel(
            &request(),
            false,
            Stack::System,
            System::Windows,
            &BTreeSet::new(),
        );
        assert_eq!(config["inbounds"][0]["strict_route"], true);
        assert!(config["route"]["default_mark"].is_null());
        let card = engine(
            &json!({"outbounds":[{"protocol":"freedom"}]}),
            "Беспроводная сеть 2",
        );
        assert_eq!(
            card.unwrap()["outbounds"][0]["streamSettings"]["sockopt"]["interface"],
            "Беспроводная сеть 2"
        );
    }
    // Protects: the engine's own traffic never returns into the tunnel.
    #[test]
    fn the_engine_leaves_through_the_card() {
        let source = json!({"outbounds":[
        {"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"VPN.example."}]},
         "streamSettings":{"network":"tcp","sockopt":{"tcpFastOpen":true}}},
        {"tag":"h","protocol":"hysteria","settings":{"address":"203.0.113.7","port":443}},
        {"tag":"direct","protocol":"freedom"},
        {"tag":"block","protocol":"blackhole"},
        {"tag":"chained","protocol":"trojan","settings":{"servers":[{"address":"2001:db8::5"}]},
         "streamSettings":{"sockopt":{"dialerProxy":"a"}}},
        bez_domain::second_engine::door(
            "tuic", "0123456789abcdef", json!({"tag":"tuic","server":"tu.example"})
        )]});
        let config = engine(&source, "wlan0").unwrap();
        let sockopt = |index: usize| &config["outbounds"][index]["streamSettings"]["sockopt"];
        assert_eq!(sockopt(0), &json!({"tcpFastOpen":true,"interface":"wlan0"}));
        assert_eq!(sockopt(1)["interface"], "wlan0");
        assert_eq!(sockopt(2)["interface"], "wlan0");
        assert_eq!(
            config["outbounds"][2]["settings"]["domainStrategy"],
            "UseIPv4"
        );
        assert_eq!(config["outbounds"][3], source["outbounds"][3]);
        assert!(sockopt(4)["interface"].is_null());
        // sing-box listens on this computer and goes through the card itself.
        assert!(sockopt(5)["interface"].is_null());
        assert_eq!(config["dns"]["servers"], json!(["tcp://1.1.1.1"]));
        assert!(engine(&source, "").is_err());
        assert_eq!(
            servers(&source).into_iter().collect::<Vec<_>>(),
            ["2001:db8::5", "203.0.113.7", "tu.example", "vpn.example"]
        );
    }
    // Protects: the administrator's part takes nothing but servers and a port.
    #[test]
    fn a_request_with_anything_else_is_refused() {
        assert!(request().checked().is_ok());
        for server in ["a\" } accept #", "", "a..b", "a b", "/etc/passwd"] {
            let mut bad = request();
            bad.servers.insert(server.into());
            assert!(bad.checked().is_err(), "{server}");
        }
        let mut bad = request();
        bad.socks_port = 80;
        assert!(bad.checked().is_err());
        assert!(serde_json::from_value::<Request>(
            json!({"socksPort":10808,"servers":[],"killSwitch":false,"command":"sh"})
        )
        .is_err());
    }
    #[test]
    fn the_guard_lets_only_the_tunnel_ask() {
        let rules = names_guard(&request());
        assert!(rules.contains("ip daddr { 203.0.113.5 } accept"));
        assert!(rules.contains("ip6 daddr { 2001:db8::5 } accept"));
        assert!(!rules.contains("vpn.example"));
        let position = |text: &str| rules.find(text).unwrap();
        assert!(position("meta mark") < position("udp dport { 53, 853 } reject"));
    }
    #[test]
    fn the_kill_switch_ends_with_a_closed_door_for_both_families() {
        let rules = kill_switch(&["wlan0".to_owned()].into(), true);
        assert_eq!(rules.len(), 8);
        assert_eq!(
            rules[0].join(" "),
            "-4 rule add pref 9100 oif wlan0 lookup main"
        );
        assert_eq!(rules[7].join(" "), "-6 rule add pref 9102 unreachable");
        assert_eq!(kill_switch(&BTreeSet::new(), false).len(), 4);
    }
    // Protects: a dead engine does not take the internet away for good, and the
    // kill switch does not open it silently.
    #[test]
    fn the_internet_returns_when_the_engine_stays_silent() {
        let second = Duration::from_secs(1);
        assert_eq!(act(false, None, false), Act::Open);
        assert_eq!(act(false, Some(second), false), Act::Hold);
        assert_eq!(act(true, Some(second), false), Act::Hold);
        assert_eq!(act(true, Some(PATIENCE), false), Act::Close);
        assert_eq!(act(true, Some(PATIENCE), true), Act::Hold);
        assert_eq!(act(false, Some(PATIENCE), true), Act::Open);
        assert_eq!(act(true, None, false), Act::Hold);
    }

    fn smart(names: Vec<NameRule>) -> Request {
        Request {
            names: Some(names),
            ..request()
        }
    }
    // Protects: with Smart DNS a site off the list keeps its own way.
    #[test]
    fn only_chosen_sites_go_into_the_tunnel() {
        let names = |list: &[&str]| {
            list.iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>()
        };
        let request = smart(vec![
            (Way::Direct, names(&["open.example"]), vec![]),
            (Way::Proxy, names(&["example"]), names(&["one.test"])),
            (Way::Block, vec![], names(&["ads.test"])),
        ])
        .checked()
        .unwrap();
        let home = "192.168.1.1".parse::<IpAddr>().unwrap();
        let config = tunnel(
            &request,
            false,
            Stack::System,
            System::Linux,
            &[home].into(),
        );
        assert_eq!(
            config["inbounds"][0]["route_address"],
            json!(["198.18.0.0/15", "192.0.2.1/32", "192.168.1.1/32"])
        );
        assert_eq!(config["dns"]["final"], "near");
        let actions = config["dns"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .skip(1)
            .map(|rule| rule["server"].as_str().or(rule["rcode"].as_str()).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(actions, ["near", "NOERROR", "stand-ins", "NXDOMAIN"]);
        assert_eq!(config["dns"]["rules"][3]["domain"], json!(["one.test"]));
        // The resolver itself stays reachable, but not past our answers.
        let route = config["route"]["rules"].as_array().unwrap();
        assert_eq!(route[2]["action"], "reject");
        assert_eq!(route.last().unwrap()["outbound"], "direct");
    }
    #[test]
    fn a_list_of_sites_holds_only_names() {
        for name in ["10.0.0.1", "a b", "x\"y", ""] {
            let rule = (Way::Proxy, vec![name.to_owned()], vec![]);
            assert!(smart(vec![rule]).checked().is_err(), "{name}");
        }
        let closed = Request {
            kill_switch: true,
            ..smart(vec![])
        };
        assert!(closed.checked().is_err());
    }
    #[test]
    fn our_own_resolver_is_not_an_outer_one() {
        // systemd-resolved lists both addresses of the card: the one after ours.
        let ours = [CARD_ADDRESS, CARD_ADDRESS_6]
            .map(|card| card.split_once("1/").unwrap().0.to_owned() + "2");
        let others = ["127.0.0.53", "192.168.1.1", "::1", "fe80::1", "fec0::1"].map(String::from);
        let found = ours.iter().chain(&others);
        let outer = outer_resolvers(found.map(|address| address.parse().unwrap()));
        assert_eq!(outer, ["192.168.1.1".parse().unwrap()].into());
    }
}
