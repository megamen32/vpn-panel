//! How packets of programs get into the network card of the tunnel on Linux.
//!
//! Pure: a wish of the client goes in, lines for `ip -batch` come out. The card
//! itself is made by Xray, which leaves addresses and routes to others. All
//! rules live between two numbers and all routes in two tables of their own, so
//! taking them away needs no memory of what was put there.
use super::full_tunnel::{Request, CARD, MARK, PROBE};
use super::tunnel_xray::{STAND_INS, STAND_INS_6};
use std::collections::BTreeSet;
use std::net::IpAddr;

/// The rules of the tunnel, before those of the kill switch.
pub const RULES: std::ops::RangeInclusive<u32> = 9000..=9009;
/// Routes for connections, and for questions about names alone.
pub const TABLE: u32 = 25210;
const NAMES_TABLE: u32 = 25211;
/// The addresses of the card and of the resolver that seems to be behind it.
const CARD_ADDRESS: &str = "172.19.0.1/30";
const CARD_ADDRESS_6: &str = "fdfe:dcba:9876::1/126";
/// Connections come from an address of their own. Xray knows a conversation
/// over UDP by the address and the port it comes from, and keeps it for five
/// minutes: a question about a name from a port that a call or a game had used
/// before would go to the far end of that call and never be answered.
const TALKER: &str = "172.19.0.5";
const TALKER_6: &str = "fdfe:dcba:9876::5";
pub const CARD_RESOLVER: &str = "172.19.0.2";

/// `-4` or `-6`: `ip` keeps the two apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Four,
    Six,
}
impl Family {
    pub fn flag(self) -> &'static str {
        match self {
            Self::Four => "-4",
            Self::Six => "-6",
        }
    }
    fn has(self, address: &IpAddr) -> bool {
        address.is_ipv4() == (self == Self::Four)
    }
    fn talker(self) -> &'static str {
        match self {
            Self::Four => TALKER,
            Self::Six => TALKER_6,
        }
    }
}
pub fn families(ipv6: bool) -> impl Iterator<Item = Family> {
    [Family::Four]
        .into_iter()
        .chain(ipv6.then_some(Family::Six))
}

/// Everything goes in but the home network, the servers and what is tied to a
/// card or to an address: the engine, DHCP, answers to those who came to us.
fn everything(request: &Request, family: Family) -> Vec<String> {
    let outside = request
        .servers
        .iter()
        .filter_map(|server| server.parse::<IpAddr>().ok())
        .filter(|address| family.has(address))
        .flat_map(|address| {
            [TABLE, NAMES_TABLE].map(|table| format!("route replace throw {address} table {table}"))
        });
    let talker = family.talker();
    [
        format!("route replace default dev {CARD} src {talker} table {TABLE}"),
        format!("route replace default dev {CARD} table {NAMES_TABLE}"),
    ]
    .into_iter()
    .chain(outside)
    .chain([
        // A question to the home network goes into the tunnel as well.
        "rule add pref 9001 not dport 53 lookup main suppress_prefixlength 0".to_owned(),
        format!("rule add pref 9002 iif {CARD} lookup main"),
        format!("rule add pref 9003 not iif lo lookup {TABLE}"),
    ])
    .chain(from_nobody(family))
    .collect()
}
/// What has no address yet goes in, and so does what has got one of ours.
/// IPv6 passes over a rule with `from` while there is no address, `from ::` as
/// well, so there everything with a foreign address is led past the last rules.
fn from_nobody(family: Family) -> Vec<String> {
    match family {
        Family::Four => vec![
            format!("rule add pref 9004 from 0.0.0.0/32 iif lo dport 53 lookup {NAMES_TABLE}"),
            format!("rule add pref 9005 from 0.0.0.0/32 iif lo lookup {TABLE}"),
            format!("rule add pref 9006 from 172.19.0.0/29 iif lo lookup {TABLE}"),
        ],
        Family::Six => vec![
            "rule add pref 9009 nop".to_owned(),
            format!("rule add pref 9004 from fdfe:dcba:9876::/125 iif lo lookup {TABLE}"),
            "rule add pref 9005 from ::/1 goto 9009".to_owned(),
            "rule add pref 9005 from 8000::/1 goto 9009".to_owned(),
            format!("rule add pref 9006 iif lo dport 53 lookup {NAMES_TABLE}"),
            format!("rule add pref 9007 iif lo lookup {TABLE}"),
        ],
    }
}
/// Only stand-ins and questions to the resolvers of this computer go in.
fn chosen(resolvers: &BTreeSet<IpAddr>, family: Family) -> Vec<String> {
    let stand_ins = match family {
        Family::Four => STAND_INS,
        Family::Six => STAND_INS_6,
    };
    let probe = (family == Family::Four)
        .then(|| PROBE.split(':').next())
        .flatten();
    let talker = family.talker();
    let routes = [stand_ins]
        .into_iter()
        .chain(probe)
        .map(|to| format!("route replace {to} dev {CARD} src {talker} table {TABLE}"));
    let of_resolvers = resolvers
        .iter()
        .filter(|address| family.has(address))
        .flat_map(|address| {
            // A browser that asks its resolver over HTTPS or TLS falls back to
            // the ordinary question, which we answer.
            let shut = [443, 853]
                .map(|port| format!("rule add pref 9001 to {address} dport {port} prohibit"));
            let ask = format!("rule add pref 9002 to {address} dport 53 lookup {NAMES_TABLE}");
            shut.into_iter().chain([ask]).collect::<Vec<_>>()
        });
    routes
        .chain([format!(
            "route replace default dev {CARD} table {NAMES_TABLE}"
        )])
        .chain(of_resolvers)
        .chain([format!("rule add pref 9003 lookup {TABLE}")])
        .collect()
}

/// Brings the card up and leads packets into it.
pub fn lead_in(request: &Request, resolvers: &BTreeSet<IpAddr>, family: Family) -> Vec<String> {
    let addresses = match family {
        Family::Four => [CARD_ADDRESS.to_owned(), format!("{TALKER}/32")],
        // Nobody else can have them, so nobody has to be asked.
        Family::Six => [
            format!("{CARD_ADDRESS_6} nodad"),
            format!("{TALKER_6}/128 nodad"),
        ],
    }
    .map(|address| format!("address replace {address} dev {CARD}"));
    let ways = if request.names.is_some() {
        chosen(resolvers, family)
    } else {
        everything(request, family)
    };
    [format!("link set {CARD} up")]
        .into_iter()
        .chain(addresses)
        // What the tunnel itself sends past the VPN.
        .chain([format!("rule add pref 9000 fwmark {MARK} lookup main")])
        .chain(ways)
        .collect()
}
/// Tables that are left without the card still hold its exceptions.
pub fn forget_routes() -> [String; 2] {
    [TABLE, NAMES_TABLE].map(|table| format!("route flush table {table}"))
}

#[cfg(test)]
mod tests {
    use super::super::full_tunnel::{Way, CLOSED};
    use super::*;

    fn request(smart: bool) -> Request {
        Request {
            socks_port: 10808,
            servers: ["203.0.113.5", "2001:db8::5", "vpn.example"]
                .map(str::to_owned)
                .into(),
            kill_switch: false,
            names: smart.then(|| vec![(Way::Proxy, vec!["example".to_owned()], vec![])]),
        }
    }
    fn home() -> BTreeSet<IpAddr> {
        ["192.168.1.1".parse().unwrap(), "fd50::1".parse().unwrap()].into()
    }
    fn every_line() -> Vec<String> {
        [false, true]
            .into_iter()
            .flat_map(|smart| {
                families(true).flat_map(move |family| lead_in(&request(smart), &home(), family))
            })
            .collect()
    }

    // Protects: switching off removes every rule, and none of the kill switch.
    #[test]
    fn every_rule_has_a_number_that_is_taken_away() {
        let numbers = every_line()
            .iter()
            .filter_map(|line| {
                line.strip_prefix("rule add pref ")?
                    .split(' ')
                    .next()?
                    .parse()
                    .ok()
            })
            .collect::<Vec<u32>>();
        assert!(numbers.len() > 20);
        assert!(numbers.iter().all(|number| RULES.contains(number)));
        assert!(RULES.end() < CLOSED.start());
    }
    #[test]
    fn every_route_is_in_a_table_that_is_emptied() {
        let tables = forget_routes().map(|line| line.rsplit(' ').next().unwrap().to_owned());
        for line in every_line().iter().filter(|line| line.starts_with("route")) {
            let table = line.rsplit(' ').next().unwrap();
            assert!(tables.iter().any(|known| known == table), "{line}");
        }
    }
    // Protects: the way to the server does not lead through the server.
    #[test]
    fn servers_stay_outside_of_the_full_tunnel() {
        let four = lead_in(&request(false), &home(), Family::Four);
        assert!(four.contains(&"route replace throw 203.0.113.5 table 25210".to_owned()));
        assert!(!four.iter().any(|line| line.contains("2001:db8")));
        let six = lead_in(&request(false), &home(), Family::Six);
        assert!(six.contains(&"route replace throw 2001:db8::5 table 25210".to_owned()));
    }
    // Protects: a question about a name never meets a call from the same port.
    #[test]
    fn connections_do_not_share_an_address_with_questions() {
        for line in every_line()
            .iter()
            .filter(|line| line.contains("dev bezvpn0"))
        {
            if line.starts_with("route") {
                assert_eq!(line.contains(" src "), line.ends_with("25210"), "{line}");
            }
        }
    }
    // Protects: IPv6 does not go past the VPN. The kernel never takes a packet
    // without an address for one `from ::`.
    #[test]
    fn six_never_waits_for_an_empty_address() {
        let six = lead_in(&request(false), &home(), Family::Six);
        assert!(!six.iter().any(|line| line.contains("from ::/128")));
        assert!(six.contains(&"rule add pref 9007 iif lo lookup 25210".to_owned()));
    }
    // Protects: the page of the home router opens with Smart DNS.
    #[test]
    fn smart_dns_takes_only_questions_of_a_resolver() {
        let lines = lead_in(&request(true), &home(), Family::Four);
        let about = lines
            .iter()
            .filter(|line| line.contains("192.168.1.1"))
            .collect::<Vec<_>>();
        assert_eq!(about.len(), 3);
        assert!(about.iter().all(|line| line.contains(" dport ")));
        assert!(!lines
            .iter()
            .any(|line| line.contains("default") && line.ends_with("25210")));
    }
}
