//! The network card of the tunnel on Windows, which Xray sets up by itself:
//! its addresses, its name server and what leads into it.
//!
//! Pure. On Linux the administrator's part does this, see `tunnel_routes`.
use super::full_tunnel::{Request, CARD, PROBE};
use super::tunnel_xray::{STAND_INS, STAND_INS_6};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::IpAddr;

/// Programs talk to sites from these addresses.
const TALKER: &str = "172.19.0.5/30";
const TALKER_6: &str = "fdfe:dcba:9876::5/126";
/// And ask for names from this one. Xray knows a conversation only by the
/// address and the port it comes from, so a question from the port of a call
/// that has just ended would get no answer. Windows itself keeps the two apart:
/// it speaks to a link-local address from a link-local one, and to every other
/// address never from it (RFC 6724, rule 2).
const ASKER: &str = "169.254.19.1/30";
const NAME_SERVER: &str = "169.254.19.2";

fn whole(address: &IpAddr) -> String {
    format!("{address}/{}", if address.is_ipv4() { 32 } else { 128 })
}
/// The whole internet, or with Smart DNS only stand-ins, the probe and the
/// resolvers of this computer.
fn led_in(request: &Request, ipv6: bool, resolvers: &BTreeSet<IpAddr>) -> Vec<String> {
    let six = |route: &str| ipv6.then(|| route.to_owned());
    if request.names.is_none() {
        return ["0.0.0.0/0".to_owned()]
            .into_iter()
            .chain(six("::/0"))
            .collect();
    }
    let probe = PROBE
        .split(':')
        .next()
        .map(|address| format!("{address}/32"));
    let near = resolvers.iter().filter(|address| ipv6 || address.is_ipv4());
    [STAND_INS.to_owned()]
        .into_iter()
        .chain(six(STAND_INS_6))
        .chain(probe)
        .chain(near.map(whole))
        .collect()
}

/// `way` is the card with the internet: what Xray sends past the VPN leaves
/// through it.
pub fn settings(
    request: &Request,
    ipv6: bool,
    resolvers: &BTreeSet<IpAddr>,
    way: Option<&str>,
) -> Value {
    let addresses = [ASKER, TALKER]
        .into_iter()
        .chain(ipv6.then_some(TALKER_6))
        .collect::<Vec<_>>();
    json!({
        "name":CARD,"MTU":1500,"gateway":addresses,"dns":[NAME_SERVER],
        "autoSystemRoutingTable":led_in(request, ipv6, resolvers),
        "autoOutboundsInterface":way.unwrap_or("auto"),
        // Windows asks every network card for a name unless this forbids it.
        "autoSystemWfpBlockLeak":["dns"],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::full_tunnel::Way;

    fn routes(names: bool, ipv6: bool) -> Value {
        let request = Request {
            socks_port: 10808,
            servers: BTreeSet::new(),
            kill_switch: false,
            names: names.then(|| vec![(Way::Proxy, vec!["example".into()], vec![])]),
        };
        let resolvers = ["192.168.1.1", "2001:db8::1"].map(|address| address.parse().unwrap());
        settings(&request, ipv6, &resolvers.into(), Some("Wi-Fi"))["autoSystemRoutingTable"].clone()
    }

    // Protects: the full VPN takes everything, Smart DNS only what it needs,
    // and nothing speaks of IPv6 to a computer without it.
    #[test]
    fn only_what_is_asked_for_leads_into_the_card() {
        assert_eq!(routes(false, false), json!(["0.0.0.0/0"]));
        assert_eq!(routes(false, true), json!(["0.0.0.0/0", "::/0"]));
        assert_eq!(
            routes(true, false),
            json!([STAND_INS, "192.0.2.1/32", "192.168.1.1/32"])
        );
        assert_eq!(
            routes(true, true),
            json!([
                STAND_INS,
                STAND_INS_6,
                "192.0.2.1/32",
                "192.168.1.1/32",
                "2001:db8::1/128"
            ])
        );
    }
}
