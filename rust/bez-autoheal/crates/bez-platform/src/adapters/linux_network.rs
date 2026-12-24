//! Names the network this computer is on, from what the kernel publishes in
//! `/proc` and `/sys`. Nothing is started and nothing is changed.
use crate::model::network::{network_identity, AccessNetworkKind, NetworkIdentityInput};
use crate::runtime_update::hash_bytes;
use serde_json::{json, Value};
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefaultRoute {
    pub interface: String,
    pub gateway: Option<Ipv4Addr>,
    pub metric: u32,
}

/// Addresses in `/proc/net/route` are the bytes in memory order.
fn address(field: &str) -> Option<Ipv4Addr> {
    u32::from_str_radix(field, 16)
        .ok()
        .map(|value| Ipv4Addr::from(value.to_ne_bytes()))
}

/// Default routes that are up, the preferred one first.
pub fn default_routes(table: &str) -> Vec<DefaultRoute> {
    const UP: u32 = 1;
    let mut routes = table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            let everything = *fields.get(1)? == "00000000" && *fields.get(7)? == "00000000";
            let flags = u32::from_str_radix(fields.get(3)?, 16).ok()?;
            (everything && flags & UP != 0).then_some(())?;
            Some(DefaultRoute {
                interface: (*fields.first()?).to_owned(),
                gateway: address(fields.get(2)?).filter(|value| !value.is_unspecified()),
                metric: fields.get(6)?.parse().ok()?,
            })
        })
        .collect::<Vec<_>>();
    routes.sort_by_key(|route| route.metric);
    routes
}

/// The address of the router on the wire: it tells two networks with the same
/// home addresses apart.
pub fn gateway_mac(table: &str, gateway: Ipv4Addr, interface: &str) -> Option<String> {
    let gateway = gateway.to_string();
    table.lines().skip(1).find_map(|line| {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        let known = u32::from_str_radix(fields.get(2)?.trim_start_matches("0x"), 16).ok()? & 2 != 0;
        (known && *fields.first()? == gateway && *fields.get(5)? == interface)
            .then(|| (*fields.get(3)?).to_owned().into())
            .flatten()
            .filter(|mac: &String| mac != "00:00:00:00:00:00")
    })
}

/// What is known about the card a route goes through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Card {
    pub kind: AccessNetworkKind,
    pub physical: bool,
}
fn card(folder: &Path) -> Card {
    let physical = folder.join("device").exists();
    let usb = fs::canonicalize(folder.join("device"))
        .is_ok_and(|path| path.to_string_lossy().contains("/usb"));
    let kind = if folder.join("wireless").exists() || folder.join("phy80211").exists() {
        AccessNetworkKind::Wifi
    } else if usb {
        AccessNetworkKind::Usb
    } else if physical {
        AccessNetworkKind::Ethernet
    } else {
        AccessNetworkKind::Other
    };
    Card { kind, physical }
}

fn unknown() -> Value {
    json!({"key":"unknown","kind":"unknown","label":"Сеть не определена","evidence":"unknown","path":"unknown"})
}

/// The access network under any tunnel: another VPN changes the path to it,
/// not the network itself.
pub fn identify(
    routes: &[DefaultRoute],
    neighbours: &str,
    card: impl Fn(&str) -> Card,
) -> Option<Value> {
    let first = routes.first()?;
    let route = routes
        .iter()
        .find(|route| card(&route.interface).physical)
        .unwrap_or(first);
    let gateway = route.gateway.map(|value| value.to_string());
    let mac = route
        .gateway
        .and_then(|value| gateway_mac(neighbours, value, &route.interface));
    let identity = network_identity(&NetworkIdentityInput {
        kind: card(&route.interface).kind,
        service_id: route.interface.clone(),
        interface: route.interface.clone(),
        gateway: gateway.clone().unwrap_or_default(),
        gateway_mac: mac.clone().unwrap_or_default(),
        ssid: String::new(),
    })
    .ok()?;
    let mut network = serde_json::to_value(identity).ok()?;
    if mac.is_none() {
        // A modem or a rented server has no router with an address of its own.
        let place = json!([route.interface, gateway]).to_string();
        network["key"] = json!(format!("linux:{}", &hash_bytes(place.as_bytes())[..24]));
        network["evidence"] = json!("interface");
    }
    if first != route {
        let path = json!([network["path"], first.interface, first.gateway]).to_string();
        network["path"] = json!(&hash_bytes(path.as_bytes())[..24]);
    }
    network["interface"] = json!(route.interface);
    network["observedRouteInterface"] = json!(first.interface);
    Some(network)
}

pub fn observe() -> Value {
    let read = |path: &str| fs::read_to_string(path).unwrap_or_default();
    identify(
        &default_routes(&read("/proc/net/route")),
        &read("/proc/net/arp"),
        |interface| card(&Path::new("/sys/class/net").join(interface)),
    )
    .unwrap_or_else(unknown)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTES: &str =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
        wlan0\t00000000\tFE01A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
        wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n\
        eth0\t00000000\t0100000A\t0002\t0\t0\t50\t00000000\t0\t0\t0\n\
        tun0\t00000000\t00000000\t0001\t0\t0\t50\t00000000\t0\t0\t0\n";
    const NEIGHBOURS: &str =
        "IP address       HW type     Flags       HW address            Mask     Device\n\
        192.168.1.254    0x1         0x2         aa:bb:cc:dd:ee:01     *        wlan0\n\
        192.168.1.7      0x1         0x0         00:00:00:00:00:00     *        wlan0\n";

    fn cards(interface: &str) -> Card {
        Card {
            kind: if interface == "wlan0" {
                AccessNetworkKind::Wifi
            } else {
                AccessNetworkKind::Other
            },
            physical: interface == "wlan0",
        }
    }

    #[test]
    fn only_default_routes_that_are_up_are_read_in_order() {
        let routes = default_routes(ROUTES);
        assert_eq!(
            routes
                .iter()
                .map(|route| route.interface.as_str())
                .collect::<Vec<_>>(),
            ["tun0", "wlan0"]
        );
        assert_eq!(routes[0].gateway, None);
        if cfg!(target_endian = "little") {
            assert_eq!(routes[1].gateway, Some(Ipv4Addr::new(192, 168, 1, 254)));
        }
    }

    #[test]
    fn a_tunnel_changes_the_path_but_not_the_network() {
        let routes = default_routes(ROUTES);
        let under = identify(&routes, NEIGHBOURS, cards).unwrap();
        let plain = identify(&routes[1..], NEIGHBOURS, cards).unwrap();
        assert_eq!(under["interface"], "wlan0");
        assert_eq!(under["key"], plain["key"]);
        assert_ne!(under["path"], plain["path"]);
        assert_eq!(under["kind"], "wifi");
        assert_eq!(under["observedRouteInterface"], "tun0");
        assert_ne!(under["key"], "unknown");
    }

    #[test]
    fn another_router_with_the_same_address_is_another_network() {
        let routes = default_routes(ROUTES);
        let here = identify(&routes, NEIGHBOURS, cards).unwrap();
        let there = identify(&routes, &NEIGHBOURS.replace("ee:01", "ee:02"), cards).unwrap();
        assert_ne!(here["key"], there["key"]);
    }

    #[test]
    fn a_connection_without_a_router_address_still_has_a_name() {
        let network = identify(&default_routes(ROUTES)[..1], "", cards).unwrap();
        assert!(network["key"].as_str().unwrap().starts_with("linux:"));
        assert_eq!(network["evidence"], "interface");
        assert_eq!(identify(&[], NEIGHBOURS, cards), None);
    }
}
