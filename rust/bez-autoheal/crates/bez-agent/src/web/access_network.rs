//! Bounded SystemConfiguration evidence for the physical access network.
//! A VPN primary interface is path context, never a substitute for the underlay.
use super::{run, sc_field};
use bez_platform::model::network::{network_identity, AccessNetworkKind, NetworkIdentityInput};
use bez_platform::runtime_update::hash_bytes;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::{Duration, Instant};

const OUTPUT_LIMIT: usize = 65_536;
const SERVICE_LIMIT: usize = 16;

#[derive(Clone, Debug, Default, Deserialize)]
struct AccessSnapshot {
    global4: String,
    global6: String,
    service_order: String,
    nwi: String,
    route4: String,
    services: Vec<ServiceSnapshot>,
    overlay4: String,
    overlay6: String,
}
#[derive(Clone, Debug, Default, Deserialize)]
struct ServiceSnapshot {
    id: String,
    ipv4: String,
    ipv6: String,
    setup: String,
    scoped_default: String,
    arp: String,
    airport: String,
}
fn unknown() -> Value {
    json!({"key":"unknown","kind":"unknown","label":"Сеть не определена","evidence":"unknown","path":"unknown"})
}
fn service_id(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
fn physical_interface(value: &str) -> bool {
    ["en", "bridge"].iter().any(|prefix| {
        value.strip_prefix(prefix).is_some_and(|suffix| {
            !suffix.is_empty() && suffix.len() <= 5 && suffix.bytes().all(|b| b.is_ascii_digit())
        })
    })
}
fn primary(state: &str) -> [String; 3] {
    ["PrimaryInterface", "PrimaryService", "Router"].map(|field| sc_field(state, field))
}
fn array(state: &str, key: &str) -> Vec<String> {
    let mut inside = false;
    let mut values = Vec::new();
    for line in state.lines() {
        let line = line.trim();
        if !inside {
            inside = line
                .split_once(':')
                .is_some_and(|(name, value)| name.trim() == key && value.trim() == "<array> {");
        } else if line == "}" {
            break;
        } else if let Some((index, value)) = line.split_once(':') {
            if index.trim().parse::<usize>().is_ok() {
                values.push(value.trim().to_owned());
                if values.len() > 128 {
                    return Vec::new();
                }
            }
        }
    }
    values
}
fn service_keys(list: &str) -> BTreeSet<String> {
    list.lines()
        .filter_map(|line| {
            let (_, path) = line.split_once("State:/Network/Service/")?;
            let (id, kind) = path.split_once('/')?;
            (service_id(id) && matches!(kind.trim(), "IPv4" | "IPv6")).then(|| id.to_owned())
        })
        .collect()
}
fn reachable(nwi: &str, interface: &str, ipv6: bool) -> bool {
    let mut family = None;
    let mut current = "";
    for line in nwi.lines() {
        let line = line.trim();
        if line == "IPv4 network interface information" {
            family = Some(false);
            current = "";
        }
        if line == "IPv6 network interface information" {
            family = Some(true);
            current = "";
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if value.trim_start().starts_with("flags") {
            current = name.trim();
        } else if name.trim() == "reach"
            && current == interface
            && family == Some(ipv6)
            && value.contains("(Reachable")
        {
            return true;
        }
    }
    false
}
fn ip(value: &str) -> Option<IpAddr> {
    let value = value.split('%').next()?.parse::<IpAddr>().ok()?;
    (!value.is_unspecified() && !value.is_loopback() && !value.is_multicast()).then_some(value)
}
fn kind(setup: &str) -> AccessNetworkKind {
    let lower = setup.to_ascii_lowercase();
    if lower.contains("airport") || lower.contains("wi-fi") || lower.contains("ieee80211") {
        AccessNetworkKind::Wifi
    } else if lower.contains("iphone") || lower.contains("usb") || lower.contains("tether") {
        AccessNetworkKind::Usb
    } else if lower.contains("ethernet") {
        AccessNetworkKind::Ethernet
    } else {
        AccessNetworkKind::Other
    }
}
fn state(service: &ServiceSnapshot) -> (&str, bool) {
    if !sc_field(&service.ipv4, "InterfaceName").is_empty() {
        (&service.ipv4, false)
    } else {
        (&service.ipv6, true)
    }
}
fn candidate_valid(snapshot: &AccessSnapshot, service: &ServiceSnapshot) -> bool {
    let (state, ipv6) = state(service);
    let interface = sc_field(state, "InterfaceName");
    let gateway = sc_field(state, "Router");
    let setup_kind = sc_field(&service.setup, "Type");
    service_id(&service.id)
        && physical_interface(&interface)
        && matches!(setup_kind.as_str(), "Ethernet" | "IEEE80211" | "FireWire")
        && sc_field(&service.setup, "DeviceName") == interface
        && reachable(&snapshot.nwi, &interface, ipv6)
        && ip(&gateway).is_some_and(|address| address.is_ipv6() == ipv6)
        && array(state, "Addresses")
            .iter()
            .any(|address| ip(address).is_some_and(|a| a.is_ipv6() == ipv6))
        && sc_field(&service.scoped_default, "interface") == interface
        && ip(&sc_field(&service.scoped_default, "gateway")) == ip(&gateway)
        && sc_field(&service.scoped_default, "flags")
            .split(['<', '>', ','])
            .any(|flag| flag == "UP")
}
fn gateway_mac(service: &ServiceSnapshot, state: &str, interface: &str, gateway: &str) -> String {
    let words = service.arp.split_whitespace().collect::<Vec<_>>();
    if let Some(mac) = words.windows(4).find_map(|parts| {
        (parts[0] == "at" && parts[2] == "on" && parts[3] == interface).then(|| parts[1].to_owned())
    }) {
        return mac;
    }
    // macOS keeps the resolved router identity in the exact service state even
    // while a VPN routes ordinary LAN lookups through its tunnel.
    if sc_field(state, "ARPResolvedIPAddress") == gateway
        && sc_field(state, "ConfirmedInterfaceName") == interface
    {
        sc_field(state, "ARPResolvedHardwareAddress")
    } else {
        String::new()
    }
}
fn network_from_snapshot(snapshot: &AccessSnapshot) -> Value {
    if snapshot.services.len() > SERVICE_LIMIT {
        return unknown();
    }
    let order = array(&snapshot.service_order, "ServiceOrder");
    let v4 = primary(&snapshot.global4);
    let v6 = primary(&snapshot.global6);
    let route_interface = sc_field(&snapshot.route4, "interface");
    if (v4[0].is_empty() && v6[0].is_empty()) || route_interface.is_empty() {
        return unknown();
    }
    let selected = snapshot
        .services
        .iter()
        .filter(|service| candidate_valid(snapshot, service))
        .filter_map(|service| {
            let interface = sc_field(state(service).0, "InterfaceName");
            let rank = if v4[0] == interface && v4[1] == service.id {
                0
            } else if v6[0] == interface && v6[1] == service.id {
                1
            } else {
                order
                    .iter()
                    .position(|id| id == &service.id)?
                    .saturating_add(2)
            };
            Some((rank, service))
        })
        .min_by_key(|(rank, _)| *rank);
    let Some((rank, service)) = selected else {
        return unknown();
    };
    let (state, _) = state(service);
    let interface = sc_field(state, "InterfaceName");
    let gateway = sc_field(state, "Router");
    let network_kind = kind(&service.setup);
    let ssid = if network_kind == AccessNetworkKind::Wifi {
        let value = sc_field(&service.airport, "SSID_STR");
        if value.len() <= 128 && !value.starts_with(['<', '(']) {
            value
        } else {
            String::new()
        }
    } else {
        String::new()
    };
    let input = NetworkIdentityInput {
        kind: network_kind,
        service_id: service.id.clone(),
        interface: interface.clone(),
        gateway: gateway.clone(),
        gateway_mac: gateway_mac(service, state, &interface, &gateway),
        ssid,
    };
    let Ok(identity) = network_identity(&input) else {
        return unknown();
    };
    let Ok(mut network) = serde_json::to_value(identity) else {
        return unknown();
    };
    let overlay = [v4[0].as_str(), v6[0].as_str(), route_interface.as_str()]
        .iter()
        .any(|value| !value.is_empty() && *value != interface);
    if overlay {
        let context = json!({"physicalPath":network["path"],"primary4":v4,"primary6":v6,
            "route4":[route_interface.clone(),sc_field(&snapshot.route4,"gateway")],
            "overlay4":hash_bytes(snapshot.overlay4.as_bytes()),
            "overlay6":hash_bytes(snapshot.overlay6.as_bytes())});
        if let Ok(bytes) = serde_json::to_vec(&context) {
            network["path"] = json!(&hash_bytes(&bytes)[..24]);
        } else {
            return unknown();
        }
    }
    network["interface"] = json!(interface);
    network["physicalService"] = json!(service.id);
    network["observedPrimaryInterface"] = json!(if v4[0].is_empty() { &v6[0] } else { &v4[0] });
    network["observedRouteInterface"] = json!(route_interface);
    network["selectionEvidence"] = json!(if rank < 2 {
        "primary+reachable+scoped-default"
    } else {
        "service-order+reachable+scoped-default"
    });
    network
}
fn show(key: &str) -> String {
    format!("show {key}\nquit\n")
}
pub(super) fn observe() -> Value {
    let started = Instant::now();
    // Every command has its existing two-second timeout. Stop scheduling work
    // after four seconds; a slow or incomplete observation remains unknown.
    let read = |program: &str, args: &[&str], input: Option<&str>| {
        if started.elapsed() >= Duration::from_secs(4) {
            return String::new();
        }
        let value = run(program, args, input);
        if value.len() <= OUTPUT_LIMIT {
            value
        } else {
            String::new()
        }
    };
    let sc = |key: &str| read("/usr/sbin/scutil", &[], Some(&show(key)));
    let mut snapshot = AccessSnapshot {
        global4: sc("State:/Network/Global/IPv4"),
        global6: sc("State:/Network/Global/IPv6"),
        service_order: sc("Setup:/Network/Global/IPv4"),
        nwi: read("/usr/sbin/scutil", &["--nwi"], None),
        route4: read("/sbin/route", &["-n", "get", "1.1.1.1"], None),
        ..AccessSnapshot::default()
    };
    let listed4 = read(
        "/usr/sbin/scutil",
        &[],
        Some("list State:/Network/Service/.*/IPv4\nquit\n"),
    );
    let listed6 = read(
        "/usr/sbin/scutil",
        &[],
        Some("list State:/Network/Service/.*/IPv6\nquit\n"),
    );
    let ids4 = service_keys(&listed4);
    let ids6 = service_keys(&listed6);
    let ids = ids4.union(&ids6).cloned().collect::<Vec<_>>();
    if ids.len() > SERVICE_LIMIT {
        return unknown();
    }
    for id in ids {
        let ipv4 = if ids4.contains(&id) {
            sc(&format!("State:/Network/Service/{id}/IPv4"))
        } else {
            String::new()
        };
        let interface4 = sc_field(&ipv4, "InterfaceName");
        let ipv6 = if interface4.is_empty() && ids6.contains(&id) {
            sc(&format!("State:/Network/Service/{id}/IPv6"))
        } else {
            String::new()
        };
        let (active, using_v6) = if interface4.is_empty() {
            (ipv6.as_str(), true)
        } else {
            (ipv4.as_str(), false)
        };
        let interface = sc_field(active, "InterfaceName");
        if !physical_interface(&interface) || !reachable(&snapshot.nwi, &interface, using_v6) {
            continue;
        }
        let gateway = sc_field(active, "Router");
        if ip(&gateway).is_none() {
            continue;
        }
        let setup=read("/usr/sbin/scutil",&[],Some(&format!("show Setup:/Network/Service/{id}/Interface\nshow Setup:/Network/Service/{id}\nquit\n")));
        let scoped_default = if using_v6 {
            read(
                "/sbin/route",
                &["-n", "get", "-inet6", "-ifscope", &interface, "default"],
                None,
            )
        } else {
            read(
                "/sbin/route",
                &["-n", "get", "-ifscope", &interface, "default"],
                None,
            )
        };
        let arp = if gateway.parse::<std::net::Ipv4Addr>().is_ok() {
            read("/usr/sbin/arp", &["-n", &gateway], None)
        } else {
            String::new()
        };
        let airport = if kind(&setup) == AccessNetworkKind::Wifi {
            sc(&format!("State:/Network/Interface/{interface}/AirPort"))
        } else {
            String::new()
        };
        snapshot.services.push(ServiceSnapshot {
            id,
            ipv4,
            ipv6,
            setup,
            scoped_default,
            arp,
            airport,
        });
    }
    for (state, target, family) in [
        (&snapshot.global4, &mut snapshot.overlay4, "IPv4"),
        (&snapshot.global6, &mut snapshot.overlay6, "IPv6"),
    ] {
        let observed = primary(state);
        if !physical_interface(&observed[0]) && service_id(&observed[1]) {
            *target = sc(&format!("State:/Network/Service/{}/{family}", observed[1]));
        }
    }
    // Do not assemble a physical identity from one network and a later overlay.
    if primary(&snapshot.global4) != primary(&sc("State:/Network/Global/IPv4"))
        || primary(&snapshot.global6) != primary(&sc("State:/Network/Global/IPv6"))
    {
        return unknown();
    }
    let route_now = read("/sbin/route", &["-n", "get", "1.1.1.1"], None);
    if ["interface", "gateway"]
        .iter()
        .any(|key| sc_field(&snapshot.route4, key) != sc_field(&route_now, key))
    {
        return unknown();
    }
    network_from_snapshot(&snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn captured() -> AccessSnapshot {
        serde_json::from_str(include_str!("fixtures/access-network-tailscale.json")).unwrap()
    }
    fn physical(snapshot: &AccessSnapshot) -> AccessSnapshot {
        let mut plain = snapshot.clone();
        let service = &plain.services[0];
        let interface = sc_field(&service.ipv4, "InterfaceName");
        let gateway = sc_field(&service.ipv4, "Router");
        plain.global4 = format!("<dictionary> {{\n  PrimaryInterface : {interface}\n  PrimaryService : {}\n  Router : {gateway}\n}}\n",service.id);
        plain.global6 = "No such key".into();
        plain.route4 = service.scoped_default.clone();
        plain.overlay4.clear();
        plain.overlay6.clear();
        plain
    }
    #[test]
    fn access_network_recovers_the_observed_wifi_under_a_tailscale_primary() {
        let snapshot = captured();
        let network = network_from_snapshot(&snapshot);
        assert_ne!(network["key"], "unknown");
        assert_eq!(network["kind"], "wifi");
        assert_eq!(network["interface"], "en0");
        assert_eq!(network["physicalService"], snapshot.services[0].id);
        assert_eq!(network["observedPrimaryInterface"], "utun5");
        assert_eq!(
            network["selectionEvidence"],
            "service-order+reachable+scoped-default"
        );
    }
    #[test]
    fn access_network_preserves_physical_history_but_binds_the_overlay_path() {
        let snapshot = captured();
        let overlay = network_from_snapshot(&snapshot);
        let plain = network_from_snapshot(&physical(&snapshot));
        assert_ne!(plain["key"], "unknown");
        assert_eq!(plain["key"], overlay["key"]);
        assert_ne!(plain["path"], overlay["path"]);
        let service = &snapshot.services[0];
        let old = network_identity(&NetworkIdentityInput {
            kind: AccessNetworkKind::Wifi,
            service_id: service.id.clone(),
            interface: "en0".into(),
            gateway: "192.168.40.1".into(),
            gateway_mac: "02:11:22:33:44:55".into(),
            ssid: String::new(),
        })
        .unwrap();
        assert_eq!(plain["key"], old.key);
        assert_eq!(plain["path"], old.path);
        let mut changed = snapshot.clone();
        changed.global4 = changed.global4.replace("100.64.10.2", "100.64.10.3");
        let next = network_from_snapshot(&changed);
        assert_eq!(overlay["key"], next["key"]);
        assert_ne!(overlay["path"], next["path"]);
        changed = snapshot.clone();
        changed.route4 = changed.route4.replace("utun5", "utun9");
        assert_ne!(overlay["path"], network_from_snapshot(&changed)["path"]);
    }
    #[test]
    fn access_network_never_guesses_an_underlay_or_gateway() {
        let original = captured();
        for case in 0..6 {
            let mut snapshot = original.clone();
            match case {
                0 => snapshot.nwi.clear(),
                1 => snapshot.services[0].scoped_default.clear(),
                2 => snapshot.services[0].setup = snapshot.services[0].setup.replace("en0", "en12"),
                3 => {
                    snapshot.services[0].ipv4 = snapshot.services[0]
                        .ipv4
                        .replace("192.168.40.1", "192.168.40.2")
                }
                4 => snapshot.services[0].id = "not-a-service".into(),
                _ => snapshot.services.clear(),
            };
            assert_eq!(
                network_from_snapshot(&snapshot)["key"],
                "unknown",
                "case {case}"
            );
        }
    }
}
