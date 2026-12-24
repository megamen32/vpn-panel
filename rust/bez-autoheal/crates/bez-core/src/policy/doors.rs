//! The kill switch on Windows as a list of doors for outgoing connections.
//!
//! The list says who may still leave while the full VPN is asked for. Windows
//! keeps it over a crash and a restart, only an explicit off takes it away.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum When {
    /// The computer talks to itself.
    Loopback,
    /// Through this network card, by the number Windows gave it.
    Card(u64),
    /// This program, by the path of its file.
    Program(String),
    Port(u16),
    /// To this network: its address and the length of its prefix.
    Network(IpAddr, u8),
}
/// Conditions of one kind are alternatives. No condition means everybody.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Door {
    pub open: bool,
    /// The heavier door decides, up to 15.
    pub weight: u8,
    pub when: Vec<When>,
}

const fn four(a: u8, b: u8, c: u8, d: u8, length: u8) -> When {
    When::Network(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), length)
}
const fn six(first: u16, length: u8) -> When {
    When::Network(
        IpAddr::V6(Ipv6Addr::new(first, 0, 0, 0, 0, 0, 0, 0)),
        length,
    )
}
/// Home and office networks, and what a computer needs to join one.
const NEAR: [When; 9] = [
    four(10, 0, 0, 0, 8),
    four(172, 16, 0, 0, 12),
    four(192, 168, 0, 0, 16),
    four(169, 254, 0, 0, 16),
    four(224, 0, 0, 0, 4),
    four(255, 255, 255, 255, 32),
    six(0xfc00, 7),
    six(0xfe80, 10),
    six(0xff00, 8),
];

/// `card` is the tunnel's while it is open. `programs` carry the VPN itself.
pub fn doors(card: Option<u64>, programs: &[String]) -> Vec<Door> {
    let door = |open, weight, when| Door { open, weight, when };
    [When::Loopback]
        .into_iter()
        .chain(card.map(When::Card))
        .chain(programs.iter().cloned().map(When::Program))
        .map(|who| door(true, 15, vec![who]))
        .chain([
            // A question about a name would tell the home network the site.
            door(false, 14, vec![When::Port(53), When::Port(853)]),
            door(true, 13, NEAR.to_vec()),
            door(false, 0, Vec::new()),
        ])
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Who leaves: what is true of a connection, against the heaviest door.
    fn leaves(list: &[Door], facts: &[When]) -> bool {
        let fits = |when: &When| match (when, facts.iter().find_map(address)) {
            (When::Network(network, length), Some(to)) => inside(to, *network, *length),
            _ => facts.contains(when),
        };
        list.iter()
            .filter(|door| door.when.is_empty() || door.when.iter().any(fits))
            .max_by_key(|door| door.weight)
            .is_some_and(|door| door.open)
    }
    fn address(fact: &When) -> Option<IpAddr> {
        match fact {
            When::Network(address, _) => Some(*address),
            _ => None,
        }
    }
    fn inside(address: IpAddr, network: IpAddr, length: u8) -> bool {
        match (address, network) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (a.to_bits() ^ b.to_bits()) >> (32 - length) == 0,
            (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits() ^ b.to_bits()) >> (128 - length) == 0,
            _ => false,
        }
    }
    fn to(address: &str) -> When {
        When::Network(address.parse().unwrap(), 32)
    }

    // Protects: without the VPN only the VPN itself and the home network leave.
    #[test]
    fn nothing_goes_around_the_tunnel() {
        let engine = When::Program("C:\\xray.exe".into());
        let shut = doors(None, &["C:\\xray.exe".into()]);
        for site in ["93.184.0.10", "2a00:1450::1", "172.32.0.1", "192.169.0.1"] {
            assert!(!leaves(&shut, &[to(site)]), "{site}");
            assert!(leaves(&shut, &[to(site), engine.clone()]), "{site}");
        }
        for near in ["192.168.1.20", "10.0.0.1", "fe80::1", "255.255.255.255"] {
            assert!(leaves(&shut, &[to(near)]), "{near}");
        }
        assert!(leaves(&shut, &[to("127.0.0.1"), When::Loopback]));
    }
    // Protects: the router does not hear which site was wanted.
    #[test]
    fn names_are_asked_only_through_the_tunnel() {
        let open = doors(Some(7), &[]);
        let question = [to("192.168.1.1"), When::Port(53)];
        assert!(!leaves(&open, &question));
        assert!(leaves(
            &open,
            &[question.as_slice(), &[When::Card(7)]].concat()
        ));
        assert!(!leaves(&open, &[to("93.184.0.10"), When::Card(8)]));
    }
}
