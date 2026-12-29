//! One captured packet as addresses, flags and the bytes after the headers.
use super::Link;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Tcp { flags: u8, sequence: u32 },
    Udp,
}
pub const FIN: u8 = 1;
pub const SYN: u8 = 2;
pub const RST: u8 = 4;
pub const PSH: u8 = 8;
pub const ACK: u8 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet<'a> {
    pub from: SocketAddr,
    pub to: SocketAddr,
    pub transport: Transport,
    pub payload: &'a [u8],
}

fn word(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]))
}

/// Addresses, protocol number, and what follows the IP header.
fn internet(ip: &[u8]) -> Option<(IpAddr, IpAddr, u8, &[u8])> {
    match ip.first()? >> 4 {
        4 => {
            let header = usize::from(ip[0] & 15) * 4;
            let total = usize::from(word(ip, 2)?);
            // A later fragment has no ports.
            if header < 20 || total < header || word(ip, 6)? & 0x1fff != 0 {
                return None;
            }
            let address = |at: usize| {
                Some(Ipv4Addr::from(
                    <[u8; 4]>::try_from(ip.get(at..at + 4)?).ok()?,
                ))
            };
            Some((
                address(12)?.into(),
                address(16)?.into(),
                *ip.get(9)?,
                ip.get(header..total.min(ip.len()))?,
            ))
        }
        6 => {
            let end = (40 + usize::from(word(ip, 4)?)).min(ip.len());
            let address = |at: usize| {
                Some(Ipv6Addr::from(
                    <[u8; 16]>::try_from(ip.get(at..at + 16)?).ok()?,
                ))
            };
            Some((
                address(8)?.into(),
                address(24)?.into(),
                *ip.get(6)?,
                ip.get(40..end)?,
            ))
        }
        _ => None,
    }
}

pub fn read(link: Link, frame: &[u8]) -> Option<Packet<'_>> {
    let (source, target, protocol, body) = internet(frame.get(link.header()..)?)?;
    let from = SocketAddr::new(source, word(body, 0)?);
    let to = SocketAddr::new(target, word(body, 2)?);
    let (transport, payload) = match protocol {
        6 => {
            let header = usize::from(body.get(12)? >> 4) * 4;
            let sequence = u32::from_be_bytes(body.get(4..8)?.try_into().ok()?);
            let flags = *body.get(13)?;
            if header < 20 {
                return None;
            }
            (Transport::Tcp { flags, sequence }, body.get(header..)?)
        }
        17 => (Transport::Udp, body.get(8..)?),
        _ => return None,
    };
    Some(Packet {
        from,
        to,
        transport,
        payload,
    })
}

#[cfg(test)]
pub(super) mod samples {
    use super::*;

    /// An IP packet with its link header, as the kernel hands it over.
    pub fn frame(link: Link, from: &str, to: &str, transport: Transport, data: &[u8]) -> Vec<u8> {
        let (from, to): (SocketAddr, SocketAddr) = (from.parse().unwrap(), to.parse().unwrap());
        let ports = [from.port().to_be_bytes(), to.port().to_be_bytes()].concat();
        let (protocol, body) = match transport {
            Transport::Tcp { flags, sequence } => (
                6u8,
                [
                    &ports[..],
                    &sequence.to_be_bytes(),
                    &[0; 4],
                    &[0x80, flags, 1, 0, 0, 0, 0, 0],
                    &[1; 12],
                    data,
                ]
                .concat(),
            ),
            Transport::Udp => (17, [&ports[..], &[0; 4], data].concat()),
        };
        let size = body.len() as u16;
        let ip = match (from.ip(), to.ip()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => [
                &[0x45, 0][..],
                &(size + 20).to_be_bytes(),
                &[0, 0, 0x40, 0, 64, protocol, 0, 0],
                &a.octets(),
                &b.octets(),
                &body,
            ]
            .concat(),
            (IpAddr::V6(a), IpAddr::V6(b)) => [
                &[0x60, 0, 0, 0][..],
                &size.to_be_bytes(),
                &[protocol, 64],
                &a.octets(),
                &b.octets(),
                &body,
            ]
            .concat(),
            _ => panic!("mixed families"),
        };
        let six = from.is_ipv6();
        let head = match link {
            Link::Ethernet => [&[7; 12][..], if six { &[0x86, 0xdd] } else { &[8, 0] }].concat(),
            Link::Loopback => vec![if six { 30 } else { 2 }, 0, 0, 0],
        };
        [head, ip].concat()
    }
    pub fn tcp(flags: u8, sequence: u32) -> Transport {
        Transport::Tcp { flags, sequence }
    }
}

#[cfg(test)]
mod tests {
    use super::{samples::*, *};

    #[test]
    fn both_families_and_links_read_the_same() {
        for link in [Link::Ethernet, Link::Loopback] {
            for (from, to) in [
                ("10.0.0.2:5000", "8.8.8.8:443"),
                ("[fd00::2]:5000", "[2001:db8::1]:443"),
            ] {
                let bytes = frame(link, from, to, tcp(PSH | ACK, 77), b"data");
                let packet = read(link, &bytes).unwrap();
                assert_eq!(packet.from, from.parse().unwrap());
                assert_eq!(packet.to, to.parse().unwrap());
                assert_eq!(packet.transport, tcp(PSH | ACK, 77));
                assert_eq!(packet.payload, b"data");
            }
        }
    }

    // Ethernet pads short packets: the padding is not data of the site.
    #[test]
    fn padding_is_not_payload_and_no_cut_makes_it_panic() {
        let mut bytes = frame(
            Link::Ethernet,
            "10.0.0.2:5000",
            "8.8.8.8:443",
            tcp(ACK, 1),
            b"",
        );
        let whole = bytes.len();
        bytes.extend([0; 6]);
        assert_eq!(read(Link::Ethernet, &bytes).unwrap().payload, b"");
        for end in 0..whole {
            assert!(read(Link::Ethernet, &bytes[..end]).is_none(), "{end}");
        }
    }
}
