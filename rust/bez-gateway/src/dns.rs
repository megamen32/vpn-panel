//! Just enough DNS to ask one question and read the first address.
use std::net::Ipv4Addr;

pub fn question(id: u16, host: &str) -> Vec<u8> {
    let mut packet = id.to_be_bytes().to_vec();
    packet.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in host.split('.') {
        packet.push(label.len() as u8);
        packet.extend(label.bytes());
    }
    packet.extend([0, 0, 1, 0, 1]);
    packet
}

fn skip_name(packet: &[u8], mut at: usize) -> Option<usize> {
    loop {
        match *packet.get(at)? {
            0 => return Some(at + 1),
            n if n & 0xc0 == 0xc0 => return Some(at + 2),
            n => at += 1 + n as usize,
        }
    }
}

/// The first A record of a successful answer to question `id`.
pub fn address(id: u16, packet: &[u8]) -> Option<Ipv4Addr> {
    let word = |at: usize| Some(u16::from_be_bytes([*packet.get(at)?, *packet.get(at + 1)?]));
    if word(0)? != id || packet.get(2)? & 0x80 == 0 || packet.get(3)? & 0x0f != 0 {
        return None;
    }
    let mut at = (0..word(4)?).try_fold(12, |at, _| Some(skip_name(packet, at)? + 4))?;
    for _ in 0..word(6)? {
        at = skip_name(packet, at)?;
        let size = word(at + 8)? as usize;
        if word(at)? == 1 && size == 4 {
            let raw: [u8; 4] = packet.get(at + 10..at + 14)?.try_into().ok()?;
            return Some(raw.into());
        }
        at += 10 + size;
    }
    None
}
