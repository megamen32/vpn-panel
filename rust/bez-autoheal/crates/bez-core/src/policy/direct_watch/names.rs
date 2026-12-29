//! Which name was asked when DNS gave an address. A site whose address never
//! answers sends no ClientHello, so this is the only place where its name is.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn word(bytes: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes([
        *bytes.get(at)?,
        *bytes.get(at + 1)?,
    ])))
}

/// The place after a name. A pointer always ends it.
fn after_name(bytes: &[u8], mut at: usize) -> Option<usize> {
    loop {
        match *bytes.get(at)? {
            0 => return Some(at + 1),
            length if length >= 0xc0 => return Some(at + 2),
            length if length < 64 => at += 1 + usize::from(length),
            _ => return None,
        }
    }
}

fn question(bytes: &[u8]) -> Option<String> {
    let mut at = 12;
    let mut labels = Vec::new();
    loop {
        match usize::from(*bytes.get(at)?) {
            0 => return (!labels.is_empty()).then(|| labels.join(".").to_ascii_lowercase()),
            length if length < 64 => {
                labels.push(std::str::from_utf8(bytes.get(at + 1..at + 1 + length)?).ok()?);
                at += 1 + length;
            }
            _ => return None,
        }
    }
}

/// The asked name and all addresses of a successful answer to one question.
/// Names on the way (CNAME) are not needed: the site is opened by the first.
pub fn answer(bytes: &[u8]) -> Option<(String, Vec<IpAddr>)> {
    let flags = word(bytes, 2)?;
    if flags & 0x8000 == 0 || flags & 15 != 0 || word(bytes, 4)? != 1 {
        return None;
    }
    let host = question(bytes)?;
    let mut at = after_name(bytes, 12)? + 4;
    let mut addresses = Vec::new();
    for _ in 0..word(bytes, 6)?.min(64) {
        at = after_name(bytes, at)?;
        let (kind, length) = (word(bytes, at)?, word(bytes, at + 8)?);
        let data = bytes.get(at + 10..at + 10 + length)?;
        match kind {
            1 => addresses.push(Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?).into()),
            28 => addresses.push(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?).into()),
            _ => (),
        }
        at += 10 + length;
    }
    (!addresses.is_empty()).then_some((host, addresses))
}

#[cfg(test)]
pub(super) mod samples {
    pub fn reply(host: &str, address: [u8; 4]) -> Vec<u8> {
        let name = host
            .split('.')
            .flat_map(|label| [&[label.len() as u8], label.as_bytes()].concat())
            .collect::<Vec<_>>();
        [
            &[0, 7, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0][..],
            &name,
            &[0, 0, 1, 0, 1],
            // A CNAME, then the address of the other name.
            &[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 9, 0, 4, 1, b'x', 0xc0, 12],
            &[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4],
            &address,
        ]
        .concat()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_names_the_question_and_survives_any_cut() {
        let bytes = samples::reply("Site.Example.org", [1, 2, 3, 4]);
        assert_eq!(
            answer(&bytes),
            Some(("site.example.org".into(), vec![[1, 2, 3, 4].into()]))
        );
        for end in 0..bytes.len() {
            assert!(answer(&bytes[..end]).is_none(), "{end}");
        }
        let mut failed = bytes.clone();
        failed[3] = 0x83;
        assert!(answer(&failed).is_none());
        let mut query = bytes;
        query[2] = 1;
        assert!(answer(&query).is_none());
    }
}
