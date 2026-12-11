//! Measured Internet egress evidence. Inventory declarations never authorize traffic.
use std::net::IpAddr;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedEgress {
    pub ip: IpAddr,
    pub country: String,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    Allowed,
    Unknown,
    Denied,
}

pub fn parse_trace(text: &str) -> Result<ObservedEgress, String> {
    if text.len() > 16_384 || text.contains('\0') {
        return Err("invalid egress response size".into());
    }
    let mut ip = None;
    let mut country = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key {
            "ip" => {
                if ip.is_some() {
                    return Err("duplicate egress IP".into());
                }
                let parsed = value.parse::<IpAddr>().map_err(|_| "invalid egress IP")?;
                if !public_ip(parsed) {
                    return Err("egress IP is not public".into());
                }
                ip = Some(parsed);
            }
            "loc" => {
                if country.is_some() {
                    return Err("duplicate egress country".into());
                }
                if value.len() != 2
                    || !value.bytes().all(|b| b.is_ascii_uppercase())
                    || matches!(value, "XX" | "ZZ" | "T1")
                {
                    return Err("unknown egress country".into());
                }
                country = Some(value.to_owned());
            }
            _ => {}
        }
    }
    Ok(ObservedEgress {
        ip: ip.ok_or("missing egress IP")?,
        country: country.ok_or("missing egress country")?,
    })
}
fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(a == 0
                || a == 10
                || a == 127
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 192 && b == 0 && c == 0)
                || (a == 192 && b == 0 && c == 2)
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113)
                || (a == 198 && (b == 18 || b == 19)))
        }
        IpAddr::V6(ip) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                return public_ip(IpAddr::V4(v4));
            }
            let segments = ip.segments();
            (segments[0] & 0xe000) == 0x2000 && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
        }
    }
}
pub fn admit(
    observation: Option<&ObservedEgress>,
    denied: &[String],
    checked_at: u64,
    now: u64,
    max_age_ms: u64,
    binding_matches: bool,
) -> Admission {
    if !binding_matches || checked_at > now || now.saturating_sub(checked_at) >= max_age_ms {
        return Admission::Unknown;
    }
    let Some(observation) = observation else {
        return Admission::Unknown;
    };
    if !public_ip(observation.ip)
        || observation.country.len() != 2
        || !observation.country.bytes().all(|b| b.is_ascii_uppercase())
        || matches!(observation.country.as_str(), "XX" | "ZZ" | "T1")
    {
        return Admission::Unknown;
    }
    if denied
        .iter()
        .any(|code| code.eq_ignore_ascii_case(&observation.country))
    {
        Admission::Denied
    } else {
        Admission::Allowed
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn trace_requires_unambiguous_public_ip_and_country_not_colo() {
        let v = parse_trace("ip=8.8.8.8\nloc=US\ncolo=DME\n").unwrap();
        assert_eq!(v.country, "US");
        assert_eq!(v.ip, "8.8.8.8".parse::<IpAddr>().unwrap());
        for body in [
            "ip=8.8.8.8\ncolo=AMS\n",
            "ip=8.8.8.8\nloc=XX\n",
            "ip=8.8.8.8\nip=1.1.1.1\nloc=DE\n",
            "ip=8.8.8.8\nloc=RU\nloc=US\n",
            "ip=127.0.0.1\nloc=US\n",
            "ip=192.168.1.10\nloc=US\n",
            "ip=::1\nloc=US\n",
            "ip=203.0.113.1\nloc=US\n",
            "ip=198.18.1.1\nloc=US\n",
        ] {
            assert!(parse_trace(body).is_err(), "{body}");
        }
        assert!(parse_trace("ip=2606:4700:4700::1111\nloc=DE\n").is_ok());
    }
    #[test]
    fn measured_country_admission_fails_closed_for_stale_unknown_or_mismatched_paths() {
        let foreign = parse_trace("ip=1.1.1.1\nloc=NL\n").unwrap();
        let ru = parse_trace("ip=1.1.1.1\nloc=RU\n").unwrap();
        let denied = vec!["RU".into()];
        assert_eq!(
            admit(Some(&foreign), &denied, 1000, 2000, 2000, true),
            Admission::Allowed
        );
        assert_eq!(
            admit(Some(&ru), &denied, 1000, 2000, 2000, true),
            Admission::Denied
        );
        assert_eq!(
            admit(None, &denied, 1000, 2000, 2000, true),
            Admission::Unknown
        );
        assert_eq!(
            admit(Some(&foreign), &denied, 1000, 3000, 2000, true),
            Admission::Unknown
        );
        let invalid = ObservedEgress {
            ip: "127.0.0.1".parse().unwrap(),
            country: "US".into(),
        };
        assert_eq!(
            admit(Some(&invalid), &denied, 1000, 2000, 2000, true),
            Admission::Unknown
        );
        let unknown = ObservedEgress {
            ip: "1.1.1.1".parse().unwrap(),
            country: "ZZ".into(),
        };
        assert_eq!(
            admit(Some(&unknown), &denied, 1000, 2000, 2000, true),
            Admission::Unknown
        );
        assert_eq!(
            admit(Some(&foreign), &denied, 1000, 3001, 2000, true),
            Admission::Unknown
        );
        assert_eq!(
            admit(Some(&foreign), &denied, 1000, 2000, 2000, false),
            Admission::Unknown
        );
        assert_eq!(
            admit(Some(&foreign), &denied, 3000, 2000, 2000, true),
            Admission::Unknown
        );
    }
}
