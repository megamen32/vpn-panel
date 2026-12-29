//! Measured Internet egress evidence. Inventory declarations never authorize traffic.
use std::collections::BTreeSet;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug)]
enum IpFilter {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl IpFilter {
    fn parse(value: &str) -> Option<Self> {
        let (address, prefix) = match value.split_once('/') {
            Some((address, prefix)) => {
                if prefix.is_empty()
                    || prefix.len() > 3
                    || !prefix.bytes().all(|byte| byte.is_ascii_digit())
                {
                    return None;
                }
                (address, Some(prefix.parse::<u8>().ok()?))
            }
            None => (value, None),
        };
        match address.parse::<IpAddr>().ok()? {
            IpAddr::V4(address) => {
                let prefix = prefix.unwrap_or(32);
                if prefix > 32 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                Some(Self::V4 {
                    network: u32::from(address) & mask,
                    mask,
                })
            }
            IpAddr::V6(address) => {
                let prefix = prefix.unwrap_or(128);
                if prefix > 128 {
                    return None;
                }
                // Mapped addresses represent the same exit as their IPv4 spelling.
                // A wider mapped prefix is ambiguous across address families.
                if let Some(address) = address.to_ipv4_mapped() {
                    let prefix = prefix.checked_sub(96)?;
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix)
                    };
                    return Some(Self::V4 {
                        network: u32::from(address) & mask,
                        mask,
                    });
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                Some(Self::V6 {
                    network: u128::from(address) & mask,
                    mask,
                })
            }
        }
    }

    fn contains(self, address: IpAddr) -> bool {
        let address = match address {
            IpAddr::V6(value) => value.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(address),
            _ => address,
        };
        match (self, address) {
            (Self::V4 { network, mask }, IpAddr::V4(address)) => {
                u32::from(address) & mask == network
            }
            (Self::V6 { network, mask }, IpAddr::V6(address)) => {
                u128::from(address) & mask == network
            }
            _ => false,
        }
    }
}

fn parse_ip_filters(rules: &[String]) -> Option<Vec<IpFilter>> {
    if rules.len() > 256 || rules.iter().collect::<BTreeSet<_>>().len() != rules.len() {
        return None;
    }
    rules.iter().map(|rule| IpFilter::parse(rule)).collect()
}

/// Validate exact IPs and CIDRs without rewriting the user's list or spelling.
pub fn valid_ip_filters(rules: &[String]) -> bool {
    parse_ip_filters(rules).is_some()
}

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
pub(super) fn public_ip(ip: IpAddr) -> bool {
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
    denied_countries: &[String],
    denied_ips: &[String],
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
    let Some(ip_filters) = parse_ip_filters(denied_ips) else {
        return Admission::Unknown;
    };
    if denied_countries
        .iter()
        .any(|code| code.eq_ignore_ascii_case(&observation.country))
        || ip_filters.iter().any(|rule| rule.contains(observation.ip))
    {
        Admission::Denied
    } else {
        Admission::Allowed
    }
}
/// The verdict of a group's own guard. Without a guard only the facts count.
pub fn admit_guard(
    observation: Option<&ObservedEgress>,
    guard: Option<&super::site_rules::SiteEgressGuard>,
    checked_at: u64,
    now: u64,
    max_age_ms: u64,
) -> Admission {
    let countries = guard.map_or(&[][..], |guard| &guard.deny_countries);
    let ips = guard.map_or(&[][..], |guard| &guard.deny_ips);
    let verdict = admit(
        observation,
        countries,
        ips,
        checked_at,
        now,
        max_age_ms,
        true,
    );
    let elsewhere = guard.zip(observation).is_some_and(|(guard, seen)| {
        !guard.allow_countries.is_empty() && !guard.allow_countries.contains(&seen.country)
    });
    if verdict == Admission::Allowed && elsewhere {
        Admission::Denied
    } else {
        verdict
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn an_allowed_country_denies_every_other_and_never_the_unknown() {
        let guard: super::super::site_rules::SiteEgressGuard = serde_json::from_value(
            serde_json::json!({"allowCountries":["us"],"denyCountries":[],"unknown":"block"}),
        )
        .unwrap();
        let verdict = |country: Option<&str>| {
            let seen = country.map(|country| ObservedEgress {
                ip: "8.8.8.8".parse().unwrap(),
                country: country.into(),
            });
            admit_guard(seen.as_ref(), Some(&guard), 5, 6, 100)
        };
        assert_eq!(verdict(Some("US")), Admission::Allowed);
        assert_eq!(verdict(Some("DE")), Admission::Denied);
        assert_eq!(verdict(Some("XX")), Admission::Unknown);
        assert_eq!(verdict(None), Admission::Unknown);
    }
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
            admit(Some(&foreign), &denied, &[], 1000, 2000, 2000, true),
            Admission::Allowed
        );
        assert_eq!(
            admit(Some(&ru), &denied, &[], 1000, 2000, 2000, true),
            Admission::Denied
        );
        assert_eq!(
            admit(None, &denied, &[], 1000, 2000, 2000, true),
            Admission::Unknown
        );
        assert_eq!(
            admit(Some(&foreign), &denied, &[], 1000, 3000, 2000, true),
            Admission::Unknown
        );
        let invalid = ObservedEgress {
            ip: "127.0.0.1".parse().unwrap(),
            country: "US".into(),
        };
        assert_eq!(
            admit(Some(&invalid), &denied, &[], 1000, 2000, 2000, true),
            Admission::Unknown
        );
        let unknown = ObservedEgress {
            ip: "1.1.1.1".parse().unwrap(),
            country: "ZZ".into(),
        };
        assert_eq!(
            admit(Some(&unknown), &denied, &[], 1000, 2000, 2000, true),
            Admission::Unknown
        );
        assert_eq!(
            admit(Some(&foreign), &denied, &[], 1000, 3001, 2000, true),
            Admission::Unknown
        );
        assert_eq!(
            admit(Some(&foreign), &denied, &[], 1000, 2000, 2000, false),
            Admission::Unknown
        );
        assert_eq!(
            admit(Some(&foreign), &denied, &[], 3000, 2000, 2000, true),
            Admission::Unknown
        );
    }
    #[test]
    fn exact_ips_cidrs_and_countries_restrict_measured_public_egress() {
        for (ip, rule, expected) in [
            ("8.8.8.8", "8.8.8.8", Admission::Denied),
            ("8.8.4.4", "8.8.8.8", Admission::Allowed),
            ("8.8.8.255", "8.8.8.9/24", Admission::Denied),
            ("8.8.9.0", "8.8.8.9/24", Admission::Allowed),
            ("1.1.1.1", "0.0.0.0/0", Admission::Denied),
            ("8.8.8.9", "8.8.8.8/32", Admission::Allowed),
            ("2001:4860:abcd::1", "2001:4860::1/32", Admission::Denied),
            ("2001:4861::1", "2001:4860::1/32", Admission::Allowed),
            (
                "2606:4700:4700::1111",
                "2606:4700:4700::1111/128",
                Admission::Denied,
            ),
            (
                "2606:4700:4700::1112",
                "2606:4700:4700::1111",
                Admission::Allowed,
            ),
            ("2606:4700:4700::1111", "::/0", Admission::Denied),
            ("8.8.8.8", "::/0", Admission::Allowed),
            ("2606:4700:4700::1111", "0.0.0.0/0", Admission::Allowed),
            ("::ffff:8.8.8.8", "8.8.8.0/24", Admission::Denied),
            ("8.8.8.8", "::ffff:8.8.8.0/120", Admission::Denied),
            ("::ffff:8.8.8.8", "::ffff:8.8.8.8", Admission::Denied),
            ("8.8.4.4", "::ffff:8.8.8.8/128", Admission::Allowed),
            ("1.1.1.1", "::ffff:8.8.8.8/96", Admission::Denied),
            (
                "2606:4700:4700::1111",
                "::ffff:8.8.8.8/96",
                Admission::Allowed,
            ),
        ] {
            let observation = ObservedEgress {
                ip: ip.parse().unwrap(),
                country: "FI".into(),
            };
            assert_eq!(
                admit(
                    Some(&observation),
                    &[],
                    &[rule.into()],
                    1000,
                    2000,
                    2000,
                    true
                ),
                expected,
                "{ip} / {rule}"
            );
        }
        let observation = ObservedEgress {
            ip: "8.8.8.8".parse().unwrap(),
            country: "JP".into(),
        };
        assert_eq!(
            admit(
                Some(&observation),
                &["FI".into(), "JP".into()],
                &[],
                1000,
                2000,
                2000,
                true
            ),
            Admission::Denied
        );
        assert_eq!(
            admit(
                Some(&observation),
                &["FI".into()],
                &["1.1.1.1".into()],
                1000,
                2000,
                2000,
                true
            ),
            Admission::Allowed
        );
    }

    #[test]
    fn malformed_ip_filters_cannot_grant_admission_when_model_validation_is_bypassed() {
        let observation = ObservedEgress {
            ip: "8.8.8.8".parse().unwrap(),
            country: "FI".into(),
        };
        for rules in [
            vec!["8.8.8.8/33".into()],
            vec!["example.org".into()],
            vec!["::ffff:8.8.8.8/80".into()],
            vec!["1.1.1.1".into(), "1.1.1.1".into()],
            (0..257)
                .map(|i| format!("10.0.{}.{}", i / 256, i % 256))
                .collect(),
        ] {
            assert_eq!(
                admit(Some(&observation), &[], &rules, 1000, 2000, 2000, true),
                Admission::Unknown
            );
        }
    }

    #[test]
    fn empty_denial_lists_still_require_a_fresh_verified_exit() {
        let observation = ObservedEgress {
            ip: "8.8.8.8".parse().unwrap(),
            country: "FI".into(),
        };
        assert_eq!(
            admit(Some(&observation), &[], &[], 1000, 2000, 2000, true),
            Admission::Allowed
        );
        assert_eq!(
            admit(None, &[], &[], 1000, 2000, 2000, true),
            Admission::Unknown
        );
        assert_eq!(
            admit(Some(&observation), &[], &[], 1000, 3000, 2000, true),
            Admission::Unknown
        );
        assert_eq!(
            admit(Some(&observation), &[], &[], 1000, 2000, 2000, false),
            Admission::Unknown
        );
    }
}
