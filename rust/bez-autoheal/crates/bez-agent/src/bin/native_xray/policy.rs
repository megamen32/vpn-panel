use serde::Deserialize;
use std::net::Ipv4Addr;

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Policy {
    pub schema: String,
    pub owner_uid: u32,
    pub bypass_cidrs: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Ipv4Net {
    address: u32,
    prefix: u8,
}

impl Ipv4Net {
    fn end(self) -> u64 {
        u64::from(self.address) + (1u64 << (32 - self.prefix)) - 1
    }
    pub fn overlaps(self, other: Self) -> bool {
        u64::from(self.address) <= other.end() && u64::from(other.address) <= self.end()
    }
    #[cfg(test)]
    pub fn contains(self, address: Ipv4Addr) -> bool {
        let address = u64::from(u32::from(address));
        u64::from(self.address) <= address && address <= self.end()
    }
    fn subtract(self, other: Self, output: &mut Vec<Self>) {
        if !self.overlaps(other) {
            output.push(self);
        } else if other.prefix > self.prefix {
            let prefix = self.prefix + 1;
            Self {
                address: self.address,
                prefix,
            }
            .subtract(other, output);
            Self {
                address: self.address | (1 << (32 - prefix)),
                prefix,
            }
            .subtract(other, output);
        }
    }
}
impl std::fmt::Display for Ipv4Net {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{}/{}", Ipv4Addr::from(self.address), self.prefix)
    }
}

impl Policy {
    pub fn routes(&self) -> Result<Vec<Ipv4Net>, String> {
        if self.schema != "bez.native-xray-policy.v1"
            || self.owner_uid == 0
            || self.bypass_cidrs.is_empty()
            || self.bypass_cidrs.len() > 128
        {
            return Err("invalid native Xray policy".into());
        }
        let mandatory = [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "224.0.0.0/4",
            "240.0.0.0/4",
        ];
        let mut routes = vec![Ipv4Net {
            address: 0,
            prefix: 0,
        }];
        for value in self
            .bypass_cidrs
            .iter()
            .map(String::as_str)
            .chain(mandatory)
        {
            let (address, prefix) = value.split_once('/').ok_or("invalid protected network")?;
            let address = address
                .parse::<std::net::IpAddr>()
                .map_err(|_| "invalid protected address")?;
            let prefix = prefix
                .parse::<u8>()
                .map_err(|_| "invalid protected prefix")?;
            let address = match address {
                std::net::IpAddr::V6(address) => {
                    if prefix > 128
                        || (prefix < 128 && u128::from(address) & (u128::MAX >> prefix) != 0)
                    {
                        return Err("noncanonical protected IPv6 network".into());
                    }
                    continue;
                }
                std::net::IpAddr::V4(address) => u32::from(address),
            };
            if prefix > 32 || (prefix < 32 && address & (u32::MAX >> prefix) != 0) {
                return Err("noncanonical protected IPv4 network".into());
            }
            let exclude = Ipv4Net { address, prefix };
            let mut remaining = Vec::new();
            for route in routes {
                route.subtract(exclude, &mut remaining);
            }
            routes = remaining;
        }
        routes.sort_unstable();
        Ok(routes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> Policy {
        Policy {
            schema: "bez.native-xray-policy.v1".into(),
            owner_uid: 501,
            bypass_cidrs: vec![
                "192.0.2.17/32".into(),
                "203.0.113.242/32".into(),
                "::1/128".into(),
            ],
        }
    }
    #[test]
    fn captured_routes_preserve_control_lan_and_overlay_recovery() {
        let routes = policy().routes().unwrap();
        let captured = |ip: &str| {
            routes
                .iter()
                .any(|route| route.contains(ip.parse::<Ipv4Addr>().unwrap()))
        };
        for ip in [
            "192.0.2.17",
            "203.0.113.242",
            "127.0.0.1",
            "10.77.0.11",
            "100.65.58.36",
            "10.1.2.3",
            "172.26.0.1",
            "169.254.1.2",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!captured(ip), "{ip}");
        }
        for ip in ["95.165.165.64", "95.165.165.66", "1.1.1.1", "15.2.3.4"] {
            assert!(captured(ip), "{ip}");
        }
        for (i, left) in routes.iter().enumerate() {
            for right in routes.iter().skip(i + 1) {
                assert!(!left.overlaps(*right));
            }
        }
    }
    #[test]
    fn broker_policy_rejects_bad_owner_and_noncanonical_networks() {
        let mut p = policy();
        p.owner_uid = 0;
        assert!(p.routes().is_err());
        let mut p = policy();
        p.schema = "other".into();
        assert!(p.routes().is_err());
        let mut p = policy();
        p.bypass_cidrs.push("10.77.0.10/24".into());
        assert!(p.routes().is_err());
        let mut p = policy();
        p.bypass_cidrs.push("bad".into());
        assert!(p.routes().is_err());
    }
}
