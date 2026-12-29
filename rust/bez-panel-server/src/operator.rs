//! What belongs to one installation and not to the program: its names and
//! addresses. They come from the infrastructure file. A missing value is
//! empty or an error and never somebody else's address.
use serde_json::Value;
use std::{ffi::OsString, io, net::Ipv4Addr};

/// Relative to the working directory of the service.
pub fn path() -> OsString {
    std::env::var_os("VPN_PANEL_INFRA_CONFIG")
        .filter(|path| !path.is_empty())
        .unwrap_or_else(|| "private/infrastructure.json".into())
}

/// `None` when the installation has no infrastructure file.
pub async fn load() -> io::Result<Option<Value>> {
    match tokio::fs::read(path()).await {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| invalid("is not valid JSON")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn invalid(what: &str) -> io::Error {
    io::Error::other(format!("infrastructure configuration {what}"))
}

fn text<'a>(infra: &'a Value, pointer: &str) -> &'a str {
    infra
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// A value that the caller cannot work without.
pub fn required<'a>(infra: &'a Value, pointer: &str) -> io::Result<&'a str> {
    Some(text(infra, pointer))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid(&format!("needs {pointer}")))
}

/// Accounts that keep every endpoint and whose subscription the scheduled
/// checks use: `VPN_PANEL_FULL_ACCESS_LOGINS`, separated by commas.
pub fn full_access_logins() -> Vec<String> {
    logins(&std::env::var("VPN_PANEL_FULL_ACCESS_LOGINS").unwrap_or_default())
}

fn logins(list: &str) -> Vec<String> {
    list.split(',')
        .map(str::trim)
        .filter(|login| !login.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The registry entry with this whole name. An alias such as `de` must not
/// claim the server `de-relay` and hand it the routes of another machine.
pub fn registered<'a>(infra: &'a Value, names: &[&str]) -> Option<&'a Value> {
    let norm = |v: &str| v.trim().to_lowercase().replace(['_', '.'], "-");
    let wanted: Vec<_> = names
        .iter()
        .map(|v| norm(v))
        .filter(|v| !v.is_empty())
        .collect();
    let list = |v: &'a Value| v.as_array().into_iter().flatten();
    list(&infra["vpsRegistry"]).find(|entry| {
        ["id", "domain", "publicIp", "label", "sshHost"]
            .iter()
            .map(|key| &entry[*key])
            .chain(list(&entry["aliases"]))
            .filter_map(Value::as_str)
            .any(|v| wanted.contains(&norm(v)))
    })
}

/// Names that pages and profiles show.
#[derive(Clone, Default)]
pub struct Site {
    pub dns_host: String,
    pub dns_address: String,
    pub certificate_zone: String,
    /// The computer whose own measurements count as local.
    pub test_host: String,
}

pub fn site(infra: &Value) -> Site {
    let get = |pointer| text(infra, pointer).to_owned();
    Site {
        dns_host: get("/networkMap/publicDnsHost"),
        dns_address: get("/networkMap/publicDnsAddress"),
        certificate_zone: get("/app/certificateZone"),
        test_host: get("/networkMap/testHostAddress"),
    }
}

/// The home network whose router the panel keeps in order. Every field is
/// parsed, so it can be written into a router command.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Lan {
    pub router: Ipv4Addr,
    pub network: (Ipv4Addr, u8),
    pub edge: Ipv4Addr,
}

pub fn lan(infra: &Value, edge: Option<&str>) -> io::Result<Lan> {
    let address = |pointer: &str, value: &str| {
        value
            .parse::<Ipv4Addr>()
            .map_err(|_| invalid(&format!("needs an IPv4 address in {pointer}")))
    };
    let at = |pointer: &str| address(pointer, text(infra, pointer));
    let cidr = "/routing/homeNetwork/cidr";
    let network = text(infra, cidr)
        .split_once('/')
        .and_then(|(ip, bits)| Some((ip.parse().ok()?, bits.parse().ok()?)))
        .filter(|(_, bits)| *bits <= 32)
        .ok_or_else(|| invalid(&format!("needs an IPv4 network in {cidr}")))?;
    Ok(Lan {
        router: at("/networkMap/routerAddress")?,
        network,
        edge: match edge {
            Some(value) => address("VPN_PANEL_LAN_EDGE_HOST", value)?,
            None => at("/networkMap/resolverAddress")?,
        },
    })
}

/// The names of the exits, for the fields that the secure file leaves out.
pub fn exits(infra: &Value) -> Vec<(&'static str, Value)> {
    let exit = |id: &str, field: &str| {
        infra["vpsRegistry"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|v| v["id"] == id)
            .map_or(Value::Null, |v| v[field].clone())
    };
    vec![
        ("de_host", exit("vpn2", "domain")),
        ("us_host", exit("vusa", "domain")),
        ("us_cdn2_host", exit("vusa", "cdn2Host")),
        ("fi_host", exit("finland", "domain")),
        ("addresses", infra["macosIpByHost"].clone()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_list_of_logins_has_no_empty_names() {
        assert_eq!(logins(" owner, second ,,"), ["owner", "second"]);
        assert!(logins("").is_empty());
    }

    #[test]
    fn absent_values_are_empty_and_never_guessed() {
        let site = site(&json!({"networkMap":{"publicDnsHost":"dns.example.com"}}));
        assert_eq!(site.dns_host, "dns.example.com");
        assert_eq!(site.dns_address, "");
        assert_eq!(site.certificate_zone, "");
    }

    #[test]
    fn router_values_must_be_addresses() {
        let mut infra = json!({
            "networkMap":{"routerAddress":"10.77.0.1","resolverAddress":"10.77.0.12"},
            "routing":{"homeNetwork":{"cidr":"10.77.0.0/24"}}
        });
        let found = lan(&infra, None).unwrap();
        assert_eq!(found.edge.to_string(), "10.77.0.12");
        assert_eq!(found.network, (Ipv4Addr::new(10, 77, 0, 0), 24));
        assert_eq!(
            lan(&infra, Some("10.77.0.9")).unwrap().edge.to_string(),
            "10.77.0.9"
        );
        assert!(lan(&infra, Some("x'; reboot")).is_err());
        infra["networkMap"]["routerAddress"] = json!("10.77.0.1'; reboot");
        assert!(lan(&infra, None).is_err());
        assert!(lan(&json!({}), None).is_err());
    }
}
