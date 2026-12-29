//! Ask the physical LAN router itself, never the active VPN's resolver.
use crate::native_cli::RouterDoor;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde_json::{json, Value};
use std::net::Ipv4Addr;

#[cfg_attr(test, allow(dead_code))]
pub(super) struct Observation {
    pub(super) verified: bool,
    pub(super) shown: Value,
    pub(super) door: RouterDoor,
}

const HOST: &str = "check.bezvpn.home.arpa";

fn hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N || !text.is_ascii() {
        return None;
    }
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect::<Option<Vec<_>>>()?
        .try_into()
        .ok()
}

// With no pinned key the marker is informational only. A configured pin
// must never silently downgrade to an unsigned reply.
fn verify(answer: &str, nonce: &str, pins: &str) -> Option<bool> {
    let reply = answer.trim().strip_prefix('"')?.strip_suffix('"')?;
    let signature = reply.strip_prefix(&format!("bezvpn-v1 {nonce} "))?;
    if signature == "-" {
        return pins.trim().is_empty().then_some(false);
    }
    let sig = hex::<64>(signature)?;
    if pins.trim().is_empty() {
        return Some(false);
    }
    let challenge = format!("bezvpn-v1 {nonce}.{HOST}");
    pins.lines()
        .filter_map(|line| hex::<32>(line.trim()))
        .any(|key| {
            UnparsedPublicKey::new(&ED25519, key)
                .verify(challenge.as_bytes(), &sig)
                .is_ok()
        })
        .then_some(true)
}

// macOS netstat -rn -f inet columns: Destination Gateway Flags Netif [Expire].
fn physical_default<'a>(table: &'a str, iface: &str) -> Option<&'a str> {
    let mut gateways = table.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        let destination = fields.next()?;
        let gateway = fields.next()?;
        let flags = fields.next()?;
        (destination == "default"
            && fields.next()? == iface
            && flags.contains('U')
            && flags.contains('G'))
        .then_some(gateway)
    });
    let gateway = gateways.next()?;
    gateways.next().is_none().then_some(gateway)
}

fn probe(
    network: &Value,
    nonce: &str,
    pins: &str,
    read: impl Fn(&str, &[&str]) -> String,
) -> Option<(bool, RouterDoor)> {
    let iface = network["interface"].as_str()?;
    if !iface.starts_with("en")
        || !iface[2..].bytes().all(|b| b.is_ascii_digit())
        || iface[2..].parse::<u16>().is_err()
        || matches!(network["key"].as_str()?, "" | "unknown")
        || network["path"].as_str()?.is_empty()
    {
        return None;
    }
    let router = read("/usr/sbin/ipconfig", &["getoption", iface, "router"]);
    let table;
    let router = if router.trim().is_empty() {
        table = read("/usr/sbin/netstat", &["-rn", "-f", "inet"]);
        physical_default(&table, iface)?
    } else {
        router.trim()
    };
    if !router.parse::<Ipv4Addr>().ok()?.is_private() {
        return None;
    }
    let route = read("/sbin/route", &["-n", "get", router]);
    if !route.lines().any(|line| {
        line.trim()
            .strip_prefix("interface:")
            .is_some_and(|s| s.trim() == iface)
    }) {
        return None;
    }
    let ip = read("/usr/sbin/ipconfig", &["getifaddr", iface]);
    let source = ip.trim().parse::<Ipv4Addr>().ok()?;
    if !source.is_private() {
        return None;
    }
    // Apple's DiG 9.10.6 lacks -r. Isolate only this child's ~/.digrc.
    let answer = read(
        "/usr/bin/env",
        &[
            "HOME=/var/empty",
            "/usr/bin/dig",
            "-b",
            ip.trim(),
            &format!("@{router}"),
            &format!("{nonce}.{HOST}."),
            "TXT",
            "+short",
            "+tries=1",
            "+time=1",
            "+noedns",
        ],
    );
    let verified = verify(&answer, nonce, pins)?;
    Some((
        verified,
        RouterDoor {
            interface: iface.into(),
            router: router.into(),
            source: ip.trim().into(),
        },
    ))
}

#[cfg_attr(test, allow(dead_code))]
pub(super) fn observe() -> Option<Observation> {
    let network = super::current_network_context();
    let file = crate::native_cli::state_dir()
        .ok()?
        .join("lan-discovery.pub");
    let pins = match std::fs::read_to_string(file) {
        Ok(keys) if !keys.trim().is_empty() => keys,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        _ => return None,
    };
    let random = crate::native_cli::secure_token().ok()?;
    let (verified, door) = probe(&network, &random[..32], &pins, |program, args| {
        super::operations::run(program, args, None)
    })?;
    Some(Observation {
        verified,
        shown: json!({"verified":verified,"key":network["key"],"path":network["path"]}),
        door,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    #[test]
    fn only_a_pinned_signature_for_this_dns_challenge_is_verified() {
        let nonce = "a".repeat(32);
        let key = Ed25519KeyPair::from_seed_unchecked(&[0; 32]).unwrap();
        // Captured from the Go resolver over UDP using the all-zero test seed.
        let response = r#""bezvpn-v1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 1b397b06536b65fd2d01e056b03f7118614e5f71f9322710f4486790d80f0a8acd76e3cb284671d52c8c51a23711250e3a68ae162e28cf7c451fb447d657a702""#;
        let hex = |b: &[u8]| {
            b.iter()
                .map(|x| format!("{x:02x}"))
                .collect::<Vec<_>>()
                .concat()
        };
        let pins = hex(key.public_key().as_ref());
        assert_eq!(verify(response, &nonce, &pins), Some(true));
        assert_eq!(verify(response, &nonce, ""), Some(false));
        assert_eq!(verify(response, &nonce, &"0".repeat(64)), None);
        assert_eq!(verify(response, &"b".repeat(32), &pins), None);
        assert_eq!(verify(&format!("bezvpn-v1 {nonce} -"), &nonce, &pins), None);
        assert_eq!(verify("NXDOMAIN", &nonce, ""), None);
    }
}

#[test]
fn discovery_uses_only_the_physical_router() {
    let network = json!({"interface":"en0","key":"home","path":"wifi"});
    let nonce = "1".repeat(32);
    let read = |program: &str, args: &[&str]| match program {
        "/usr/sbin/ipconfig" if args[0] == "getoption" => "10.77.1.49".into(),
        "/usr/sbin/ipconfig" => "192.168.10.42".into(),
        "/sbin/route" => " interface: en0".into(),
        "/usr/bin/env" => {
            assert_eq!(
                args,
                &[
                    "HOME=/var/empty",
                    "/usr/bin/dig",
                    "-b",
                    "192.168.10.42",
                    "@10.77.1.49",
                    &format!("{nonce}.check.bezvpn.home.arpa."),
                    "TXT",
                    "+short",
                    "+tries=1",
                    "+time=1",
                    "+noedns",
                ]
            );
            format!("\"bezvpn-v1 {nonce} -\"")
        }
        _ => panic!("unexpected discovery command: {program} {args:?}"),
    };
    assert_eq!(
        probe(&network, &nonce, "", read),
        Some((
            false,
            RouterDoor {
                interface: "en0".into(),
                router: "10.77.1.49".into(),
                source: "192.168.10.42".into()
            }
        ))
    );
    assert_eq!(
        probe(&network, &nonce, "", |p, args| if p == "/sbin/route" {
            "interface: utun3".into()
        } else {
            read(p, args)
        }),
        None
    );
}

#[test]
fn manual_address_requires_one_confirmed_physical_default() {
    let network = json!({"interface":"en0","key":"home","path":"wifi"});
    let nonce = "a".repeat(32);
    let check = |dhcp: &str, table: &str, route: &str| {
        probe(&network, &nonce, "", |program, args| match program {
            "/usr/sbin/ipconfig" if args[0] == "getoption" => dhcp.into(),
            "/usr/sbin/ipconfig" => "192.168.10.42".into(),
            "/usr/sbin/netstat" if dhcp.trim().is_empty() => {
                assert_eq!(args, ["-rn", "-f", "inet"]);
                table.into()
            }
            "/sbin/route" => {
                assert_eq!(args, ["-n", "get", "10.77.1.49"]);
                route.into()
            }
            "/usr/bin/env" => {
                assert_eq!(&args[2..5], ["-b", "192.168.10.42", "@10.77.1.49"]);
                format!("\"bezvpn-v1 {nonce} -\"")
            }
            _ => panic!("unexpected command {program}"),
        })
        .map(|(verified, _)| verified)
    };
    let other = "default 10.1.1.1 UGSc utun3\ndefault 10.0.0.1 UGSc en01";
    let table = format!("{other}\ndefault 10.77.1.49 UGScg en0");
    let physical = "interface: en0";
    assert_eq!(check("", &table, physical), Some(false));
    assert_eq!(check("", &table, "interface: utun3"), None);
    assert_eq!(check("", other, physical), None);
    assert_eq!(check("", "default 8.8.8.8 UGSc en0", physical), None);
    assert_eq!(
        check("", &format!("{table}\ndefault 10.0.0.1 UGSc en0"), physical),
        None
    );
    for invalid in ["bogus", "8.8.8.8"] {
        assert_eq!(check(invalid, &table, physical), None);
    }
}
