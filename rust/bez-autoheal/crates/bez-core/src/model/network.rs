//! Pure model for the macOS network snapshot used by Bez autoheal.
//!
//! This module deliberately contains no process, filesystem, network, or
//! macOS API calls. Adapters turn their platform observations into the typed
//! inputs below, and the functions here only normalize and summarize them.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessNetworkKind {
    Wifi,
    Usb,
    Ethernet,
    Other,
}

impl AccessNetworkKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Wifi => "Wi-Fi",
            Self::Usb => "iPhone / USB",
            Self::Ethernet => "Ethernet",
            Self::Other => "Другая сеть",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NetworkIdentityInput {
    pub kind: AccessNetworkKind,
    pub service_id: String,
    pub interface: String,
    pub gateway: String,
    pub gateway_mac: String,
    pub ssid: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NetworkIdentity {
    pub key: String,
    pub kind: AccessNetworkKind,
    pub label: String,
    pub path: String,
    pub evidence: NetworkEvidence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NetworkEvidence {
    #[serde(rename = "ssid+gateway-mac")]
    SsidAndGatewayMac,
    #[serde(rename = "gateway-mac")]
    GatewayMac,
    #[serde(rename = "unknown")]
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InterfaceSnapshot {
    pub name: String,
    pub service_id: Option<String>,
    pub kind: AccessNetworkKind,
    pub primary: bool,
    pub connected: bool,
    pub vpn: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProxyKind {
    Http,
    Https,
    Socks,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProxyBinding {
    pub kind: ProxyKind,
    pub host: Option<String>,
    pub port: Option<u16>,
}

impl ProxyBinding {
    /// Keep the display form emitted by the old Swift network tool.
    pub fn display(&self) -> String {
        let host = self.host.as_deref().unwrap_or("?");
        let port = self.port.unwrap_or(0);
        format!("{} {}:{}", self.kind, host, port)
    }
}

impl std::fmt::Display for ProxyKind {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str(match self {
            Self::Http => "HTTP",
            Self::Https => "HTTPS",
            Self::Socks => "SOCKS",
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NetworkServiceInput {
    pub id: String,
    pub name: String,
    pub primary: bool,
    pub ipv4_active: bool,
    pub ipv6_active: bool,
    pub enabled: bool,
    pub vpn: bool,
    pub has_proxy_protocol: bool,
    pub has_dns_protocol: bool,
    pub proxies: Vec<ProxyBinding>,
    pub proxy_auto_config: bool,
    pub proxy_auto_discovery: bool,
    pub dns: Vec<String>,
    pub dns_port: u16,
    pub network_dns: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NetworkService {
    pub id: String,
    pub name: String,
    pub primary: bool,
    pub connected: bool,
    pub enabled: bool,
    pub vpn: bool,
    pub proxies: Vec<String>,
    #[serde(rename = "canProxy")]
    pub can_proxy: bool,
    #[serde(rename = "canDns")]
    pub can_dns: bool,
    pub dns: Vec<String>,
    #[serde(rename = "dnsPort")]
    pub dns_port: u16,
    #[serde(rename = "networkDns")]
    pub network_dns: Vec<String>,
}

pub fn service_snapshot(input: NetworkServiceInput) -> NetworkService {
    let name = if input.name.is_empty() {
        input.id.clone()
    } else {
        input.name.clone()
    };
    let mut proxies = input
        .proxies
        .iter()
        .map(ProxyBinding::display)
        .collect::<Vec<_>>();
    if input.proxy_auto_config {
        proxies.push("PAC".to_owned());
    }
    if input.proxy_auto_discovery {
        proxies.push("WPAD".to_owned());
    }
    NetworkService {
        id: input.id,
        name,
        primary: input.primary,
        connected: input.ipv4_active || input.ipv6_active,
        enabled: input.enabled,
        vpn: input.vpn,
        proxies,
        can_proxy: !input.vpn && input.enabled && input.has_proxy_protocol,
        can_dns: !input.vpn && input.enabled && input.has_dns_protocol,
        dns: input.dns,
        dns_port: input.dns_port,
        network_dns: input.network_dns,
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProxyPorts {
    pub http: u16,
    pub socks: u16,
}

impl Default for ProxyPorts {
    fn default() -> Self {
        Self {
            http: 28_109,
            socks: 28_108,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RouteRevisionInput {
    pub tag: String,
    /// The complete outbound row, including its tag, as in the old config.
    pub route: Value,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RouteFacts {
    pub primary_interface: Option<String>,
    pub primary_service: Option<String>,
    pub gateway_present: bool,
    pub ipv6: bool,
    pub revisions: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NetworkSnapshot {
    pub identity: NetworkIdentity,
    pub interfaces: Vec<InterfaceSnapshot>,
    pub services: Vec<NetworkService>,
    #[serde(rename = "scopedDns")]
    pub scoped_dns: bool,
    pub ports: ProxyPorts,
    pub routes: RouteFacts,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NetworkModelError {
    JsonEncoding,
}

impl std::fmt::Display for NetworkModelError {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::JsonEncoding => output.write_str("network model value could not be encoded"),
        }
    }
}

impl std::error::Error for NetworkModelError {}

pub fn network_identity(
    input: &NetworkIdentityInput,
) -> Result<NetworkIdentity, NetworkModelError> {
    let mac = normalize_mac(&input.gateway_mac);
    let identity = if mac.is_empty() || input.service_id.is_empty() {
        None
    } else {
        Some((
            input.kind,
            input.service_id.as_str(),
            mac.as_str(),
            ssid_for_identity(input),
        ))
    };
    let key = match identity {
        Some(identity) => short_json_hash(&identity)?,
        None => "unknown".to_owned(),
    };
    let path = short_json_hash(&(
        input.kind,
        input.service_id.as_str(),
        input.interface.as_str(),
        input.gateway.as_str(),
        mac.as_str(),
        input.ssid.as_str(),
    ))?;
    let mut label = input.kind.label().to_owned();
    if key != "unknown" {
        label.push_str(" · ");
        label.push_str(&key[..6]);
    }
    Ok(NetworkIdentity {
        key,
        kind: input.kind,
        label,
        path,
        evidence: if mac.is_empty() {
            NetworkEvidence::Unknown
        } else if !input.ssid.is_empty() {
            NetworkEvidence::SsidAndGatewayMac
        } else {
            NetworkEvidence::GatewayMac
        },
    })
}

pub fn route_facts(
    primary_interface: Option<String>,
    primary_service: Option<String>,
    gateway_present: bool,
    ipv6: bool,
    routes: &[RouteRevisionInput],
) -> Result<RouteFacts, NetworkModelError> {
    let mut revisions = BTreeMap::new();
    for route in routes {
        revisions.insert(route.tag.clone(), short_json_hash(&route.route)?);
    }
    Ok(RouteFacts {
        primary_interface,
        primary_service,
        gateway_present,
        ipv6,
        revisions,
    })
}

pub fn snapshot(
    identity: NetworkIdentity,
    interfaces: Vec<InterfaceSnapshot>,
    services: Vec<NetworkService>,
    scoped_dns: bool,
    ports: ProxyPorts,
    routes: RouteFacts,
) -> NetworkSnapshot {
    NetworkSnapshot {
        identity,
        interfaces,
        services,
        scoped_dns,
        ports,
        routes,
    }
}

fn ssid_for_identity(input: &NetworkIdentityInput) -> &str {
    if input.kind == AccessNetworkKind::Wifi {
        &input.ssid
    } else {
        ""
    }
}

fn normalize_mac(value: &str) -> String {
    let lower = value.to_ascii_lowercase();
    let parts = lower.split(':').collect::<Vec<_>>();
    let valid = parts.len() == 6
        && parts.iter().all(|part| {
            (1..=2).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_hexdigit())
        });
    if !valid {
        return String::new();
    }
    let normalized = parts
        .iter()
        .map(|part| format!("{part:0>2}"))
        .collect::<Vec<_>>()
        .join(":");
    if matches!(
        normalized.as_str(),
        "00:00:00:00:00:00" | "02:00:00:00:00:00"
    ) {
        String::new()
    } else {
        normalized
    }
}

fn short_json_hash<T: Serialize>(value: &T) -> Result<String, NetworkModelError> {
    let encoded = serde_json::to_vec(value).map_err(|_| NetworkModelError::JsonEncoding)?;
    let digest = sha256(&encoded);
    let mut result = String::with_capacity(24);
    for byte in &digest[..12] {
        use std::fmt::Write;
        write!(&mut result, "{byte:02x}").expect("writing to String cannot fail");
    }
    Ok(result)
}

fn sha256(input: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut message = input.to_vec();
    let bit_len = (message.len() as u64) * 8;
    message.push(0x80);
    while (message.len() + 8) % 64 != 0 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());

    let mut state = [
        0x6a09e667u32,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ];
    for chunk in message.chunks_exact(64) {
        let mut words = [0u32; 64];
        for (index, word) in words[..16].iter_mut().enumerate() {
            let offset = index * 4;
            *word = u32::from_be_bytes([
                chunk[offset],
                chunk[offset + 1],
                chunk[offset + 2],
                chunk[offset + 3],
            ]);
        }
        for index in 16..64 {
            let small_sigma0 = words[index - 15].rotate_right(7)
                ^ words[index - 15].rotate_right(18)
                ^ (words[index - 15] >> 3);
            let small_sigma1 = words[index - 2].rotate_right(17)
                ^ words[index - 2].rotate_right(19)
                ^ (words[index - 2] >> 10);
            words[index] = words[index - 16]
                .wrapping_add(small_sigma0)
                .wrapping_add(words[index - 7])
                .wrapping_add(small_sigma1);
        }
        let mut working = state;
        for index in 0..64 {
            let big_sigma1 = working[4].rotate_right(6)
                ^ working[4].rotate_right(11)
                ^ working[4].rotate_right(25);
            let choose = (working[4] & working[5]) ^ ((!working[4]) & working[6]);
            let temp1 = working[7]
                .wrapping_add(big_sigma1)
                .wrapping_add(choose)
                .wrapping_add(K[index])
                .wrapping_add(words[index]);
            let big_sigma0 = working[0].rotate_right(2)
                ^ working[0].rotate_right(13)
                ^ working[0].rotate_right(22);
            let majority =
                (working[0] & working[1]) ^ (working[0] & working[2]) ^ (working[1] & working[2]);
            let temp2 = big_sigma0.wrapping_add(majority);
            working[7] = working[6];
            working[6] = working[5];
            working[5] = working[4];
            working[4] = working[3].wrapping_add(temp1);
            working[3] = working[2];
            working[2] = working[1];
            working[1] = working[0];
            working[0] = temp1.wrapping_add(temp2);
        }
        for index in 0..8 {
            state[index] = state[index].wrapping_add(working[index]);
        }
    }
    let mut output = [0u8; 32];
    for (index, word) in state.iter().enumerate() {
        output[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_uses_gateway_mac_and_wifi_ssid_without_persisting_raw_values() {
        let input = NetworkIdentityInput {
            kind: AccessNetworkKind::Wifi,
            service_id: "service".into(),
            interface: "en0".into(),
            gateway: "192.0.2.1".into(),
            gateway_mac: "a:b:c:d:e:f".into(),
            ssid: "home".into(),
        };
        let identity = network_identity(&input).expect("fixed strings serialize");
        assert_eq!(identity.evidence, NetworkEvidence::SsidAndGatewayMac);
        assert_eq!(identity.key.len(), 24);
        assert!(!identity.label.contains("home"));
        assert!(!identity.path.contains("192.0.2.1"));
    }

    #[test]
    fn service_snapshot_derives_legacy_capabilities() {
        let service = service_snapshot(NetworkServiceInput {
            id: "wifi".into(),
            name: String::new(),
            primary: true,
            ipv4_active: true,
            ipv6_active: false,
            enabled: true,
            vpn: false,
            has_proxy_protocol: true,
            has_dns_protocol: true,
            proxies: vec![],
            proxy_auto_config: true,
            proxy_auto_discovery: false,
            dns: vec!["127.0.0.1".into()],
            dns_port: 28_153,
            network_dns: vec![],
        });
        assert_eq!(service.name, "wifi");
        assert!(service.connected && service.can_proxy && service.can_dns);
        assert_eq!(service.proxies, vec!["PAC"]);
    }

    #[test]
    fn route_facts_keep_the_last_revision_for_duplicate_tags() {
        let facts = route_facts(
            Some("en0".into()),
            Some("service".into()),
            true,
            false,
            &[
                RouteRevisionInput {
                    tag: "default".into(),
                    route: serde_json::json!({"tag":"default","address":"one"}),
                },
                RouteRevisionInput {
                    tag: "default".into(),
                    route: serde_json::json!({"tag":"default","address":"two"}),
                },
            ],
        )
        .expect("fixed route rows serialize");
        assert_eq!(facts.revisions.len(), 1);
        assert_ne!(facts.revisions["default"], "");
    }
}

/// Produces a device-local correlation ID for a stable, pre-normalized record
/// about the underlying network, never from a VPN exit. The caller supplies a
/// persistent per-device random key and must not persist the raw record.
pub fn guarded_start_network_fingerprint(
    device_key: &[u8; 32],
    stable_network_record: &[u8],
) -> Option<String> {
    if stable_network_record.is_empty() || stable_network_record.len() > 4096 {
        return None;
    }
    use std::fmt::Write as _;
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, device_key);
    let mut mac = ring::hmac::Context::with_key(&key);
    mac.update(b"bez-guarded-start-underlying-network-v1\0");
    mac.update(stable_network_record);
    let tag = mac.sign();
    let mut encoded = String::with_capacity(64);
    for byte in tag.as_ref() {
        write!(encoded, "{byte:02x}").expect("writing to a String cannot fail");
    }
    Some(encoded)
}

#[cfg(test)]
mod guarded_start_network_tests {
    use super::guarded_start_network_fingerprint as fingerprint;

    #[test]
    fn stable_within_one_device_but_not_across_devices_or_networks() {
        let home = fingerprint(&[1; 32], b"private local network record").unwrap();
        assert_eq!(home.len(), 64);
        assert_eq!(
            Some(home.clone()),
            fingerprint(&[1; 32], b"private local network record")
        );
        assert_ne!(
            Some(home.clone()),
            fingerprint(&[2; 32], b"private local network record")
        );
        assert_ne!(Some(home), fingerprint(&[1; 32], b"other local network"));
        assert!(fingerprint(&[1; 32], b"").is_none());
    }
}
