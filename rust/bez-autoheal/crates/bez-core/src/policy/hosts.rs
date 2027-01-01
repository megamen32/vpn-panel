use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use std::net::Ipv4Addr;

pub const HOSTS_BLOCK_BEGIN: &str = "# >>> bez vpn2 sni hosts >>>";
pub const HOSTS_BLOCK_END: &str = "# <<< bez vpn2 sni hosts <<<";

/// Domains pinned by the legacy macOS hosts helper.
///
/// Keep this order stable. The old helper emitted one line per item in this
/// order, and the order is part of the preview and generated hosts block.
pub const CANONICAL_HOSTS_DOMAINS: &[&str] = &[
    "openai.com",
    "www.openai.com",
    "chatgpt.com",
    "www.chatgpt.com",
    "api.openai.com",
    "auth.openai.com",
    "platform.openai.com",
    "status.openai.com",
    "help.openai.com",
    "claude.ai",
    "www.claude.ai",
    "claude.com",
    "anthropic.com",
    "www.anthropic.com",
    "console.anthropic.com",
    "platform.claude.com",
    "api.anthropic.com",
    "statsig.anthropic.com",
    "s-cdn.anthropic.com",
    "assets-proxy.anthropic.com",
    "a.claude.ai",
    "status.anthropic.com",
    "cdn.auth0.com",
    "cdn.platform.openai.com",
    "codex-cloud-backend.chatgpt.com",
    "ws.chatgpt.com",
];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum HostsEdge {
    Vpn2,
    Vusa,
    Fin,
}

impl HostsEdge {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vpn2 => "vpn2",
            Self::Vusa => "vusa",
            Self::Fin => "fin",
        }
    }

    pub fn parse(value: &str) -> Result<Self, HostsPlanError> {
        match value {
            "vpn2" => Ok(Self::Vpn2),
            "vusa" => Ok(Self::Vusa),
            "fin" => Ok(Self::Fin),
            _ => Err(HostsPlanError::UnsupportedEdge {
                value: value.to_owned(),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostsInput {
    pub edge: HostsEdge,
    pub address: Ipv4Addr,
}

impl HostsInput {
    pub fn parse(edge: &str, address: &str) -> Result<Self, HostsPlanError> {
        let address = address
            .parse()
            .map_err(|_| HostsPlanError::InvalidIpv4Address {
                value: address.to_owned(),
            })?;
        if is_documentation_ipv4(address) {
            return Err(HostsPlanError::PlaceholderIpv4Address {
                value: address.to_string(),
            });
        }
        Ok(Self {
            edge: HostsEdge::parse(edge)?,
            address,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostsRecord {
    pub address: Ipv4Addr,
    pub domain: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostsPlan {
    pub edge: HostsEdge,
    pub records: Vec<HostsRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostsPlanError {
    UnsupportedEdge { value: String },
    InvalidIpv4Address { value: String },
    PlaceholderIpv4Address { value: String },
    NoSubscriptionAddress { edge: String },
    InvalidMarkers,
}

impl fmt::Display for HostsPlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedEdge { value } => {
                write!(formatter, "unsupported hosts edge: {value}")
            }
            Self::InvalidIpv4Address { value } => {
                write!(formatter, "invalid IPv4 hosts address: {value}")
            }
            Self::PlaceholderIpv4Address { value } => {
                write!(
                    formatter,
                    "documentation IPv4 address is not allowed in hosts: {value}"
                )
            }
            Self::NoSubscriptionAddress { edge } => {
                write!(
                    formatter,
                    "subscription has no public IPv4 address for hosts edge: {edge}"
                )
            }
            Self::InvalidMarkers => {
                formatter.write_str("hosts block markers must differ and be non-empty")
            }
        }
    }
}

impl std::error::Error for HostsPlanError {}

fn is_documentation_ipv4(address: Ipv4Addr) -> bool {
    address.octets()[0..3] == [192, 0, 2]
}

fn edge_tag_matches(edge: HostsEdge, tag: &str) -> bool {
    let tag = tag.to_ascii_lowercase();
    let parts = tag.split(['-', '_', '.']).collect::<Vec<_>>();
    match edge {
        HostsEdge::Vpn2 => parts.iter().any(|part| *part == "vpn2" || *part == "de"),
        HostsEdge::Vusa => parts.iter().any(|part| *part == "vusa" || *part == "us"),
        HostsEdge::Fin => parts
            .iter()
            .any(|part| *part == "fin" || *part == "fi" || *part == "finland"),
    }
}

fn subscription_server_address(outbound: &Value) -> Option<&str> {
    outbound
        .get("settings")
        .and_then(|settings| settings.get("vnext"))
        .and_then(Value::as_array)
        .and_then(|vnext| vnext.first())
        .and_then(|server| server.get("address"))
        .and_then(Value::as_str)
        .or_else(|| {
            outbound
                .get("settings")
                .and_then(|settings| settings.get("address"))
                .and_then(Value::as_str)
        })
        .or_else(|| outbound.get("server").and_then(Value::as_str))
}

/// Resolve the hosts edge from the endpoint addresses delivered in a subscription.
/// Build-time infrastructure is deliberately not consulted here.
pub fn hosts_address_from_subscription(
    config: &Value,
    edge: &str,
) -> Result<Ipv4Addr, HostsPlanError> {
    let edge = HostsEdge::parse(edge)?;
    let address = config
        .get("outbounds")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|outbound| {
            outbound
                .get("tag")
                .and_then(Value::as_str)
                .is_some_and(|tag| edge_tag_matches(edge, tag))
        })
        .filter_map(subscription_server_address)
        .find_map(|value| {
            let address = value.parse::<Ipv4Addr>().ok()?;
            (!address.is_unspecified()
                && !address.is_private()
                && !address.is_loopback()
                && !address.is_link_local()
                && !address.is_multicast()
                && !address.is_broadcast()
                && !is_documentation_ipv4(address))
            .then_some(address)
        });
    address.ok_or_else(|| HostsPlanError::NoSubscriptionAddress {
        edge: edge.as_str().to_owned(),
    })
}

pub fn hosts_plan(input: HostsInput) -> HostsPlan {
    HostsPlan {
        edge: input.edge,
        records: CANONICAL_HOSTS_DOMAINS
            .iter()
            .map(|domain| HostsRecord {
                address: input.address,
                domain: (*domain).to_owned(),
            })
            .collect(),
    }
}

pub fn render_hosts_block(
    plan: &HostsPlan,
    begin: &str,
    end: &str,
) -> Result<String, HostsPlanError> {
    if begin.is_empty() || end.is_empty() || begin == end {
        return Err(HostsPlanError::InvalidMarkers);
    }

    let mut lines = vec![
        begin.to_owned(),
        format!("# OpenAI/Claude via {} Xray SNI edge", plan.edge.as_str()),
    ];
    lines.extend(
        plan.records
            .iter()
            .map(|record| format!("{}\t{}", record.address, record.domain)),
    );
    lines.push("# IPv4-mapped IPv6 follows selected SNI edge".to_owned());
    lines.extend(
        plan.records
            .iter()
            .map(|record| format!("::ffff:{}\t{}", record.address, record.domain)),
    );
    lines.push(end.to_owned());
    Ok(format!("{}\n", lines.join("\n")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn subscription_address_is_the_only_runtime_hosts_input() {
        let config = json!({
            "outbounds": [
                {"tag": "de-direct", "protocol": "vless",
                 "settings": {"vnext": [{"address": "198.51.100.42"}]}},
                {"tag": "us-xhttp-h2", "protocol": "vless",
                 "settings": {"vnext": [{"address": "203.0.113.42"}]}}
            ]
        });

        let address = hosts_address_from_subscription(&config, "vpn2").unwrap();
        let block = render_hosts_block(
            &hosts_plan(HostsInput {
                edge: HostsEdge::Vpn2,
                address,
            }),
            HOSTS_BLOCK_BEGIN,
            HOSTS_BLOCK_END,
        )
        .unwrap();

        assert!(block.contains("198.51.100.42\tchatgpt.com"));
        assert!(!block.contains("192.0.2."));
    }

    #[test]
    fn documentation_address_is_never_accepted_for_hosts() {
        let config = json!({
            "outbounds": [
                {"tag": "de-direct", "protocol": "vless",
                 "settings": {"vnext": [{"address": "192.0.2.42"}]}}
            ]
        });

        assert!(matches!(
            hosts_address_from_subscription(&config, "vpn2"),
            Err(HostsPlanError::NoSubscriptionAddress { .. })
        ));
        assert!(matches!(
            HostsInput::parse("vpn2", "192.0.2.42"),
            Err(HostsPlanError::PlaceholderIpv4Address { .. })
        ));
    }
}
