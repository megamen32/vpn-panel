use serde::{Deserialize, Serialize};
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
        Ok(Self {
            edge: HostsEdge::parse(edge)?,
            address: address
                .parse()
                .map_err(|_| HostsPlanError::InvalidIpv4Address {
                    value: address.to_owned(),
                })?,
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
            Self::InvalidMarkers => {
                formatter.write_str("hosts block markers must differ and be non-empty")
            }
        }
    }
}

impl std::error::Error for HostsPlanError {}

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
