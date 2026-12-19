//! Pure compiler for a standalone Full TUN candidate on Windows.

use serde_json::{json, Value};
use std::fmt;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransportProof {
    pub ipv4_tcp: bool,
    pub ipv4_udp: bool,
    pub ipv6_tcp: bool,
    pub ipv6_udp: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FullTunRequest {
    pub socks_port: u16,
    pub upstream: IpAddr,
    pub control_plane: Vec<IpAddr>,
    pub transport: TransportProof,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FullTunError {
    InvalidSocksPort,
    InvalidExclusion(IpAddr),
    UnverifiedTransport(Vec<&'static str>),
}

impl fmt::Display for FullTunError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{self:?}")
    }
}
impl std::error::Error for FullTunError {}

/// Emits a sing-box 1.13 candidate, not an activation receipt. The caller must
/// obtain its transport observations from the current owned SOCKS path; an old
/// probe or a new connection to an arbitrary localhost port is not evidence.
pub fn compile(request: &FullTunRequest) -> Result<Value, FullTunError> {
    if request.socks_port == 0 {
        return Err(FullTunError::InvalidSocksPort);
    }
    let missing: Vec<_> = [
        ("ipv4_tcp", request.transport.ipv4_tcp),
        ("ipv4_udp", request.transport.ipv4_udp),
        ("ipv6_tcp", request.transport.ipv6_tcp),
        ("ipv6_udp", request.transport.ipv6_udp),
    ]
    .into_iter()
    .filter_map(|(name, confirmed)| (!confirmed).then_some(name))
    .collect();
    if !missing.is_empty() {
        return Err(FullTunError::UnverifiedTransport(missing));
    }
    let exact = std::iter::once(request.upstream)
        .chain(request.control_plane.iter().copied())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .map(exclusion_host_route)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({
        "log": {"level": "warn"},
        "inbounds": [{
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "Bez Full TUN",
            "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
            "auto_route": true,
            "strict_route": true,
            "route_address": ["0.0.0.0/0", "::/0"],
            "route_exclude_address": exact,
            "stack": "system"
        }],
        "outbounds": [{
            "type": "socks",
            "tag": "bez-xray",
            "server": "127.0.0.1",
            "server_port": request.socks_port,
            "version": "5"
        }],
        "dns": {
            "servers": [{
                "type": "https",
                "tag": "full-dns",
                "server": "1.1.1.1",
                "tls": {"server_name": "cloudflare-dns.com"},
                "detour": "bez-xray"
            }],
            "final": "full-dns"
        },
        "route": {
            "auto_detect_interface": true,
            "final": "bez-xray",
            "rules": [{"inbound": ["tun-in"], "port": [53], "action": "hijack-dns"}]
        }
    }))
}

fn exclusion_host_route(address: IpAddr) -> Result<String, FullTunError> {
    let invalid = address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        || match address {
            IpAddr::V4(ip) => ip.is_broadcast() || ip.is_link_local(),
            IpAddr::V6(ip) => ip.to_ipv4_mapped().is_some() || ip.segments()[0] & 0xffc0 == 0xfe80,
        };
    if invalid {
        return Err(FullTunError::InvalidExclusion(address));
    }
    let prefix = if address.is_ipv4() { 32 } else { 128 };
    Ok(format!("{address}/{prefix}"))
}
