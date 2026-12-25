//! What to set up, from the settings and what Tailscale says. Computing only.
use super::*;

pub(super) fn default_prefixes() -> Vec<String> {
    vec!["203.0.113.1/32".into()]
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientConfig {
    pub gateway: String,
    #[serde(default = "default_prefixes")]
    pub prefixes: Vec<String>,
    pub domains: Vec<String>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ClientPlatform {
    Macos,
    Windows,
    Linux,
}
impl ClientPlatform {
    pub(super) fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::Macos
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::Linux
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Peer {
    pub id: String,
    pub addresses: Vec<String>,
    pub primary_routes: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub online: bool,
    pub active: bool,
    pub current_address: String,
    pub relay: String,
    pub peer_relay: String,
}
impl Peer {
    pub fn connection_type(&self) -> &str {
        if !self.active {
            "idle"
        } else if !self.current_address.is_empty() {
            "direct"
        } else if !self.peer_relay.is_empty() {
            "peer-relay"
        } else if !self.relay.is_empty() {
            "derp"
        } else {
            "unknown"
        }
    }
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub backend_state: String,
    pub accept_routes: bool,
    pub peers: Vec<Peer>,
    pub self_id: String,
}
pub(super) fn strings(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}
pub(super) fn string(value: Option<&Value>) -> String {
    value.and_then(Value::as_str).unwrap_or_default().into()
}
impl Observation {
    pub fn from_json(status: &Value, prefs: &Value) -> Result<Self, String> {
        let backend_state = status
            .get("BackendState")
            .and_then(Value::as_str)
            .ok_or("Tailscale status does not contain BackendState")?
            .to_owned();
        let accept_routes = prefs
            .get("RouteAll")
            .and_then(Value::as_bool)
            .ok_or("Tailscale preferences do not contain RouteAll")?;
        let peers = status
            .get("Peer")
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|m| m.values())
            .map(|p| Peer {
                id: string(p.get("ID")),
                addresses: strings(p.get("TailscaleIPs")),
                primary_routes: strings(p.get("PrimaryRoutes")),
                allowed_ips: strings(p.get("AllowedIPs")),
                online: p.get("Online").and_then(Value::as_bool).unwrap_or(false),
                active: p.get("Active").and_then(Value::as_bool).unwrap_or(false),
                current_address: string(p.get("CurAddr")),
                relay: string(p.get("Relay")),
                peer_relay: string(p.get("PeerRelay")),
            })
            .collect();
        Ok(Self {
            backend_state,
            accept_routes,
            peers,
            self_id: string(status.get("Self").and_then(|s| s.get("ID"))),
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResolverFile {
    pub path: String,
    pub contents: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientPlan {
    pub ready: bool,
    pub blockers: Vec<String>,
    pub gateway: String,
    pub gateway_id: String,
    pub connection_type: String,
    pub prefixes: Vec<String>,
    pub domains: Vec<String>,
    pub enable_route_acceptance: bool,
    pub resolvers: Vec<ResolverFile>,
    pub nrpt_namespaces: Vec<String>,
    pub scope: String,
}
pub(super) fn tailnet_ip(value: &str) -> Result<Ipv4Addr, String> {
    let ip: Ipv4Addr = value
        .parse()
        .map_err(|_| "gateway must be a literal Tailscale IPv4 address")?;
    let n = u32::from(ip);
    if n & 0xffc00000 != u32::from(Ipv4Addr::new(100, 64, 0, 0)) {
        return Err("gateway must be in Tailscale 100.64.0.0/10".into());
    }
    Ok(ip)
}
pub(super) fn normalize_prefixes(prefixes: &[String]) -> Result<Vec<String>, String> {
    if prefixes.is_empty() {
        return Err("at least one Smart synthetic prefix is required".into());
    }
    let mut result = BTreeSet::new();
    for prefix in prefixes {
        if !matches!(prefix.as_str(), "203.0.113.1/32" | "198.18.0.0/15") {
            return Err(format!(
                "unsupported Smart prefix {prefix}; default/LAN routes are never managed"
            ));
        }
        result.insert(prefix.clone());
    }
    Ok(result.into_iter().collect())
}
pub(super) fn normalize_domains(domains: &[String]) -> Result<Vec<String>, String> {
    if domains.is_empty() || domains.len() > 2048 {
        return Err("between 1 and 2048 explicit Smart domains are required".into());
    }
    let mut result = BTreeSet::new();
    for domain in domains {
        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let d = d
            .strip_prefix("domain:")
            .or_else(|| d.strip_prefix("full:"))
            .unwrap_or(&d);
        let d = d.strip_prefix("*.").unwrap_or(d);
        if d.is_empty()
            || d.len() > 253
            || !d.is_ascii()
            || d.split('.').any(|l| {
                l.is_empty()
                    || l.len() > 63
                    || l.starts_with('-')
                    || l.ends_with('-')
                    || !l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
        {
            return Err(format!("invalid Smart domain {domain:?}"));
        }
        if ["localhost", "local", "lan", "ts.net"]
            .iter()
            .any(|reserved| {
                d == *reserved || d.strip_suffix(reserved).is_some_and(|p| p.ends_with('.'))
            })
        {
            return Err(format!(
                "reserved local/control domain {d} must keep its current DNS owner"
            ));
        }
        result.insert(d.to_owned());
    }
    Ok(result.into_iter().collect())
}
pub fn client_plan_with_infrastructure(
    config: &ClientConfig,
    observation: &Observation,
    platform: ClientPlatform,
    infrastructure: &crate::model::infrastructure::InfrastructureConfig,
) -> Result<ClientPlan, String> {
    let plan = client_plan(config, observation, platform)?;
    for domain in &plan.domains {
        if infrastructure
            .routing
            .protected_control_domains
            .iter()
            .any(|reserved| {
                let reserved = reserved.trim().trim_end_matches('.').to_ascii_lowercase();
                domain == &reserved
                    || domain.ends_with(&format!(".{reserved}"))
                    || reserved.ends_with(&format!(".{domain}"))
            })
        {
            return Err("configured control domain must keep its current DNS owner".into());
        }
    }
    Ok(plan)
}

pub fn client_plan(
    config: &ClientConfig,
    observation: &Observation,
    platform: ClientPlatform,
) -> Result<ClientPlan, String> {
    let gateway = tailnet_ip(&config.gateway)?.to_string();
    let prefixes = normalize_prefixes(&config.prefixes)?;
    let domains = normalize_domains(&config.domains)?;
    let mut blockers = Vec::new();
    if observation.backend_state != "Running" {
        blockers.push(format!(
            "Tailscale is {}; connect the existing authenticated profile first",
            observation.backend_state
        ));
    }
    if observation.self_id.is_empty() {
        blockers.push("Tailscale has no authenticated device identity".into());
    }
    let peer = observation
        .peers
        .iter()
        .find(|p| p.addresses.contains(&gateway));
    if let Some(peer) = peer {
        if !peer.online {
            blockers.push("selected Smart gateway is offline".into());
        }
        for prefix in &prefixes {
            // An exit default in AllowedIPs does not prove a selective route.
            if !peer.primary_routes.contains(prefix) {
                blockers.push(format!(
                    "gateway does not own approved subnet route {prefix}"
                ));
            }
        }
    } else {
        blockers.push("selected gateway is not a visible Tailscale peer".into());
    }
    if platform == ClientPlatform::Linux {
        blockers.push("client DNS lifecycle is supported on macOS and Windows; use the gateway command on Linux".into());
    }
    let resolvers = if platform == ClientPlatform::Macos {
        domains
            .iter()
            .map(|d| ResolverFile {
                path: format!("{RESOLVER_PREFIX}{}", &hex_hash(d.as_bytes())[..20]),
                contents: format!(
                    "# {OWNER}\ndomain {d}\nnameserver {gateway}\nport 53\nsearch_order 101000\n"
                ),
            })
            .collect()
    } else {
        Vec::new()
    };
    let nrpt_namespaces = if platform == ClientPlatform::Windows {
        domains
            .iter()
            .flat_map(|d| [format!(".{d}"), d.clone()])
            .collect()
    } else {
        Vec::new()
    };
    Ok(ClientPlan {
        ready: blockers.is_empty(), blockers, gateway,
        gateway_id: peer.map(|p| p.id.clone()).unwrap_or_default(),
        connection_type: peer.map(|p| p.connection_type().to_owned()).unwrap_or_else(|| "unknown".into()),
        prefixes, domains, enable_route_acceptance: !observation.accept_routes,
        resolvers, nrpt_namespaces,
        scope: "Selected DNS names over approved Smart subnets; TLS TCP/443. Independent DNS and IP literals can bypass DNS steering.".into(),
    })
}
