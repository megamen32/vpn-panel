//! Typed infrastructure inputs shared with the TypeScript service.
//! Parsing and catalog construction are pure; file access belongs to adapters.

use super::endpoints::{
    canonical_endpoint_id_in, Endpoint, EndpointAvailability, EndpointId, EndpointInput,
    EndpointMetadata, EndpointRole,
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct AppInfrastructure {
    pub public_base_url: String,
    pub fixed_client_login: String,
    pub happ_provider_code: String,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct EndpointCatalog {
    pub retired_endpoint_ids: Vec<String>,
    pub endpoint_order: Vec<String>,
    pub mobile_relay_endpoint_order: Vec<String>,
    pub diagnostic_endpoint_order: Vec<String>,
    pub legacy_fallback_endpoint_order: Vec<String>,
    pub subscription_endpoint_order: Vec<String>,
    pub macos_direct_endpoint_order: Vec<String>,
    pub macos_relay_fallback_order: Vec<String>,
}

impl EndpointCatalog {
    pub fn is_user_facing(&self, id: &str) -> bool {
        self.endpoint_order.iter().any(|value| value == id)
    }

    pub fn is_subscription(&self, id: &str) -> bool {
        self.subscription_endpoint_order
            .iter()
            .any(|value| value == id)
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct RoutingInfrastructure {
    pub direct_domains: Vec<String>,
    pub direct_suffixes: Vec<String>,
    pub protected_control_domains: Vec<String>,
    pub tailscale_gateway: Option<String>,
    pub control_direct_cidrs: Vec<String>,
    pub home_network: Option<HomeNetwork>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HomeNetwork {
    pub probe_address: String,
    pub cidr: String,
    pub gateway: String,
}

impl HomeNetwork {
    pub fn matches(&self, address: &str, gateway: &str) -> bool {
        if gateway != self.gateway {
            return false;
        }
        let Some((network, prefix)) = self.cidr.split_once('/') else {
            return false;
        };
        let (Ok(address), Ok(network), Ok(prefix)) = (
            address.parse::<std::net::Ipv4Addr>(),
            network.parse::<std::net::Ipv4Addr>(),
            prefix.parse::<u32>(),
        ) else {
            return false;
        };
        if prefix > 32 {
            return false;
        }
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        u32::from(address) & mask == u32::from(network) & mask
    }
}

fn valid_cidr(value: &str) -> bool {
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    let (Ok(address), Ok(prefix)) = (address.parse::<std::net::IpAddr>(), prefix.parse::<u32>())
    else {
        return false;
    };
    prefix <= if address.is_ipv4() { 32 } else { 128 }
}

/// Credentials such as clientId are deliberately not deserialized into this model.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct InfrastructureEndpoint {
    pub id: EndpointId,
    #[serde(flatten)]
    pub metadata: EndpointMetadata,
    #[serde(default)]
    pub client_via: Option<EndpointId>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct InfrastructureConfig {
    pub version: u32,
    #[serde(default)]
    pub app: AppInfrastructure,
    #[serde(default)]
    pub catalog: EndpointCatalog,
    pub vps_registry: Vec<InfrastructureEndpoint>,
    #[serde(default)]
    pub routing: RoutingInfrastructure,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InfrastructureError {
    InvalidJson,
    UnsupportedVersion,
    InvalidEndpoint,
    DuplicateEndpoint,
    UnknownRelay,
    RelayCycle,
    InvalidDomain,
    InvalidNetwork,
}

impl fmt::Display for InfrastructureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidJson => "infrastructure configuration is not valid JSON",
            Self::UnsupportedVersion => "unsupported infrastructure configuration version",
            Self::InvalidEndpoint => "infrastructure endpoint is invalid",
            Self::DuplicateEndpoint => "infrastructure endpoint IDs must be unique",
            Self::UnknownRelay => "infrastructure relay references an unknown endpoint",
            Self::RelayCycle => "infrastructure relay graph contains a cycle",
            Self::InvalidDomain => "infrastructure routing contains an invalid domain",
            Self::InvalidNetwork => "infrastructure routing contains an invalid network",
        })
    }
}

impl std::error::Error for InfrastructureError {}

impl InfrastructureConfig {
    pub fn from_json(bytes: &[u8]) -> Result<Self, InfrastructureError> {
        let config: Self =
            serde_json::from_slice(bytes).map_err(|_| InfrastructureError::InvalidJson)?;
        config.validate()?;
        Ok(config)
    }

    /// The public example is the only configuration compiled into the binary.
    pub fn example() -> Result<Self, InfrastructureError> {
        Self::from_json(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../../config/infrastructure.example.json"
        )))
    }

    pub fn validate(&self) -> Result<(), InfrastructureError> {
        if self.version != 1 {
            return Err(InfrastructureError::UnsupportedVersion);
        }
        let mut ids = BTreeSet::new();
        for entry in &self.vps_registry {
            if !ids.insert(entry.id.clone()) {
                return Err(InfrastructureError::DuplicateEndpoint);
            }
        }
        let links: BTreeMap<_, _> = self
            .vps_registry
            .iter()
            .map(|entry| (&entry.id, entry.client_via.as_ref()))
            .collect();
        for entry in &self.vps_registry {
            let mut visited = BTreeSet::new();
            let mut current = Some(&entry.id);
            while let Some(id) = current {
                if !visited.insert(id) {
                    return Err(InfrastructureError::RelayCycle);
                }
                current = *links.get(id).ok_or(InfrastructureError::UnknownRelay)?;
            }
        }
        self.endpoint_registry()?;
        if self
            .routing
            .control_direct_cidrs
            .iter()
            .any(|value| !valid_cidr(value))
        {
            return Err(InfrastructureError::InvalidNetwork);
        }
        if let Some(home) = &self.routing.home_network {
            if home.probe_address.parse::<std::net::Ipv4Addr>().is_err()
                || home.gateway.parse::<std::net::Ipv4Addr>().is_err()
                || !valid_cidr(&home.cidr)
                || !home
                    .cidr
                    .split_once('/')
                    .is_some_and(|(address, _)| address.parse::<std::net::Ipv4Addr>().is_ok())
            {
                return Err(InfrastructureError::InvalidNetwork);
            }
        }
        for domain in self
            .routing
            .direct_domains
            .iter()
            .chain(&self.routing.direct_suffixes)
            .chain(&self.routing.protected_control_domains)
        {
            if domain.trim().is_empty()
                || domain.len() > 253
                || !domain.is_ascii()
                || domain.split('.').any(|label| {
                    label.is_empty()
                        || label.len() > 63
                        || label.starts_with('-')
                        || label.ends_with('-')
                        || !label
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                })
            {
                return Err(InfrastructureError::InvalidDomain);
            }
        }
        Ok(())
    }

    pub fn endpoint_registry(&self) -> Result<Vec<Endpoint>, InfrastructureError> {
        let relays: BTreeSet<_> = self
            .vps_registry
            .iter()
            .filter_map(|entry| entry.client_via.as_ref())
            .collect();
        self.vps_registry
            .iter()
            .map(|entry| {
                let mut roles = BTreeSet::from([EndpointRole::Exit]);
                if relays.contains(&entry.id) {
                    roles.insert(EndpointRole::Relay);
                }
                Endpoint::from_input(EndpointInput {
                    id: entry.id.clone(),
                    metadata: entry.metadata.clone(),
                    roles,
                    availability: EndpointAvailability::Unknown,
                    relay_via: entry.client_via.clone(),
                })
                .map_err(|_| InfrastructureError::InvalidEndpoint)
            })
            .collect()
    }

    pub fn canonical_endpoint_id(&self, value: Option<&str>) -> Option<EndpointId> {
        canonical_endpoint_id_in(value, &self.endpoint_registry().ok()?)
    }
}
