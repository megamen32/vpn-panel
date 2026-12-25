use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// Stable legacy identities and additional operator-defined endpoint names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EndpointId {
    Vpn2,
    Vusa,
    Finland,
    Custom(String),
}

impl EndpointId {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Vpn2 => "vpn2",
            Self::Vusa => "vusa",
            Self::Finland => "finland",
            Self::Custom(value) => value,
        }
    }

    pub fn from_name(name: &str) -> Result<Self, EndpointError> {
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return Err(EndpointError::InvalidIdentifier);
        }
        Ok(match name {
            "vpn2" => Self::Vpn2,
            "vusa" => Self::Vusa,
            "finland" => Self::Finland,
            other => Self::Custom(other.to_owned()),
        })
    }
}

impl Serialize for EndpointId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for EndpointId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::from_name(&value).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for EndpointId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A configured endpoint can provide an exit, relay traffic, or both.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum EndpointRole {
    Relay,
    Exit,
}

/// Availability is deliberately a fact supplied by an adapter or probe.
/// The catalog itself starts with `Unknown` and never invents a health result.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EndpointAvailability {
    Unknown,
    Available,
    Unavailable,
}

impl EndpointAvailability {
    pub const fn is_available(self) -> bool {
        matches!(self, Self::Available)
    }
}

/// Non-secret metadata copied from the legacy VPS registry.
///
/// The legacy `clientId` is intentionally absent. It is a credential-owned
/// field and belongs to the P05 configuration model.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EndpointMetadata {
    pub label: String,
    pub domain: String,
    #[serde(alias = "publicIp")]
    pub public_ip: String,
    pub endpoint: String,
    #[serde(alias = "xrayConfigPath")]
    pub xray_config_path: String,
    #[serde(alias = "realityPort")]
    pub reality_port: u16,
    #[serde(alias = "realityBind")]
    pub reality_bind: String,
    #[serde(alias = "nginxStream")]
    pub nginx_stream: bool,
    #[serde(alias = "sshHost")]
    pub ssh_host: String,
    #[serde(alias = "transportPort")]
    pub transport_port: u16,
    #[serde(alias = "healthUrl")]
    pub health_url: String,
    pub sni: String,
    #[serde(alias = "clientAddress")]
    pub client_address: String,
    #[serde(alias = "clientPort")]
    pub client_port: u16,
    #[serde(alias = "clientSni")]
    pub client_sni: String,
    #[serde(alias = "originAddress")]
    pub origin_address: String,
    #[serde(alias = "originPort")]
    pub origin_port: u16,
    pub aliases: Vec<String>,
}

/// Complete endpoint state used by planning code.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Endpoint {
    pub id: EndpointId,
    pub metadata: EndpointMetadata,
    pub roles: BTreeSet<EndpointRole>,
    pub availability: EndpointAvailability,
    /// The endpoint through which this endpoint is reached, when applicable.
    pub relay_via: Option<EndpointId>,
}

/// Typed input boundary for constructing an endpoint without performing I/O.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EndpointInput {
    pub id: EndpointId,
    pub metadata: EndpointMetadata,
    pub roles: BTreeSet<EndpointRole>,
    pub availability: EndpointAvailability,
    pub relay_via: Option<EndpointId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointError {
    InvalidIdentifier,
    InvalidConfiguration,
    MissingField {
        endpoint: EndpointId,
        field: &'static str,
    },
    InvalidPort {
        endpoint: EndpointId,
        field: &'static str,
    },
    MissingRole {
        endpoint: EndpointId,
    },
    SelfRelay {
        endpoint: EndpointId,
    },
}

impl fmt::Display for EndpointError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier => formatter.write_str("invalid endpoint identifier"),
            Self::InvalidConfiguration => formatter.write_str("invalid endpoint configuration"),
            Self::MissingField { endpoint, field } => {
                write!(formatter, "endpoint {endpoint} has an empty {field}")
            }
            Self::InvalidPort { endpoint, field } => {
                write!(formatter, "endpoint {endpoint} has an invalid {field}")
            }
            Self::MissingRole { endpoint } => {
                write!(formatter, "endpoint {endpoint} has no role")
            }
            Self::SelfRelay { endpoint } => {
                write!(formatter, "endpoint {endpoint} cannot relay through itself")
            }
        }
    }
}

impl std::error::Error for EndpointError {}

impl Endpoint {
    pub fn from_input(input: EndpointInput) -> Result<Self, EndpointError> {
        let endpoint = Self {
            id: input.id,
            metadata: input.metadata,
            roles: input.roles,
            availability: input.availability,
            relay_via: input.relay_via,
        };
        endpoint.validate()?;
        Ok(endpoint)
    }

    pub fn validate(&self) -> Result<(), EndpointError> {
        EndpointId::from_name(self.id.as_str())?;
        if let Some(relay) = &self.relay_via {
            EndpointId::from_name(relay.as_str())?;
        }
        let required_fields = [
            ("label", self.metadata.label.as_str()),
            ("domain", self.metadata.domain.as_str()),
            ("public_ip", self.metadata.public_ip.as_str()),
            ("endpoint", self.metadata.endpoint.as_str()),
            ("xray_config_path", self.metadata.xray_config_path.as_str()),
            ("reality_bind", self.metadata.reality_bind.as_str()),
            ("ssh_host", self.metadata.ssh_host.as_str()),
            ("health_url", self.metadata.health_url.as_str()),
            ("sni", self.metadata.sni.as_str()),
            ("client_address", self.metadata.client_address.as_str()),
            ("client_sni", self.metadata.client_sni.as_str()),
            ("origin_address", self.metadata.origin_address.as_str()),
        ];
        if let Some((field, _)) = required_fields
            .into_iter()
            .find(|(_, value)| value.trim().is_empty())
        {
            return Err(EndpointError::MissingField {
                endpoint: self.id.clone(),
                field,
            });
        }

        let ports = [
            ("reality_port", self.metadata.reality_port),
            ("transport_port", self.metadata.transport_port),
            ("client_port", self.metadata.client_port),
            ("origin_port", self.metadata.origin_port),
        ];
        if let Some((field, _)) = ports.into_iter().find(|(_, port)| *port == 0) {
            return Err(EndpointError::InvalidPort {
                endpoint: self.id.clone(),
                field,
            });
        }
        if self.roles.is_empty() {
            return Err(EndpointError::MissingRole {
                endpoint: self.id.clone(),
            });
        }
        if self.relay_via.as_ref() == Some(&self.id) {
            return Err(EndpointError::SelfRelay {
                endpoint: self.id.clone(),
            });
        }
        Ok(())
    }

    pub fn has_role(&self, role: EndpointRole) -> bool {
        self.roles.contains(&role)
    }

    pub fn is_available(&self) -> bool {
        self.availability.is_available()
    }
}

/// Build the safe example catalog. Operator-specific catalogs are passed as
/// InfrastructureConfig and never compiled into this module.
pub fn endpoint_registry() -> Result<Vec<Endpoint>, EndpointError> {
    super::infrastructure::InfrastructureConfig::example()
        .and_then(|config| config.endpoint_registry())
        .map_err(|_| EndpointError::InvalidConfiguration)
}

fn normalize(value: &str) -> String {
    value.trim().to_ascii_lowercase().replace('_', "-")
}

/// Resolve an id, hostname, label, alias, or public address.
///
/// Matching intentionally preserves the legacy bidirectional substring rule.
/// Empty input and unknown values return `None`.
pub fn canonical_endpoint_id(value: Option<&str>) -> Option<EndpointId> {
    canonical_endpoint_id_in(value, &endpoint_registry().ok()?)
}

/// Resolve names against the caller's configured catalog.
pub fn canonical_endpoint_id_in(value: Option<&str>, endpoints: &[Endpoint]) -> Option<EndpointId> {
    let needle = normalize(value.unwrap_or_default());
    if needle.is_empty() {
        return None;
    }
    endpoints.iter().find_map(|endpoint| {
        let mut candidates = vec![
            endpoint.id.as_str().to_owned(),
            endpoint.metadata.domain.clone(),
            endpoint.metadata.public_ip.clone(),
            endpoint.metadata.label.clone(),
            endpoint.metadata.ssh_host.clone(),
        ];
        candidates.extend(endpoint.metadata.aliases.iter().cloned());
        candidates
            .into_iter()
            .map(|candidate| normalize(&candidate))
            .filter(|candidate| !candidate.is_empty())
            .any(|candidate| {
                candidate == needle || candidate.contains(&needle) || needle.contains(&candidate)
            })
            .then(|| endpoint.id.clone())
    })
}
