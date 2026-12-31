//! Portable routing intent. Adapters decide which concrete effects they can
//! provide; the planner never guesses capabilities from the OS or silently
//! weakens a requested mode.

use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
mod resolver;
pub use resolver::{
    AdvertisedResolver, AnswerScope, ResolverContract, ResolverEndpoint, ResolverPlacement,
    SyntheticAnswer, SyntheticPath,
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingProfile {
    Gateway,
    Standalone,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingPolicy {
    #[default]
    Smart,
    Full,
}

/// How consumers join the policy. DNS-only clients point at a resolver and
/// need no TUN. It does not prevent the gateway from forwarding selected
/// traffic internally through its existing transparent proxy.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsIntegration {
    DnsOnly,
    #[default]
    DnsTun,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingConfig {
    pub profile: RoutingProfile,
    #[serde(default)]
    pub policy: RoutingPolicy,
    #[serde(default)]
    pub dns_integration: DnsIntegration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostRoute {
    Unchanged,
    SystemDns,
    SmartDns,
    FullTunnel,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingAction {
    ServeLanDns,
    ServeLanSmart,
    ServeLanFull,
    ConfigureHostDns,
    RouteHostSmart,
    RouteHostFull,
}

impl RoutingAction {
    fn name(self) -> &'static str {
        match self {
            Self::ServeLanDns => "serve_lan_dns",
            Self::ServeLanSmart => "serve_lan_smart",
            Self::ServeLanFull => "serve_lan_full",
            Self::ConfigureHostDns => "configure_host_dns",
            Self::RouteHostSmart => "route_host_smart",
            Self::RouteHostFull => "route_host_full",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct RoutingPlan {
    profile: RoutingProfile,
    policy: RoutingPolicy,
    dns_integration: DnsIntegration,
    host: HostRoute,
    lan: Option<RoutingPolicy>,
    #[serde(skip)]
    action: RoutingAction,
}

impl RoutingPlan {
    pub fn resolver_contract(&self) -> ResolverContract {
        ResolverContract::from_config(RoutingConfig {
            profile: self.profile,
            policy: self.policy,
            dns_integration: self.dns_integration,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoutingError {
    FullRequiresTun,
    UnsupportedAction(RoutingAction),
    InvalidAdvertisedResolver,
    ResolverScopeMismatch,
}

impl fmt::Display for RoutingError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FullRequiresTun => out.write_str(
                "full routing requires dns_tun; dns_only cannot capture traffic that bypasses DNS",
            ),
            Self::InvalidAdvertisedResolver => {
                out.write_str("invalid advertised resolver address or port for this placement")
            }
            Self::ResolverScopeMismatch => {
                out.write_str("resolver answer scope does not match the requirements of this mode")
            }
            Self::UnsupportedAction(action) => {
                write!(out, "unsupported routing action: {}", action.name())
            }
        }
    }
}

impl std::error::Error for RoutingError {}

/// Full requires a data-plane capture mechanism: changing an OS or client DNS
/// server cannot cover literal IP addresses or applications using their own DNS.
pub fn plan(config: RoutingConfig) -> Result<RoutingPlan, RoutingError> {
    use DnsIntegration::{DnsOnly, DnsTun};
    use RoutingAction::*;
    use RoutingPolicy::{Full, Smart};
    use RoutingProfile::{Gateway, Standalone};

    let (host, lan, action) = match (config.profile, config.policy, config.dns_integration) {
        (_, Full, DnsOnly) => return Err(RoutingError::FullRequiresTun),
        (Gateway, Smart, DnsOnly) => (HostRoute::Unchanged, Some(Smart), ServeLanDns),
        (Gateway, Smart, DnsTun) => (HostRoute::Unchanged, Some(Smart), ServeLanSmart),
        (Gateway, Full, DnsTun) => (HostRoute::Unchanged, Some(Full), ServeLanFull),
        (Standalone, Smart, DnsOnly) => (HostRoute::SystemDns, None, ConfigureHostDns),
        (Standalone, Smart, DnsTun) => (HostRoute::SmartDns, None, RouteHostSmart),
        (Standalone, Full, DnsTun) => (HostRoute::FullTunnel, None, RouteHostFull),
    };
    Ok(RoutingPlan {
        profile: config.profile,
        policy: config.policy,
        dns_integration: config.dns_integration,
        host,
        lan,
        action,
    })
}

pub fn select_action(
    plan: &RoutingPlan,
    capabilities: &[RoutingAction],
) -> Result<RoutingAction, RoutingError> {
    capabilities
        .contains(&plan.action)
        .then_some(plan.action)
        .ok_or(RoutingError::UnsupportedAction(plan.action))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Family {
    RoutingProfile,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingRequest {
    #[serde(rename = "family")]
    _family: Family,
    profile: RoutingProfile,
    #[serde(default)]
    policy: RoutingPolicy,
    #[serde(default)]
    dns_integration: DnsIntegration,
    // Missing is a plan-only preview. An explicit empty list authorizes
    // nothing, and null is invalid rather than bypassing a capability check.
    #[serde(default, deserialize_with = "present")]
    capabilities: Option<Vec<RoutingAction>>,
    #[serde(default, deserialize_with = "present")]
    advertised_resolver: Option<AdvertisedResolver>,
}

fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Debug, Serialize)]
pub struct RoutingResponse {
    schema_version: u32,
    family: &'static str,
    plan: RoutingPlan,
    action: Option<RoutingAction>,
    resolver: resolver::ResolverResponse,
}

impl RoutingRequest {
    pub fn resolve(&self) -> Result<RoutingResponse, RoutingError> {
        let plan = plan(RoutingConfig {
            profile: self.profile,
            policy: self.policy,
            dns_integration: self.dns_integration,
        })?;
        let action = self
            .capabilities
            .as_deref()
            .map(|capabilities| select_action(&plan, capabilities))
            .transpose()?;
        let contract = plan.resolver_contract();
        let advertised_endpoint = self
            .advertised_resolver
            .map(|candidate| contract.validate_advertisement(candidate))
            .transpose()?;
        Ok(RoutingResponse {
            schema_version: 1,
            family: "routing_profile",
            plan,
            action,
            resolver: resolver::ResolverResponse {
                contract,
                advertised_endpoint,
            },
        })
    }
}
