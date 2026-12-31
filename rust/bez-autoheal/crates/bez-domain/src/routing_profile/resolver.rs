use super::{DnsIntegration, RoutingConfig, RoutingError, RoutingProfile};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolverPlacement {
    LanListener,
    HostResolver,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnswerScope {
    /// Answers must be usable by configured clients without their own TUN.
    /// This does not forbid internal forwarding by the resolver's gateway.
    ClientReachable,
    /// Synthetic answers depend on corresponding routes in the consuming TUN.
    /// Ordinary upstream answers need not use that TUN.
    TunReachable,
}

/// Address type alone is not evidence that the path works. The managed edge
/// address is routed on a configured LAN and can also be routed by a host TUN.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyntheticAnswer {
    ManagedEdge,
    LocalSlot,
}

impl SyntheticAnswer {
    pub fn classify(address: Ipv4Addr) -> Option<Self> {
        match address.octets() {
            [203, 0, 113, 1] => Some(Self::ManagedEdge),
            [198, 18 | 19, ..] => Some(Self::LocalSlot),
            _ => None,
        }
    }
}

/// How a selected answer was reached from the actual consuming client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyntheticPath {
    ClientNetwork,
    OwnedTun,
}

impl AnswerScope {
    /// Apply only to selected synthetic answers, after the caller has verified
    /// HTTPS at that DNS answer and identified the path. Ordinary upstream
    /// answers are not subject to this gate.
    pub fn accepts_synthetic(self, answer: SyntheticAnswer, path: SyntheticPath) -> bool {
        matches!(
            (self, answer, path),
            (
                Self::ClientReachable,
                SyntheticAnswer::ManagedEdge,
                SyntheticPath::ClientNetwork
            ) | (Self::TunReachable, _, SyntheticPath::OwnedTun)
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ResolverContract {
    pub placement: ResolverPlacement,
    pub required_answer_scope: AnswerScope,
}

impl ResolverContract {
    pub(super) fn from_config(config: RoutingConfig) -> Self {
        Self {
            placement: match config.profile {
                RoutingProfile::Gateway => ResolverPlacement::LanListener,
                RoutingProfile::Standalone => ResolverPlacement::HostResolver,
            },
            required_answer_scope: match config.dns_integration {
                DnsIntegration::DnsOnly => AnswerScope::ClientReachable,
                DnsIntegration::DnsTun => AnswerScope::TunReachable,
            },
        }
    }

    /// Reject contradictions, not infer network reachability. This is the
    /// address given to clients, not the backend's bind address.
    pub fn validate_advertisement(
        self,
        candidate: AdvertisedResolver,
    ) -> Result<ResolverEndpoint, RoutingError> {
        if candidate.answer_scope != self.required_answer_scope {
            return Err(RoutingError::ResolverScopeMismatch);
        }
        let address = match candidate.address {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(candidate.address, IpAddr::V4),
            ip => ip,
        };
        let (invalid, link_local) = match address {
            IpAddr::V4(ip) => (
                ip.octets()[0] == 0 || ip == Ipv4Addr::BROADCAST,
                ip.is_link_local(),
            ),
            IpAddr::V6(ip) => {
                let [a, b, ..] = ip.octets();
                (false, a == 0xfe && b & 0xc0 == 0x80)
            }
        };
        if candidate.port == 0
            || invalid
            || address.is_unspecified()
            || address.is_multicast()
            || (self.placement == ResolverPlacement::LanListener
                && (address.is_loopback() || link_local))
        {
            return Err(RoutingError::InvalidAdvertisedResolver);
        }
        Ok(ResolverEndpoint {
            address,
            port: candidate.port,
        })
    }
}

/// A contract asserted by the caller, not proof that the resolver is running,
/// reachable, or returns answers satisfying the stated scope.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AdvertisedResolver {
    pub address: IpAddr,
    pub port: u16,
    pub answer_scope: AnswerScope,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ResolverEndpoint {
    pub address: IpAddr,
    pub port: u16,
}

#[derive(Debug, Serialize)]
pub(super) struct ResolverResponse {
    #[serde(flatten)]
    pub contract: ResolverContract,
    pub advertised_endpoint: Option<ResolverEndpoint>,
}
