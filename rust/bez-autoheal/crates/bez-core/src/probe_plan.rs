//! Pure planning for the macOS endpoint probes.
//!
//! This module mirrors the bounded decisions made by `src/macos-auto.ts`.
//! It only prepares typed probe inputs. Network access belongs to the
//! `ProbeExecutor` implementation in the parent module.

use bez_domain::{CandidateId, Fingerprint, ProbeKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProbeSpec {
    pub candidate: CandidateId,
    pub kind: ProbeKind,
    pub target: String,
    pub timeout_ms: u64,
    pub network_fingerprint: Fingerprint,
}

pub const AUTO_NEUTRAL_URL: &str = "https://www.gstatic.com/generate_204";
pub const LEGACY_WITNESS_URL: &str = "https://t.me/";

/// The subset of an Xray outbound needed to decide whether it can be probed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OutboundInput {
    pub tag: Option<CandidateId>,
    pub protocol: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoutingRuleInput {
    pub balancer_tag: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BalancerInput {
    pub tag: Option<String>,
    pub selectors: Vec<String>,
    pub fallback_tag: Option<CandidateId>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Default)]
pub struct MacosProbeConfig {
    pub outbounds: Vec<OutboundInput>,
    pub routing_rules: Vec<RoutingRuleInput>,
    pub balancers: Vec<BalancerInput>,
}

/// Return unique probe-capable outbound tags in source order.
pub fn probe_endpoints(config: &MacosProbeConfig) -> Vec<CandidateId> {
    let mut seen = BTreeSet::new();
    config
        .outbounds
        .iter()
        .filter_map(|outbound| {
            let tag = outbound.tag.as_ref()?;
            let protocol = outbound.protocol.as_deref()?;
            let system = tag == "bez-system" && protocol == "freedom";
            if (!bez_domain::is_server_protocol(Some(protocol)) && !system)
                || !seen.insert(tag.clone())
            {
                return None;
            }
            Some(tag.clone())
        })
        .collect()
}

/// Resolve the active balancer groups to their probe-capable endpoints.
pub fn auto_groups(
    config: &MacosProbeConfig,
    active_only: bool,
) -> BTreeMap<String, Vec<CandidateId>> {
    let used = config
        .routing_rules
        .iter()
        .filter_map(|rule| rule.balancer_tag.as_ref())
        .collect::<BTreeSet<_>>();
    let endpoints = probe_endpoints(config);
    let mut groups = BTreeMap::new();

    for balancer in &config.balancers {
        let Some(name) = balancer.tag.as_ref() else {
            continue;
        };
        if active_only && !used.contains(name) {
            continue;
        }

        let mut candidates = endpoints
            .iter()
            .filter(|tag| {
                balancer
                    .selectors
                    .iter()
                    .any(|prefix| tag.starts_with(prefix))
            })
            .cloned()
            .collect::<Vec<_>>();
        if let Some(fallback) = balancer.fallback_tag.as_ref() {
            if endpoints.contains(fallback) && !candidates.contains(fallback) {
                candidates.push(fallback.clone());
            }
        }
        if !candidates.is_empty() {
            groups.insert(name.clone(), candidates);
        }
    }
    groups
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProbeWitness {
    pub url: String,
    pub accepted_statuses: BTreeSet<u16>,
}

#[cfg(test)]
mod system_route_tests {
    use super::*;
    #[test]
    fn system_route_is_the_only_freedom_probe_candidate() {
        let config = MacosProbeConfig {
            outbounds: vec![
                OutboundInput {
                    tag: Some("bez-system".into()),
                    protocol: Some("freedom".into()),
                },
                OutboundInput {
                    tag: Some("direct".into()),
                    protocol: Some("freedom".into()),
                },
                OutboundInput {
                    tag: Some("de-route".into()),
                    protocol: Some("vless".into()),
                },
            ],
            ..Default::default()
        };
        assert_eq!(
            probe_endpoints(&config),
            vec!["bez-system".to_owned(), "de-route".to_owned()]
        );
    }
}
