//! Pure planning for the macOS endpoint probes.
//!
//! This module mirrors the bounded decisions made by `src/macos-auto.ts`.
//! It only prepares typed probe inputs. Network access belongs to the
//! `ProbeExecutor` implementation in the parent module.

use bez_domain::{CandidateId, Fingerprint, ProbeKind};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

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

const LEGACY_WITNESS_STATUS_CODES: [u16; 6] = [200, 301, 302, 303, 307, 308];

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

/// Restore configured fallback candidates without widening an explicit
/// `bez-all` or `bez-de` selector policy.
pub fn effective_auto_groups(
    config: &MacosProbeConfig,
    base: &MacosProbeConfig,
) -> BTreeMap<String, Vec<CandidateId>> {
    let mut groups = auto_groups(config, true);
    let mut configured_groups = auto_groups(base, true);
    let base_selectors = base
        .balancers
        .iter()
        .filter_map(|balancer| Some((balancer.tag.as_ref()?.clone(), balancer.selectors.clone())))
        .collect::<BTreeMap<_, _>>();

    for balancer in &config.balancers {
        let Some(group) = balancer.tag.as_ref() else {
            continue;
        };
        if matches!(group.as_str(), "bez-all" | "bez-de")
            && base_selectors.get(group) != Some(&balancer.selectors)
        {
            configured_groups.remove(group);
        }
    }

    for (group, candidates) in &mut groups {
        let Some(configured) = configured_groups.get(group) else {
            continue;
        };
        for candidate in configured {
            if !candidates.contains(candidate) {
                candidates.push(candidate.clone());
            }
        }
    }
    groups
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BuiltinGroupInput {
    pub reach_url: Option<String>,
    pub reach_codes: BTreeSet<u16>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Default)]
pub struct WitnessPolicy {
    pub builtin_groups: BTreeMap<String, BuiltinGroupInput>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProbeWitness {
    pub url: String,
    pub accepted_statuses: BTreeSet<u16>,
}

/// Select the service witness while retaining the legacy neutral witnesses.
pub fn auto_witness(group: &str, policy: &WitnessPolicy) -> ProbeWitness {
    if let Some(builtin) = policy.builtin_groups.get(group) {
        if let Some(url) = builtin.reach_url.as_ref() {
            return ProbeWitness {
                url: url.clone(),
                accepted_statuses: builtin.reach_codes.clone(),
            };
        }
    }
    if group.starts_with("bez-user-") {
        return ProbeWitness {
            url: AUTO_NEUTRAL_URL.to_owned(),
            accepted_statuses: BTreeSet::from([204]),
        };
    }
    ProbeWitness {
        url: LEGACY_WITNESS_URL.to_owned(),
        accepted_statuses: LEGACY_WITNESS_STATUS_CODES.into_iter().collect(),
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PlannedProbe {
    /// Groups share one request when they use the same candidate and target.
    pub groups: Vec<String>,
    pub candidate: CandidateId,
    pub kind: ProbeKind,
    pub target: String,
    pub accepted_statuses: BTreeSet<u16>,
    pub timeout_ms: u64,
    pub network_fingerprint: Fingerprint,
}

impl PlannedProbe {
    /// Convert the pure plan item to the executor-neutral probe contract.
    pub fn probe_spec(&self) -> ProbeSpec {
        ProbeSpec {
            candidate: self.candidate.clone(),
            kind: self.kind,
            target: self.target.clone(),
            timeout_ms: self.timeout_ms,
            network_fingerprint: self.network_fingerprint.clone(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Default)]
pub struct ProbePlan {
    pub probes: Vec<PlannedProbe>,
}

#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum ProbePlanError {
    #[error("probe timeout must be greater than zero")]
    ZeroTimeout,
    #[error("group {group:?} contains an empty candidate")]
    EmptyCandidate { group: String },
}

/// Build the HTTP reachability plan. The neutral request is added for a
/// service witness because the old measurement checked both origins on the
/// same candidate connection.
pub fn plan_http_probes(
    groups: &BTreeMap<String, Vec<CandidateId>>,
    policy: &WitnessPolicy,
    network_fingerprint: Fingerprint,
    timeout_ms: u64,
) -> Result<ProbePlan, ProbePlanError> {
    if timeout_ms == 0 {
        return Err(ProbePlanError::ZeroTimeout);
    }

    let mut probes = Vec::new();
    for (group, candidates) in groups {
        let witness = auto_witness(group, policy);
        let targets = if witness.url == AUTO_NEUTRAL_URL {
            vec![(witness.url, witness.accepted_statuses)]
        } else {
            vec![
                (witness.url, witness.accepted_statuses),
                (AUTO_NEUTRAL_URL.to_owned(), BTreeSet::from([204])),
            ]
        };
        for candidate in candidates {
            if candidate.is_empty() {
                return Err(ProbePlanError::EmptyCandidate {
                    group: group.clone(),
                });
            }
            for (target, accepted_statuses) in &targets {
                if let Some(existing) = probes.iter_mut().find(|probe: &&mut PlannedProbe| {
                    probe.candidate == *candidate && probe.target == *target
                }) {
                    if !existing.groups.contains(group) {
                        existing.groups.push(group.clone());
                    }
                    continue;
                }
                probes.push(PlannedProbe {
                    groups: vec![group.clone()],
                    candidate: candidate.clone(),
                    kind: ProbeKind::Http,
                    target: target.clone(),
                    accepted_statuses: accepted_statuses.clone(),
                    timeout_ms,
                    network_fingerprint: network_fingerprint.clone(),
                });
            }
        }
    }
    Ok(ProbePlan { probes })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum ProbeRole {
    Active,
    Challenger,
    Explore,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProbeSlot {
    pub group: String,
    pub role: ProbeRole,
    pub endpoint: CandidateId,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProbeCursor {
    pub group: String,
    pub role: ProbeRole,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Default)]
pub struct EndpointHistory {
    pub speed_score_milli: Option<i64>,
    pub last_speed_attempt: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProbeSample {
    pub endpoint: CandidateId,
    pub reachable: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Default)]
pub struct AdaptiveSpeedPlan {
    pub groups: BTreeMap<String, Vec<ProbeSlot>>,
    pub order: Vec<ProbeSlot>,
}

fn endpoint_history(
    recent: &BTreeMap<String, BTreeMap<CandidateId, EndpointHistory>>,
    group: &str,
    endpoint: &str,
) -> EndpointHistory {
    recent
        .get(group)
        .and_then(|history| history.get(endpoint))
        .cloned()
        .unwrap_or_default()
}

fn challenger_cmp(
    left: &CandidateId,
    right: &CandidateId,
    group: &str,
    recent: &BTreeMap<String, BTreeMap<CandidateId, EndpointHistory>>,
    speed_order: &BTreeMap<CandidateId, u64>,
) -> Ordering {
    let left_history = endpoint_history(recent, group, left);
    let right_history = endpoint_history(recent, group, right);
    right_history
        .speed_score_milli
        .unwrap_or(0)
        .cmp(&left_history.speed_score_milli.unwrap_or(0))
        .then_with(|| {
            left_history
                .last_speed_attempt
                .max(*speed_order.get(left).unwrap_or(&0))
                .cmp(
                    &right_history
                        .last_speed_attempt
                        .max(*speed_order.get(right).unwrap_or(&0)),
                )
        })
        .then_with(|| left.cmp(right))
}

fn explorer_cmp(
    left: &CandidateId,
    right: &CandidateId,
    group: &str,
    recent: &BTreeMap<String, BTreeMap<CandidateId, EndpointHistory>>,
    speed_order: &BTreeMap<CandidateId, u64>,
) -> Ordering {
    let left_history = endpoint_history(recent, group, left);
    let right_history = endpoint_history(recent, group, right);
    left_history
        .last_speed_attempt
        .max(*speed_order.get(left).unwrap_or(&0))
        .cmp(
            &right_history
                .last_speed_attempt
                .max(*speed_order.get(right).unwrap_or(&0)),
        )
        .then_with(|| left.cmp(right))
}

/// Reproduce the bounded active/challenger/explore order without probing.
pub fn adaptive_speed_plan(
    by_group: &BTreeMap<String, Vec<ProbeSample>>,
    current: &BTreeMap<String, CandidateId>,
    pending: &BTreeMap<String, CandidateId>,
    recent: &BTreeMap<String, BTreeMap<CandidateId, EndpointHistory>>,
    speed_order: &BTreeMap<CandidateId, u64>,
    cursor: Option<&ProbeCursor>,
) -> AdaptiveSpeedPlan {
    let mut groups = BTreeMap::new();
    for (group, active) in current {
        let mut nodes = Vec::new();
        for sample in by_group.get(group).into_iter().flatten() {
            if sample.reachable && !nodes.contains(&sample.endpoint) {
                nodes.push(sample.endpoint.clone());
            }
        }
        if nodes.is_empty() {
            continue;
        }

        let alternatives = nodes
            .iter()
            .filter(|endpoint| *endpoint != active)
            .cloned()
            .collect::<Vec<_>>();
        let challenger = pending
            .get(group)
            .filter(|endpoint| alternatives.contains(endpoint))
            .cloned()
            .or_else(|| {
                alternatives
                    .iter()
                    .min_by(|left, right| challenger_cmp(left, right, group, recent, speed_order))
                    .cloned()
            });
        let explorer = alternatives
            .iter()
            .filter(|endpoint| Some(*endpoint) != challenger.as_ref())
            .min_by(|left, right| explorer_cmp(left, right, group, recent, speed_order))
            .cloned();

        let mut plan = Vec::new();
        if nodes.contains(active) {
            plan.push(ProbeSlot {
                group: group.clone(),
                role: ProbeRole::Active,
                endpoint: active.clone(),
            });
        }
        if let Some(endpoint) = challenger {
            plan.push(ProbeSlot {
                group: group.clone(),
                role: ProbeRole::Challenger,
                endpoint,
            });
        }
        if let Some(endpoint) = explorer {
            plan.push(ProbeSlot {
                group: group.clone(),
                role: ProbeRole::Explore,
                endpoint,
            });
        }
        groups.insert(group.clone(), plan);
    }

    let mut order = Vec::new();
    for role in [ProbeRole::Active, ProbeRole::Challenger, ProbeRole::Explore] {
        for plan in groups.values() {
            if let Some(slot) = plan.iter().find(|slot| slot.role == role) {
                order.push(slot.clone());
            }
        }
    }
    if let Some(cursor) = cursor {
        if let Some(index) = order
            .iter()
            .position(|slot| slot.group == cursor.group && slot.role == cursor.role)
        {
            order.rotate_left(index + 1);
        }
    }

    order.sort_by(|left, right| {
        let left_history = endpoint_history(recent, &left.group, &left.endpoint);
        let right_history = endpoint_history(recent, &right.group, &right.endpoint);
        left_history
            .last_speed_attempt
            .max(*speed_order.get(&left.endpoint).unwrap_or(&0))
            .cmp(
                &right_history
                    .last_speed_attempt
                    .max(*speed_order.get(&right.endpoint).unwrap_or(&0)),
            )
    });
    let mut seen = BTreeSet::new();
    order.retain(|slot| seen.insert(slot.endpoint.clone()));

    AdaptiveSpeedPlan { groups, order }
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
