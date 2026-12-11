//! Pure Xray outbound selection plans for the macOS Bez runtime.
//!
//! The legacy macOS controller kept route selection, Xray API calls, and
//! process management together.  This module keeps only the deterministic
//! part.  An adapter can execute the returned actions and pass its typed
//! observations back to these functions.  No command, network, filesystem,
//! or platform API is used here.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

const PROBE_PROTOCOLS: [&str; 3] = ["vless", "hysteria", "hysteria2"];
const COUNTRY_POLICY_GROUPS: [&str; 2] = ["bez-all", "bez-de"];
const MAX_XRAY_LABEL_LENGTH: usize = 128;

pub type OutboundTag = String;
pub type BalancerTag = String;

/// The Xray config fields needed to decide which outbound belongs to a group.
/// Optional fields preserve the old config reader's treatment of incomplete
/// rows: incomplete rows are ignored until an adapter validates a plan.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OutboundInput {
    pub tag: Option<OutboundTag>,
    pub protocol: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoutingRuleInput {
    pub balancer_tag: Option<BalancerTag>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BalancerInput {
    pub tag: Option<BalancerTag>,
    pub selectors: Vec<String>,
    pub fallback_tag: Option<OutboundTag>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SelectorConfigInput {
    pub outbounds: Vec<OutboundInput>,
    pub routing_rules: Vec<RoutingRuleInput>,
    pub balancers: Vec<BalancerInput>,
}

/// The result of Xray's `bi` read for one balancer.
///
/// `override_tag` corresponds to `Selecting Override`.  `selected_tag`
/// corresponds to the automatic `Selects` value.  The old controller used
/// the override when present and otherwise used the automatic selection.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SelectorObservation {
    pub override_tag: Option<OutboundTag>,
    pub selected_tag: Option<OutboundTag>,
}

impl SelectorObservation {
    pub fn effective_tag(&self, fallback: Option<&str>) -> Option<OutboundTag> {
        self.override_tag
            .clone()
            .or_else(|| self.selected_tag.clone())
            .or_else(|| fallback.map(str::to_owned))
    }
}

/// Candidates are ordered by the caller's probe/history policy.  This module
/// only filters that order through the Xray balancer policy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SelectionRequest {
    pub group: BalancerTag,
    pub ordered_candidates: Vec<OutboundTag>,
    pub generation: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PrepareAction {
    pub group: BalancerTag,
    pub generation: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CommitAction {
    pub group: BalancerTag,
    pub candidate: OutboundTag,
    pub generation: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RollbackAction {
    pub group: BalancerTag,
    pub previous_override: Option<OutboundTag>,
    pub generation: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SelectionOutcome {
    Keep {
        active: OutboundTag,
    },
    Switch {
        previous: Option<OutboundTag>,
        candidate: OutboundTag,
    },
}

/// A prepared change captures the override that a rollback must restore.
/// The automatic selected route is retained for stale-state checks but is not
/// written back during rollback.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PreparedSelection {
    pub prepare: PrepareAction,
    pub outcome: SelectionOutcome,
    pub previous_selected: Option<OutboundTag>,
    pub commit: Option<CommitAction>,
    pub rollback: Option<RollbackAction>,
}

#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum SelectorPlanError {
    #[error("initial selector plan requires a confirmed empty observation")]
    InitialObservationNotEmpty,
    #[error("selector group is empty")]
    EmptyGroup,
    #[error("outbound candidate list is empty")]
    EmptyCandidateList,
    #[error("Xray label is invalid for {field}")]
    InvalidLabel { field: &'static str },
    #[error("selector group {group:?} is missing from the Xray config")]
    UnknownGroup { group: BalancerTag },
    #[error("candidate {candidate:?} is not allowed by selector group {group:?}")]
    CandidateNotAllowed {
        group: BalancerTag,
        candidate: OutboundTag,
    },
    #[error("selector group {group:?} has no active outbound")]
    NoActiveOutbound { group: BalancerTag },
    #[error("Xray commit readback did not select the candidate")]
    CommitReadbackMismatch,
    #[error("Xray rollback readback did not restore the previous override")]
    RollbackReadbackMismatch,
}

/// Return unique outbound tags that the old macOS probe Xray could test.
pub fn probe_endpoints(config: &SelectorConfigInput) -> Vec<OutboundTag> {
    let mut seen = BTreeSet::new();
    config
        .outbounds
        .iter()
        .filter_map(|outbound| {
            let tag = outbound.tag.as_ref()?;
            let protocol = outbound.protocol.as_deref()?;
            let system = tag == "bez-system" && protocol == "freedom";
            if (!PROBE_PROTOCOLS.contains(&protocol) && !system) || !seen.insert(tag.clone()) {
                return None;
            }
            Some(tag.clone())
        })
        .collect()
}

/// Resolve active balancers to probe-capable outbound tags.
pub fn auto_groups(
    config: &SelectorConfigInput,
    active_only: bool,
) -> BTreeMap<BalancerTag, Vec<OutboundTag>> {
    let used = config
        .routing_rules
        .iter()
        .filter_map(|rule| rule.balancer_tag.as_ref())
        .collect::<BTreeSet<_>>();
    let endpoints = probe_endpoints(config);
    let mut groups = BTreeMap::new();

    for balancer in &config.balancers {
        let Some(group) = balancer.tag.as_ref() else {
            continue;
        };
        if active_only && !used.contains(group) {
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
            groups.insert(group.clone(), candidates);
        }
    }
    groups
}

/// Restore base-config candidates without widening an explicit country policy.
pub fn effective_auto_groups(
    config: &SelectorConfigInput,
    base: &SelectorConfigInput,
) -> BTreeMap<BalancerTag, Vec<OutboundTag>> {
    let mut groups = auto_groups(config, true);
    let configured_groups = auto_groups(base, true);
    let base_selectors = base
        .balancers
        .iter()
        .filter_map(|balancer| Some((balancer.tag.as_ref()?.clone(), balancer.selectors.clone())))
        .collect::<BTreeMap<_, _>>();

    for balancer in &config.balancers {
        let Some(group) = balancer.tag.as_ref() else {
            continue;
        };
        if COUNTRY_POLICY_GROUPS.contains(&group.as_str())
            && base_selectors.get(group) != Some(&balancer.selectors)
        {
            groups.remove(group);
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

/// Create the pure two-phase selector plan from a fresh `bi` observation.
pub fn prepare_selection(
    config: &SelectorConfigInput,
    request: &SelectionRequest,
    observed: &SelectorObservation,
) -> Result<PreparedSelection, SelectorPlanError> {
    validate_request(request)?;
    let balancer = config
        .balancers
        .iter()
        .find(|balancer| balancer.tag.as_deref() == Some(request.group.as_str()))
        .ok_or_else(|| SelectorPlanError::UnknownGroup {
            group: request.group.clone(),
        })?;
    validate_label("selected outbound", observed.override_tag.as_deref())?;
    validate_label("selected outbound", observed.selected_tag.as_deref())?;

    let allowed = auto_groups(config, false)
        .remove(&request.group)
        .unwrap_or_default();
    let candidate = request
        .ordered_candidates
        .iter()
        .find(|candidate| allowed.contains(candidate))
        .cloned()
        .ok_or_else(|| SelectorPlanError::CandidateNotAllowed {
            group: request.group.clone(),
            candidate: request
                .ordered_candidates
                .first()
                .cloned()
                .unwrap_or_default(),
        })?;
    let active = observed
        .effective_tag(balancer.fallback_tag.as_deref())
        .ok_or_else(|| SelectorPlanError::NoActiveOutbound {
            group: request.group.clone(),
        })?;
    validate_label("active outbound", Some(active.as_str()))?;
    if !allowed.contains(&active) {
        return Err(SelectorPlanError::CandidateNotAllowed {
            group: request.group.clone(),
            candidate: active,
        });
    }

    let prepare = PrepareAction {
        group: request.group.clone(),
        generation: request.generation,
    };
    if candidate == active {
        return Ok(PreparedSelection {
            prepare,
            outcome: SelectionOutcome::Keep { active },
            previous_selected: observed.selected_tag.clone(),
            commit: None,
            rollback: None,
        });
    }

    let commit = CommitAction {
        group: request.group.clone(),
        candidate: candidate.clone(),
        generation: request.generation,
    };
    let rollback = RollbackAction {
        group: request.group.clone(),
        previous_override: observed.override_tag.clone(),
        generation: request.generation,
    };
    Ok(PreparedSelection {
        prepare,
        outcome: SelectionOutcome::Switch {
            previous: observed.override_tag.clone(),
            candidate,
        },
        previous_selected: observed.selected_tag.clone(),
        commit: Some(commit),
        rollback: Some(rollback),
    })
}

/// Prepare the first owned override after a complete API readback explicitly
/// confirmed that both override and strategy selection are empty. A configured
/// fallback is never an observed route and must not suppress this first commit.
pub fn prepare_initial_selection(
    config: &SelectorConfigInput,
    request: &SelectionRequest,
    observed: &SelectorObservation,
) -> Result<PreparedSelection, SelectorPlanError> {
    validate_request(request)?;
    if observed.override_tag.is_some() || observed.selected_tag.is_some() {
        return Err(SelectorPlanError::InitialObservationNotEmpty);
    }
    if !config
        .balancers
        .iter()
        .any(|b| b.tag.as_deref() == Some(request.group.as_str()))
    {
        return Err(SelectorPlanError::UnknownGroup {
            group: request.group.clone(),
        });
    }
    let allowed = auto_groups(config, false)
        .remove(&request.group)
        .unwrap_or_default();
    let candidate = request
        .ordered_candidates
        .iter()
        .find(|candidate| allowed.contains(candidate))
        .cloned()
        .ok_or_else(|| SelectorPlanError::CandidateNotAllowed {
            group: request.group.clone(),
            candidate: request
                .ordered_candidates
                .first()
                .cloned()
                .unwrap_or_default(),
        })?;
    Ok(PreparedSelection {
        prepare: PrepareAction {
            group: request.group.clone(),
            generation: request.generation,
        },
        outcome: SelectionOutcome::Switch {
            previous: None,
            candidate: candidate.clone(),
        },
        previous_selected: None,
        commit: Some(CommitAction {
            group: request.group.clone(),
            candidate,
            generation: request.generation,
        }),
        rollback: Some(RollbackAction {
            group: request.group.clone(),
            previous_override: None,
            generation: request.generation,
        }),
    })
}

/// Verify the readback after the adapter applies `PreparedSelection::commit`.
pub fn verify_commit(
    prepared: &PreparedSelection,
    observed: &SelectorObservation,
) -> Result<(), SelectorPlanError> {
    let Some(commit) = prepared.commit.as_ref() else {
        return Ok(());
    };
    if observed.override_tag.as_deref() == Some(commit.candidate.as_str()) {
        Ok(())
    } else {
        Err(SelectorPlanError::CommitReadbackMismatch)
    }
}

/// Verify the readback after the adapter applies `PreparedSelection::rollback`.
pub fn verify_rollback(
    prepared: &PreparedSelection,
    observed: &SelectorObservation,
) -> Result<(), SelectorPlanError> {
    let Some(rollback) = prepared.rollback.as_ref() else {
        return Ok(());
    };
    if observed.override_tag == rollback.previous_override {
        Ok(())
    } else {
        Err(SelectorPlanError::RollbackReadbackMismatch)
    }
}

fn validate_request(request: &SelectionRequest) -> Result<(), SelectorPlanError> {
    if request.group.is_empty() {
        return Err(SelectorPlanError::EmptyGroup);
    }
    validate_label("selector group", Some(request.group.as_str()))?;
    if request.ordered_candidates.is_empty() {
        return Err(SelectorPlanError::EmptyCandidateList);
    }
    for candidate in &request.ordered_candidates {
        validate_label("outbound candidate", Some(candidate.as_str()))?;
    }
    Ok(())
}

fn validate_label(field: &'static str, value: Option<&str>) -> Result<(), SelectorPlanError> {
    let Some(value) = value else {
        return Ok(());
    };
    if value.is_empty()
        || value.len() > MAX_XRAY_LABEL_LENGTH
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b':' | b'_' | b'-'))
    {
        return Err(SelectorPlanError::InvalidLabel { field });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> SelectorConfigInput {
        SelectorConfigInput {
            outbounds: vec![
                OutboundInput {
                    tag: Some("to-de-httpupgrade".into()),
                    protocol: Some("vless".into()),
                },
                OutboundInput {
                    tag: Some("to-us-cdn2".into()),
                    protocol: Some("vless".into()),
                },
                OutboundInput {
                    tag: Some("direct".into()),
                    protocol: Some("freedom".into()),
                },
            ],
            routing_rules: vec![RoutingRuleInput {
                balancer_tag: Some("bez-all".into()),
            }],
            balancers: vec![BalancerInput {
                tag: Some("bez-all".into()),
                selectors: vec!["to-".into()],
                fallback_tag: Some("to-de-httpupgrade".into()),
            }],
        }
    }

    #[test]
    fn preserves_probe_order_and_excludes_non_probe_outbounds() {
        assert_eq!(
            probe_endpoints(&config()),
            vec!["to-de-httpupgrade".to_owned(), "to-us-cdn2".to_owned()]
        );
    }

    #[test]
    fn prepare_captures_override_for_commit_and_rollback() {
        let prepared = prepare_selection(
            &config(),
            &SelectionRequest {
                group: "bez-all".into(),
                ordered_candidates: vec!["to-us-cdn2".into()],
                generation: 7,
            },
            &SelectorObservation {
                override_tag: Some("to-de-httpupgrade".into()),
                selected_tag: Some("to-de-httpupgrade".into()),
            },
        )
        .expect("valid selector plan");

        assert_eq!(
            prepared.commit,
            Some(CommitAction {
                group: "bez-all".into(),
                candidate: "to-us-cdn2".into(),
                generation: 7,
            })
        );
        assert_eq!(
            prepared.rollback,
            Some(RollbackAction {
                group: "bez-all".into(),
                previous_override: Some("to-de-httpupgrade".into()),
                generation: 7,
            })
        );
    }

    #[test]
    fn effective_selection_uses_override_before_automatic_select() {
        let observation = SelectorObservation {
            override_tag: Some("to-us-cdn2".into()),
            selected_tag: Some("to-de-httpupgrade".into()),
        };
        assert_eq!(
            observation.effective_tag(Some("fallback")),
            Some("to-us-cdn2".to_owned())
        );
    }
    #[test]
    fn first_override_is_not_skipped_when_winner_equals_configured_fallback() {
        let config = SelectorConfigInput {
            outbounds: vec![
                OutboundInput {
                    tag: Some("de-a".into()),
                    protocol: Some("vless".into()),
                },
                OutboundInput {
                    tag: Some("de-b".into()),
                    protocol: Some("vless".into()),
                },
            ],
            routing_rules: vec![RoutingRuleInput {
                balancer_tag: Some("main".into()),
            }],
            balancers: vec![BalancerInput {
                tag: Some("main".into()),
                selectors: vec!["de-".into()],
                fallback_tag: Some("de-a".into()),
            }],
        };
        let request = SelectionRequest {
            group: "main".into(),
            ordered_candidates: vec!["de-a".into()],
            generation: 1,
        };
        let empty = SelectorObservation::default();
        let prepared = prepare_initial_selection(&config, &request, &empty).unwrap();
        assert_eq!(prepared.commit.as_ref().unwrap().candidate, "de-a");
        assert_eq!(prepared.rollback.as_ref().unwrap().previous_override, None);
        assert!(verify_commit(&prepared, &empty).is_err());
        let chosen = SelectorObservation {
            override_tag: Some("de-a".into()),
            selected_tag: None,
        };
        verify_commit(&prepared, &chosen).unwrap();
        assert_eq!(
            prepare_initial_selection(&config, &request, &chosen).unwrap_err(),
            SelectorPlanError::InitialObservationNotEmpty
        );
        let foreign = SelectionRequest {
            ordered_candidates: vec!["us-a".into()],
            ..request
        };
        assert!(prepare_initial_selection(&config, &foreign, &empty).is_err());
    }
}

#[cfg(test)]
mod system_route_tests {
    use super::*;
    #[test]
    fn system_route_is_the_only_freedom_probe_candidate() {
        let config = SelectorConfigInput {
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
