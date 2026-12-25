use serde::{Deserialize, Serialize};

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum Balancer {
    De,
    Us,
    Other,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum DomainClass {
    Managed,
    Retired,
    Other,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RuleMetadata {
    matches_smart_lane: bool,
    balancer: Balancer,
    domains: Vec<DomainClass>,
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VusaEdgePlan {
    insert_before: usize,
    remove: Vec<usize>,
}

/// Return positions into the original rule array. Rule bodies stay at the caller.
pub fn plan_vusa_edge(rules: &[RuleMetadata]) -> Option<VusaEdgePlan> {
    let insert_before = rules.iter().position(|rule| {
        rule.matches_smart_lane && rule.balancer == Balancer::De && rule.domains.is_empty()
    })?;
    let remove = rules
        .iter()
        .enumerate()
        .filter_map(|(index, rule)| {
            (rule.matches_smart_lane
                && rule.balancer == Balancer::Us
                && !rule.domains.is_empty()
                && rule
                    .domains
                    .iter()
                    .all(|domain| *domain != DomainClass::Other))
            .then_some(index)
        })
        .collect();
    Some(VusaEdgePlan {
        insert_before,
        remove,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{plan_vusa_edge, RuleMetadata, VusaEdgePlan};

    #[test]
    fn anchors_to_first_generic_de_and_removes_only_managed_smart_us_rules() {
        let row = |matches_smart_lane, balancer, domains| json!({"matchesSmartLane":matches_smart_lane,"balancer":balancer,"domains":domains});
        let rules: Vec<RuleMetadata> = serde_json::from_value(json!([
            row(true, "us", vec!["managed", "other"]),
            row(true, "us", vec!["managed", "retired"]),
            row(false, "de", vec![]),
            row(true, "de", vec!["other"]),
            row(true, "de", vec![]),
            row(true, "us", vec!["retired"]),
            row(true, "us", vec![]),
            row(false, "us", vec!["managed"]),
            row(true, "de", vec![])
        ]))
        .unwrap();
        assert_eq!(
            plan_vusa_edge(&rules),
            Some(VusaEdgePlan {
                insert_before: 4,
                remove: vec![1, 5]
            })
        );
        assert_eq!(plan_vusa_edge(&rules[..4]), None);
    }
}
