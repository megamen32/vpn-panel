use super::*;
use serde_json::json;
#[test]
fn sticky_and_country_guard_survive_generic_group_roundtrip() {
    let value = json!({"id":"project","name":"Project","domains":["claude.ai"],"country":"us","strategy":"leastping","selection":{"mode":"sticky","affinity":"egress-ip"},"egressGuard":{"denyCountries":["RU"],"unknown":"block"}});
    let group: SiteGroup = serde_json::from_value(value.clone()).unwrap();
    let actual = serde_json::to_value(group).unwrap();
    let mut selection = value["selection"].clone();
    selection["allowSystem"] = json!(false);
    assert_eq!(actual["selection"], selection);
    assert_eq!(actual["egressGuard"], value["egressGuard"]);
}
#[test]
fn unknown_sticky_modes_and_guard_actions_are_rejected() {
    let base = json!({"id":"project","name":"Project","domains":["claude.ai"],"country":"us","strategy":"leastping"});
    for selection in [
        json!({"mode":"sticky-forever","affinity":"egress-ip"}),
        json!({"mode":"sticky","affinity":"route-tag"}),
        json!({"mode":"sticky","affinity":"egress-ip","bypass":true}),
    ] {
        let mut value = base.clone();
        value["selection"] = selection;
        assert!(serde_json::from_value::<SiteGroup>(value).is_err());
    }
    let mut value = base;
    value["egressGuard"] = json!({"denyCountries":["RU"],"unknown":"allow"});
    assert!(serde_json::from_value::<SiteGroup>(value).is_err());
}
#[test]
fn selection_allow_system_defaults_off_and_preserves_explicit_choices() {
    let legacy: SiteGroupSelection =
        serde_json::from_value(json!({"mode":"sticky","affinity":"egress-ip"})).unwrap();
    assert_eq!(serde_json::to_value(legacy).unwrap()["allowSystem"], false);
    for allowed in [true, false] {
        let input = json!({"mode":"sticky","affinity":"egress-ip","allowSystem":allowed});
        let selection: SiteGroupSelection = serde_json::from_value(input.clone()).unwrap();
        assert_eq!(serde_json::to_value(selection).unwrap(), input);
    }
    assert!(serde_json::from_value::<SiteGroupSelection>(
        json!({"mode":"sticky","affinity":"egress-ip","allowSystem":"true"})
    )
    .is_err());
}
#[test]
fn generic_exit_ip_filters_roundtrip_without_rewriting_rule_order() {
    let input = json!({
        "denyCountries": [" fi ", "DE"],
        "denyIps": [" 8.8.8.8 ", "2001:4860:abcd::1/32", "::ffff:1.1.1.1/128"],
        "unknown": "block"
    });
    let guard: SiteEgressGuard = serde_json::from_value(input).unwrap();
    assert_eq!(
        serde_json::to_value(guard).unwrap(),
        json!({
            "denyCountries": ["FI", "DE"],
            "denyIps": ["8.8.8.8", "2001:4860:abcd::1/32", "::ffff:1.1.1.1/128"],
            "unknown": "block"
        })
    );
}

#[test]
fn verified_exit_guard_accepts_empty_denial_lists_without_disabling_it() {
    let guard: SiteEgressGuard = serde_json::from_value(json!({
        "denyCountries": [], "denyIps": [], "unknown": "block"
    }))
    .unwrap();
    assert_eq!(
        serde_json::to_value(guard).unwrap(),
        json!({
            "denyCountries": [], "unknown": "block"
        })
    );
}

#[test]
fn invalid_exit_ip_rules_are_rejected_instead_of_silently_removed() {
    for rule in [
        "",
        "example.org",
        "8.8.8.8:443",
        "[2001:4860::1]",
        "8.8.8.8/33",
        "2001:4860::1/129",
        "8.8.8.8/-1",
        "8.8.8.8/+24",
        "8.8.8.8/ 24",
        "8.8.8.8/24/25",
        "8.8.8.8/",
        "8.8.8.8/24.0",
        "8.8.08.8",
        "fe80::1%en0",
        "::ffff:8.8.8.8/80",
    ] {
        let input = json!({"denyCountries": [], "denyIps": [rule], "unknown": "block"});
        assert!(
            serde_json::from_value::<SiteEgressGuard>(input).is_err(),
            "{rule}"
        );
    }
    for ips in [
        json!(["8.8.8.8", " 8.8.8.8 "]),
        json!((0..257)
            .map(|i| format!("10.0.{}.{}", i / 256, i % 256))
            .collect::<Vec<_>>()),
        serde_json::Value::Null,
        json!("8.8.8.8"),
    ] {
        assert!(serde_json::from_value::<SiteEgressGuard>(json!({
            "denyCountries": [], "denyIps": ips, "unknown": "block"
        }))
        .is_err());
    }
}

#[test]
fn in_memory_guard_validation_cannot_bypass_ip_filters() {
    let mut group: SiteGroup = serde_json::from_value(json!({
            "id":"work", "name":"Work", "domains":["example.org"], "country":"auto", "strategy":"maxspeed",
            "egressGuard":{"denyCountries":[], "denyIps":["8.8.8.8"], "unknown":"block"}
        })).unwrap();
    group
        .egress_guard
        .as_mut()
        .unwrap()
        .deny_ips
        .push("8.8.8.8/33".into());
    assert_eq!(
        validate_site_policy(&SitePolicy {
            sites: BTreeMap::new(),
            groups: vec![group]
        }),
        Err(SitePolicyError::InvalidEgressGuard)
    );
}
