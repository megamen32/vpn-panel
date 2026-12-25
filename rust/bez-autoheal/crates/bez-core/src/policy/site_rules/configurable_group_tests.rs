use super::*;
use serde_json::json;
fn group() -> SiteGroup {
    serde_json::from_value(json!({"id":"project-docs","name":"Docs","domains":["docs.example.org"],"country":"auto","strategy":"leastping","check":"neutral"})).unwrap()
}
#[test]
fn legacy_enabled_default_and_named_group_validation_are_generic() {
    let group = group();
    assert!(group.enabled);
    assert_eq!(site_group_tag(&group), "bez-user-project-docs");
    assert!(validate_site_policy(&SitePolicy {
        sites: BTreeMap::new(),
        groups: vec![group]
    })
    .is_ok());
    for id in ["bez-ai-us", "0123456789AB", "research_work"] {
        assert!(valid_group_id(id));
    }
    for id in ["", "../main", "bad id", "-bad"] {
        assert!(!valid_group_id(id));
    }
}
#[test]
fn group_alias_cannot_claim_main_control_or_another_group() {
    for tag in [
        "bez-de",
        "bez-all",
        "bez-api",
        "bez-block",
        "bez-control-direct",
        "bez-group-overlay-host",
        "bez-canary-de",
    ] {
        let mut group = group();
        group.routing_tag = Some(tag.into());
        assert!(
            validate_site_policy(&SitePolicy {
                sites: BTreeMap::new(),
                groups: vec![group]
            })
            .is_err(),
            "{tag}"
        );
    }
    let mut one = group();
    one.routing_tag = Some("bez-research".into());
    let mut two = group();
    two.id = "another".into();
    two.domains = vec![site_host("other.example.org").unwrap()];
    two.routing_tag = one.routing_tag.clone();
    assert!(validate_site_policy(&SitePolicy {
        sites: BTreeMap::new(),
        groups: vec![one, two]
    })
    .is_err());
}
