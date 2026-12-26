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

/// A group that asks for a country must be served only by that country's
/// exits. Xray picks a balancer member by measurement (or, with the observer
/// off, by fallbackTag) — never by selector order — so a foreign route in the
/// selector is a real leak of the group to the wrong exit.
#[test]
fn a_country_group_selects_only_that_countrys_exits() {
    let outbound = |tag: &str| SiteOutboundInput {
        tag: tag.to_owned(),
        protocol: SiteOutboundProtocol::Hysteria2,
    };
    let config = SiteRoutingConfig {
        outbounds: vec![outbound("de-hysteria2"), outbound("us-hysteria2")],
        balancers: vec![
            SiteBalancerInput {
                tag: "bez-de".into(),
                selector: vec!["de-hysteria2".into()],
                fallback_tag: Some("de-hysteria2".into()),
            },
            SiteBalancerInput {
                tag: "bez-ai-us".into(),
                selector: vec!["us-hysteria2".into()],
                fallback_tag: Some("us-hysteria2".into()),
            },
        ],
        countries: BTreeMap::from([
            ("de-hysteria2".to_owned(), SiteCountry::parse("de").unwrap()),
            ("us-hysteria2".to_owned(), SiteCountry::parse("us").unwrap()),
        ]),
    };
    let group: SiteGroup = serde_json::from_value(json!({
        "id":"ai","name":"AI","domains":["claude.ai"],
        "country":"us","strategy":"leastping","check":"neutral"
    }))
    .unwrap();
    let policy = SitePolicy {
        sites: BTreeMap::new(),
        groups: vec![group],
    };
    let out = site_materialize(&config, &policy, "bez-de", None).unwrap();
    let balancer = out
        .balancers
        .iter()
        .find(|b| b.tag == "bez-user-ai")
        .expect("group balancer");
    assert_eq!(balancer.selector, vec!["us-hysteria2".to_string()]);
    assert_eq!(balancer.fallback_tag.as_deref(), Some("us-hysteria2"));
}
