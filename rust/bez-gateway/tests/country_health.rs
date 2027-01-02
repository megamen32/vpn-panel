use bez_gateway::compose::{compose, sample, Options};
use bez_gateway::{health, names::Name};
use serde_json::{json, Value};
use std::net::Ipv4Addr;

const LAN: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 9);

fn config(other: bool, check_bound: bool, telegram_bound: bool, user_sites: bool) -> Value {
    let vless = json!({"tag":"de-direct","protocol":"vless","settings":{"vnext":[{"address":"192.0.2.1","port":443,"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]}});
    let mut guarded = vec!["domain:a.denied.test"];
    if check_bound {
        guarded.push("domain:www.gstatic.com");
    }
    if telegram_bound {
        guarded.push("domain:telegram.org");
    }
    let mut rules = vec![json!({"domain":guarded,"balancerTag":"guarded"})];
    if other {
        rules.push(json!({"domain":["domain:z.ok.test"],"balancerTag":"other"}));
    }
    let policy = json!({"routing":{
        "balancers":[{"tag":"guarded","selector":["us-preferred"]},
                     {"tag":"other","selector":["de-direct"]}],
        "rules":rules
    }});
    let mut options = Options::new(LAN, Ipv4Addr::new(192, 0, 2, 53));
    options.telegram_source = Some("192.0.2.0/28".into());
    if user_sites {
        options.site_rules.insert("new.example".into(), true);
        options
            .site_rules
            .insert("child.a.denied.test".into(), true);
    }
    compose(&json!({"outbounds":[vless]}), &policy, &[], &options)
        .unwrap()
        .config
}

fn fake_dns(config: &Value, host: &str) -> Option<Ipv4Addr> {
    if host == health::ORDINARY {
        return Some(Ipv4Addr::new(192, 0, 2, 53));
    }
    config["dns"]["hosts"]
        .as_object()
        .unwrap()
        .keys()
        .filter_map(|s| Name::parse(s))
        .any(|n| n.covers(host))
        .then_some(LAN)
}

fn check_route(config: &Value, host: &str) -> String {
    let rule = config["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| {
            r["inboundTag"]
                .as_array()
                .is_some_and(|tags| tags.contains(&json!("edge")))
                && r["domain"].as_array().is_some_and(|domains| {
                    domains
                        .iter()
                        .filter_map(|d| d.as_str().and_then(Name::parse))
                        .any(|n| n.covers(host))
                })
        })
        .unwrap();
    target(rule).to_owned()
}

fn target(rule: &Value) -> &str {
    rule["outboundTag"]
        .as_str()
        .or_else(|| rule["balancerTag"].as_str())
        .unwrap()
}

fn probes_only_working_site(check_bound: bool) {
    let c = config(true, check_bound, false, false);
    assert_eq!(
        sample(&c).as_deref(),
        Some("a.denied.test"),
        "DNS-only adoption can still use a deliberately blocked route"
    );
    let mut https = Vec::new();
    let result = health::check(
        &c,
        LAN,
        |host| fake_dns(&c, host),
        |host| {
            https.push(host.to_owned());
            Ok(host == "z.ok.test")
        },
    );
    assert!(result.is_ok(), "{result:?}; actual probes {https:?}");
    assert_eq!(https, ["z.ok.test"]);
}

#[test]
fn health_does_not_probe_first_denied_site() {
    probes_only_working_site(false);
}

#[test]
fn preferred_check_host_is_not_used_when_denied() {
    probes_only_working_site(true);
}

#[test]
fn intentionally_blocked_groups_are_accepted_with_an_explicit_status_and_no_https_probe() {
    let c = config(false, true, true, false);
    let mut https = Vec::new();
    let result = health::check(
        &c,
        LAN,
        |host| fake_dns(&c, host),
        |host| {
            https.push(host.to_owned());
            Ok(false)
        },
    );
    assert!(
        result
            .as_ref()
            .is_ok_and(|text| text.contains("заблокированы")),
        "{result:?}"
    );
    assert!(https.is_empty(), "{https:?}");
}

#[test]
fn generic_user_sites_choose_working_group_but_explicit_country_binding_is_preserved() {
    let c = config(true, false, false, true);
    assert_eq!(check_route(&c, "new.example"), "other");
    assert_eq!(check_route(&c, "child.a.denied.test"), "deny");
    let blocked = config(false, false, false, true);
    assert_eq!(check_route(&blocked, "new.example"), "deny");
}

#[test]
fn generic_telegram_listener_uses_working_group_but_explicit_binding_remains_denied() {
    for (bound, expected) in [(false, "other"), (true, "deny")] {
        let c = config(true, false, bound, false);
        let telegram = c["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["inboundTag"] == json!(["telegram"]) && r["sourceIP"].is_array())
            .unwrap();
        assert_eq!(target(telegram), expected);
    }
}

#[test]
fn routed_https_failure_still_fails_the_health_check() {
    let c = config(true, false, false, false);
    let mut https = Vec::new();
    let result = health::check(
        &c,
        LAN,
        |host| fake_dns(&c, host),
        |host| {
            https.push(host.to_owned());
            Ok(false)
        },
    );
    assert!(result.is_err());
    assert_eq!(https, ["z.ok.test"]);
}

#[test]
fn missing_route_is_not_reported_as_an_intentionally_blocked_policy() {
    let mut c = config(false, false, false, false);
    let rule = c["routing"]["rules"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|r| r["domain"].is_array())
        .unwrap();
    // A malformed/absent balancer is not proof of an intentional block.
    rule.as_object_mut().unwrap().remove("outboundTag");
    rule["balancerTag"] = json!("missing");
    let result = health::check(
        &c,
        LAN,
        |host| fake_dns(&c, host),
        |_| panic!("no available edge route should be contacted"),
    );
    assert!(result.is_err());
}
