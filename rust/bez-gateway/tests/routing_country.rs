use bez_gateway::compose::{compose, Options};
use serde_json::{json, Value};
use std::net::Ipv4Addr;

fn config(selector: &str, with_us: bool) -> Value {
    let vless = |tag: &str, address: &str| json!({"tag":tag, "protocol":"vless", "settings":{"vnext":[{"address":address,"port":443,"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]}});
    let mut servers = vec![vless("de-direct", "192.0.2.1")];
    if with_us {
        servers.push(vless("us-direct", "192.0.2.2"));
    }
    let policy = json!({"routing":{
    "balancers":[{"tag":"guarded","selector":[selector]},
                 {"tag":"other","selector":["de-direct"]}],
    "rules":[
        {"domain":["domain:chat.test", "domain:telegram.org"],"balancerTag":"guarded"},
        {"ip":["203.0.113.0/24"],"balancerTag":"guarded"},
        {"domain":["domain:video.test"],"balancerTag":"other"}
    ]}});
    let mut options = Options::new(Ipv4Addr::new(10, 77, 0, 9), Ipv4Addr::new(192, 0, 2, 53));
    options.telegram_source = Some("192.0.2.0/28".into());
    compose(&json!({"outbounds":servers}), &policy, &[], &options)
        .unwrap()
        .config
}

fn target(rule: &Value) -> &str {
    rule["outboundTag"]
        .as_str()
        .or_else(|| rule["balancerTag"].as_str())
        .unwrap()
}

fn routes(config: &Value) -> (&Value, &Value, &Value) {
    let rules = config["routing"]["rules"].as_array().unwrap();
    let domain = rules
        .iter()
        .find(|r| {
            r["domain"]
                .as_array()
                .is_some_and(|d| d.contains(&json!("domain:chat.test")))
        })
        .unwrap();
    let ip = rules
        .iter()
        .find(|r| r["ip"] == json!(["203.0.113.0/24"]))
        .unwrap();
    let telegram = rules
        .iter()
        .find(|r| r["inboundTag"] == json!(["telegram"]) && r["sourceIP"].is_array())
        .unwrap();
    (domain, ip, telegram)
}

#[test]
fn explicit_country_missing_blocks_every_associated_route_without_blocking_other_groups() {
    let c = config("us-preferred", false);
    let (domain, ip, telegram) = routes(&c);
    for rule in [domain, ip, telegram] {
        assert_eq!(target(rule), "deny");
    }
    assert!(c["routing"]["balancers"]
        .as_array()
        .unwrap()
        .iter()
        .all(|b| b["tag"] != "guarded"));
    assert_eq!(c["dns"]["hosts"]["domain:chat.test"], json!("10.77.0.9"));
    let other = c["routing"]["balancers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["tag"] == "other")
        .unwrap();
    assert_eq!(other["selector"], json!(["de-direct"]));
}

#[test]
fn available_explicit_country_stays_restricted_and_generic_group_still_works() {
    for (selector, with_us, expected) in [
        ("us-preferred", true, json!(["us-direct"])),
        ("all", false, json!(["de-direct"])),
    ] {
        let c = config(selector, with_us);
        let (domain, ip, telegram) = routes(&c);
        for rule in [domain, ip, telegram] {
            assert_eq!(target(rule), "guarded");
        }
        let group = c["routing"]["balancers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["tag"] == "guarded")
            .unwrap();
        assert_eq!(group["selector"], expected);
        assert_eq!(group["fallbackTag"], expected[0]);
    }
}
