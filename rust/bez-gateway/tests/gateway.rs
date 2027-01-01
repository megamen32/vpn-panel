use bez_gateway::compose::{compose, dns_answer, sample, Options};
use bez_gateway::dns;
use bez_gateway::names::Name;
use bez_gateway::pick::{groups, healths, pick, Health};
use bez_gateway::step::{fetched, step, Action, Model, Seen, Timing};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

const LAN: Ipv4Addr = Ipv4Addr::new(192, 168, 7, 9);
const DNS: Ipv4Addr = Ipv4Addr::new(77, 88, 8, 8);
const SPARE: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);

fn vless(tag: &str, address: &str, sni: &str) -> Value {
    json!({"tag":tag,"protocol":"vless",
        "settings":{"vnext":[{"address":address,"port":443,"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]},
        "streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":sni,"publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortId":"00","fingerprint":"chrome"}}})
}
fn servers() -> Value {
    json!({"outbounds":[
        vless("smart-de-relay","192.0.2.1","s.test"),
        vless("full-de-relay-mobile","192.0.2.1","de.test"),
        vless("full-de-relay","192.0.2.1","de.test"),
        vless("fi-helsinki-relay","192.0.2.1","fi.test"),
        vless("full-us-relay","192.0.2.1","us.test"),
        {"tag":"us-hysteria2","protocol":"hysteria","settings":{"address":"192.0.2.3","port":1}},
        vless("us-reality","192.0.2.2","www.test"),
        vless("de-direct","192.0.2.4","ya.test"),
        {"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}]})
}
fn policy() -> Value {
    json!([{"remarks":"auto","routing":{
        "balancers":[{"tag":"ai","selector":["us-hysteria2"]},{"tag":"de","selector":["de-hysteria2","fi-hysteria2"]},{"tag":"all","selector":["x"]}],
        "rules":[
            {"domain":["geosite:category-ru"],"outboundTag":"direct"},
            {"ip":["geoip:ru"],"outboundTag":"direct"},
            {"domain":["domain:google.com"],"outboundTag":"direct"},
            {"domain":["full:home.video.test"],"outboundTag":"direct"},
            {"domain":["domain:gemini.google.com"],"balancerTag":"ai"},
            {"domain":["domain:chat.test"],"balancerTag":"ai"},
            {"domain":["domain:chat.test"],"balancerTag":"de"},
            {"domain":["domain:video.test","full:one.test","regexp:.*"],"balancerTag":"de"},
            {"ip":["203.0.113.0/24"],"balancerTag":"de"},
            {"network":"tcp,udp","balancerTag":"all"}]}}])
}
fn made(before: &[String]) -> bez_gateway::compose::Composed {
    compose(&servers(), &policy(), before, &Options::new(LAN, DNS)).unwrap()
}

#[test]
fn can_advertise_a_synthetic_address_without_binding_it() {
    let dns_answer_ip = Ipv4Addr::new(203, 0, 113, 1);
    let options = Options {
        dns_answer: dns_answer_ip,
        ..Options::new(LAN, DNS)
    };
    let config = compose(&servers(), &policy(), &[], &options)
        .unwrap()
        .config;
    assert_eq!(dns_answer(&config), Some(dns_answer_ip));
    assert_eq!(
        config["dns"]["hosts"]["domain:chat.test"],
        json!(dns_answer_ip)
    );
    for listener in ["dns", "edge"] {
        let inbounds = config["inbounds"].as_array().unwrap();
        let inbound = inbounds.iter().find(|i| i["tag"] == listener).unwrap();
        assert_eq!(inbound["listen"], json!(LAN));
    }
}

#[test]
fn takes_varied_tcp_servers() {
    assert_eq!(
        made(&[]).chosen,
        [
            "full-de-relay-mobile",
            "fi-helsinki-relay",
            "us-reality",
            "de-direct"
        ]
    );
}

#[test]
fn order_of_the_subscription_does_not_change_the_configuration() {
    let first = made(&[]);
    let mut shuffled = servers();
    shuffled["outbounds"].as_array_mut().unwrap().reverse();
    let o = Options::new(LAN, DNS);
    let again = compose(&shuffled, &policy(), &first.chosen, &o).unwrap();
    assert_eq!(again, first);
}

#[test]
fn a_removed_server_is_replaced() {
    let mut less = servers();
    less["outbounds"]
        .as_array_mut()
        .unwrap()
        .retain(|s| s["tag"] != "us-reality");
    let o = Options::new(LAN, DNS);
    let chosen = compose(&less, &policy(), &made(&[]).chosen, &o)
        .unwrap()
        .chosen;
    assert_eq!(
        chosen,
        ["full-de-relay-mobile", "fi-helsinki-relay", "de-direct"]
    );
}

#[test]
fn groups_keep_their_countries() {
    let config = made(&[]).config;
    let group = |tag: &str| {
        let list = config["routing"]["balancers"].as_array().unwrap();
        list.iter().find(|b| b["tag"] == tag).unwrap()["selector"].clone()
    };
    assert_eq!(group("ai"), json!(["us-reality"]));
    assert_eq!(
        group("de"),
        json!(["full-de-relay-mobile", "fi-helsinki-relay", "de-direct"])
    );
    assert_eq!(config["routing"]["balancers"].as_array().unwrap().len(), 2);
}

/// Follows the rules the way Xray does: the first matching one decides.
fn target(config: &Value, inbound: &str, host: &str) -> String {
    let rules = config["routing"]["rules"].as_array().unwrap();
    let has = |v: &Value, f: &dyn Fn(&str) -> bool| {
        v.as_array()
            .is_none_or(|a| a.iter().any(|x| f(x.as_str().unwrap())))
    };
    let rule = rules
        .iter()
        .find(|r| {
            r["ip"].is_null()
                && has(&r["inboundTag"], &|t| t == inbound)
                && has(&r["domain"], &|d| Name::parse(d).unwrap().covers(host))
        })
        .unwrap();
    let tag = rule["balancerTag"]
        .as_str()
        .or(rule["outboundTag"].as_str());
    tag.unwrap().to_owned()
}

#[test]
fn sites_go_where_the_panel_says() {
    let config = made(&[]).config;
    for (host, edge, local) in [
        ("gemini.google.com", "ai", "ai"),
        ("mail.google.com", "direct", "direct"),
        ("a.chat.test", "ai", "ai"),
        ("notchat.test", "deny", "direct"),
        ("v.video.test", "de", "de"),
        ("home.video.test", "direct", "direct"),
        ("one.test", "de", "de"),
        ("a.one.test", "deny", "direct"),
    ] {
        assert_eq!(target(&config, "edge", host), edge, "{host}");
        assert_eq!(target(&config, "local", host), local, "{host}");
    }
}

#[test]
fn dns_leaves_direct_names_alone() {
    let config = made(&[]).config;
    let hosts = config["dns"]["hosts"].as_object().unwrap();
    assert_eq!(hosts["domain:gemini.google.com"], json!(LAN));
    assert!(!hosts.contains_key("domain:google.com"));
    let resolve = config["outbounds"].as_array().unwrap();
    let resolve = resolve.iter().find(|o| o["tag"] == "resolve").unwrap();
    let rules = resolve["settings"]["rules"].as_array().unwrap();
    assert_eq!(
        rules[1],
        json!({"action":"direct","domain":["full:home.video.test"]})
    );
    assert!(sample(&config).is_some());
}

#[test]
fn kvm_overrides_drive_dns_and_lan_socks_has_no_public_fallback() {
    let o = Options {
        site_rules: BTreeMap::from([
            ("one.test".to_owned(), false),
            ("extra.example".to_owned(), true),
        ]),
        telegram_source: Some("192.0.2.0/28".into()),
        ..Options::new(LAN, DNS)
    };
    let config = compose(&servers(), &policy(), &[], &o).unwrap().config;
    assert_eq!(config["dns"]["hosts"]["full:extra.example"], json!(LAN));
    assert!(config["dns"]["hosts"]["full:one.test"].is_null());
    assert_eq!(target(&config, "edge", "one.test"), "direct");
    assert_ne!(target(&config, "edge", "extra.example"), "deny");
    let rules = config["routing"]["rules"].as_array().unwrap();
    let socks = rules
        .iter()
        .position(|r| r["inboundTag"] == json!(["telegram"]))
        .unwrap();
    assert_eq!(rules[socks]["sourceIP"], json!(["192.0.2.0/28"]));
    assert!(rules[socks]["balancerTag"].is_string());
    assert_eq!(
        rules[socks + 1],
        json!({"inboundTag":["telegram"],"outboundTag":"deny"})
    );
    assert!(made(&[]).config["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .all(|i| i["tag"] != "telegram"));
}

#[test]
fn an_unusable_subscription_is_refused() {
    let o = Options::new(LAN, DNS);
    assert!(compose(
        &json!({"error":"subscription not found"}),
        &policy(),
        &[],
        &o
    )
    .is_err());
    assert!(compose(&servers(), &json!([]), &[], &o).is_err());
    assert!(compose(&servers(), &json!({}), &[], &o).is_err());
}

#[test]
fn names() {
    assert!(Name::parse("geosite:ru").is_none());
    assert!(Name::parse("domain:a..b").is_none());
    let name = Name::parse("domain:X.test").unwrap();
    assert!(name.covers("x.test") && name.covers("a.x.test") && !name.covers("ax.test"));
}

#[test]
fn dns_packets() {
    let mut packet = dns::question(7, "a.test");
    packet[2] = 0x81;
    packet[7] = 2;
    // An alias first, then the address.
    packet.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 9, 0, 2, 0xc0, 12]);
    packet.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 1, 2, 3, 4]);
    assert_eq!(dns::address(7, &packet), Some(Ipv4Addr::new(1, 2, 3, 4)));
    assert_eq!(dns::address(8, &packet), None);
    (0..packet.len()).for_each(|n| assert_eq!(dns::address(7, &packet[..n]), None));
}

fn model() -> Model {
    Model {
        fetch_at: 1000,
        ..Model::new(Some(LAN), DNS)
    }
}
fn seen(now: u64) -> Seen {
    Seen {
        now,
        lan: Some(LAN),
        running: true,
        local: Some(true),
        upstream: Some(true),
        spare: None,
    }
}
/// Feeds what was seen into the reducer and collects what it decided.
fn play(from: Model, views: impl IntoIterator<Item = Seen>) -> (Model, Vec<(u64, Action)>) {
    views.into_iter().fold((from, vec![]), |(m, mut log), s| {
        let (next, actions) = step(&m, &s, &Timing::default());
        log.extend(actions.into_iter().map(|a| (s.now, a)));
        (next, log)
    })
}

#[test]
fn a_healthy_gateway_is_left_alone() {
    let (_, log) = play(model(), (0..100).map(|n| seen(n * 5)));
    assert!(log.is_empty());
}

#[test]
fn a_crashing_engine_is_restarted_with_growing_pauses() {
    let down = |now| Seen {
        running: false,
        local: None,
        upstream: None,
        ..seen(now)
    };
    let (_, log) = play(model(), (0..200).map(down));
    let times: Vec<u64> = log.iter().map(|(t, _)| *t).collect();
    assert_eq!(times, [0, 1, 3, 7, 15, 31, 63, 123, 183]);
}

#[test]
fn a_silent_engine_is_restarted() {
    let mute = |n| Seen {
        local: Some(false),
        upstream: None,
        ..seen(n)
    };
    let (_, log) = play(model(), (0..3).map(mute));
    assert_eq!(log, [(2, Action::Restart)]);
}

#[test]
fn another_resolver_is_taken_only_when_it_answers() {
    let deaf = |spare| {
        move |n| Seen {
            upstream: Some(false),
            spare,
            ..seen(n)
        }
    };
    assert!(play(model(), (0..50).map(deaf(None))).1.is_empty());
    let (next, log) = play(model(), (0..4).map(deaf(Some(SPARE))));
    assert_eq!(
        log,
        [(
            2,
            Action::Render {
                lan: LAN,
                resolver: SPARE
            }
        )]
    );
    assert_eq!(next.resolver, SPARE);
}

#[test]
fn a_new_home_address_is_followed() {
    let other = Ipv4Addr::new(10, 0, 0, 5);
    let (next, log) = play(
        model(),
        [Seen {
            lan: Some(other),
            local: None,
            ..seen(1)
        }],
    );
    assert_eq!(
        log,
        [(
            1,
            Action::Render {
                lan: other,
                resolver: DNS
            }
        )]
    );
    assert_eq!(next.lan, Some(other));
    assert!(play(
        model(),
        [Seen {
            lan: None,
            running: false,
            ..seen(9999)
        }]
    )
    .1
    .is_empty());
}

#[test]
fn updates_are_retried_soon_and_repeated_rarely() {
    let timing = Timing::default();
    let (after, actions) = step(&model(), &seen(1000), &timing);
    assert_eq!(actions, [Action::Fetch]);
    assert_eq!(after.fetch_at, 1060);
    assert_eq!(fetched(&after, 1003, &timing).fetch_at, 2803);
}

#[test]
fn servers_are_written_in_the_form_new_xray_accepts() {
    let config = made(&[]).config;
    let first = &config["outbounds"][0];
    assert_eq!(
        first["settings"],
        json!({"address":"192.0.2.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"})
    );
    assert_eq!(
        first["streamSettings"],
        servers()["outbounds"][1]["streamSettings"]
    );
}

fn health(rows: &[(&str, u64, u64, u64)]) -> BTreeMap<String, Health> {
    rows.iter()
        .map(|(tag, probes, lost, average_ms)| {
            let health = Health {
                probes: *probes,
                lost: *lost,
                average_ms: *average_ms,
            };
            (tag.to_string(), health)
        })
        .collect()
}

#[test]
fn a_server_that_loses_connections_is_left_and_a_good_one_is_kept() {
    let members = ["home", "far", "dead"].map(str::to_owned);
    for (what, now, rows, expected) in [
        (
            "too early",
            None,
            vec![("home", 2, 0, 90), ("far", 3, 0, 300), ("dead", 3, 3, 0)],
            None,
        ),
        (
            "first choice",
            None,
            vec![("home", 3, 0, 90), ("far", 3, 0, 300), ("dead", 3, 3, 0)],
            Some("home"),
        ),
        (
            "every other time",
            Some("home"),
            vec![("home", 10, 5, 90), ("far", 10, 0, 300)],
            Some("far"),
        ),
        (
            "one lost probe",
            Some("home"),
            vec![("home", 10, 1, 90), ("far", 10, 0, 80)],
            None,
        ),
        (
            "a bit slower",
            Some("far"),
            vec![("home", 10, 0, 150), ("far", 10, 0, 300)],
            None,
        ),
        (
            "three times faster but below the shared noise floor",
            Some("far"),
            vec![("home", 10, 0, 15), ("far", 10, 0, 45)],
            None,
        ),
        (
            "much slower",
            Some("far"),
            vec![("home", 10, 0, 90), ("far", 10, 0, 900)],
            Some("home"),
        ),
        (
            "the whole network was down",
            Some("far"),
            vec![("home", 10, 4, 90), ("far", 10, 4, 100)],
            None,
        ),
        (
            "nothing works",
            Some("far"),
            vec![("home", 10, 10, 0), ("far", 10, 10, 0)],
            None,
        ),
        (
            "removed from the subscription",
            Some("old"),
            vec![("home", 10, 0, 90)],
            None,
        ),
    ] {
        assert_eq!(pick(now, &members, &health(&rows)), expected, "{what}");
    }
}

#[test]
fn reads_the_report_of_xray() {
    let report = json!({"observatory":{
        "a":{"alive":true,"health_ping":{"all":10,"average":334554981,"fail":2}},
        "b":{"health_ping":{"all":4,"fail":4}}}});
    assert_eq!(
        healths(&report),
        health(&[("a", 10, 2, 334), ("b", 4, 4, 0)])
    );
}

#[test]
fn every_group_of_the_configuration_can_be_moved() {
    let config = made(&[]).config;
    assert_eq!(groups(&config).len(), 2);
    assert_eq!(groups(&config)[0].1, ["us-reality"]);
}
