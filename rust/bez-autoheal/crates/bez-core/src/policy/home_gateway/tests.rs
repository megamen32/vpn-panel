use super::*;

const EDGE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);

fn group(hosts: &[&str], kept: Option<Kept>) -> Group {
    Group {
        hosts: hosts.iter().map(|host| host.to_string()).collect(),
        kept,
    }
}
fn run(from: Standing, seen: &[Seen], now: u64) -> (Standing, Why) {
    let site = group(&["video.example"], None);
    let mut last = (from, why("", ""));
    for seen in seen {
        last = decide(last.0, &site, seen, now);
    }
    last
}
fn policy(value: Value) -> SitePolicy {
    serde_json::from_value(value).unwrap()
}

// Protects: one lucky answer does not take the VPN away from this computer.
#[test]
fn the_router_gets_a_group_only_after_three_tries_in_a_row() {
    let ok = Seen::Opened;
    let bad = Seen::Failed("video.example".into());
    let two = run(Standing::default(), &[ok.clone(), ok.clone()], 0);
    assert_eq!((two.0.carrier, two.1.code), (Carrier::Own, "trying"));
    assert_eq!(run(two.0, &[ok.clone()], 0).0.carrier, Carrier::Router);
    let broken = run(two.0, &[bad, ok.clone(), ok.clone()], 0);
    assert_eq!(broken.0.carrier, Carrier::Own);
}

// Protects: sites never stay at a router that is gone or stopped working.
#[test]
fn the_computer_takes_the_vpn_back() {
    let at_router = Standing::found_at_router();
    for (seen, code) in [
        (Seen::NoRouter, "no-router"),
        (Seen::Unsigned, "unsigned"),
        (Seen::Missing(vec!["new.example".into()]), "missing"),
    ] {
        let (next, why) = run(at_router, &[seen], 0);
        assert_eq!((next.carrier, why.code), (Carrier::Own, code));
    }
    let bad = Seen::Failed("video.example".into());
    assert_eq!(run(at_router, &[bad.clone()], 0).0.carrier, Carrier::Router);
    let back = run(at_router, &[bad.clone(), bad], 1_000).0;
    assert_eq!(back.carrier, Carrier::Own);
    let good = [Seen::Opened, Seen::Opened, Seen::Opened];
    assert_eq!(run(back, &good, 2_000).0.carrier, Carrier::Own);
    assert_eq!(run(back, &good, 1_000 + REST_MS).0.carrier, Carrier::Router);
}

// Protects: the kill switch stays on this computer whatever the router says.
#[test]
fn a_guarded_group_is_never_left_to_the_router() {
    for (kept, code) in [
        (Kept::Guard, "guard"),
        (Kept::Country, "country"),
        (Kept::Picked, "picked"),
        (Kept::Unnamed, "addresses"),
    ] {
        let site = group(&["a.example"], Some(kept));
        let (next, why) = decide(Standing::found_at_router(), &site, &Seen::Opened, 0);
        assert_eq!((next.carrier, why.code), (Carrier::Own, code));
    }
}

#[test]
fn groups_are_read_from_the_rules_of_the_engine() {
    let config = json!({"routing":{"rules":[
        {"inboundTag":["bez-canary-main"],"balancerTag":"main"},
        {"domain":["full:open.example"],"outboundTag":"direct"},
        {"domain":["domain:video.example","full:open.example"],"balancerTag":"main"},
        {"domain":["domain:guarded.example"],"balancerTag":"bez-user-work"},
        {"domain":["domain:chat.example"],"balancerTag":"chat"},
        {"ip":["198.51.100.0/24"],"balancerTag":"chat"}]}});
    let guarded = policy(json!({"sites":{},"groups":[{"id":"work","name":"Work",
        "domains":["guarded.example"],"country":"auto","strategy":"leastping",
        "egressGuard":{"denyCountries":["RU"],"unknown":"block"}}]}));
    let automatic = BTreeMap::new();
    let found = groups(&config, &guarded, false, &automatic);
    assert_eq!(found["main"], group(&["video.example"], None));
    assert_eq!(found["bez-user-work"].kept, Some(Kept::Guard));
    assert_eq!(found["chat"].kept, Some(Kept::Unnamed));
    assert_eq!(
        groups(&config, &guarded, true, &automatic)["main"].kept,
        Some(Kept::Country)
    );
    let by_hand = ["main", "bez-user-work"].map(|tag| (tag.to_owned(), "de".to_owned()));
    let found = groups(&config, &guarded, false, &by_hand.into());
    assert_eq!(found["main"].kept, Some(Kept::Picked));
    assert_eq!(found["bez-user-work"].kept, Some(Kept::Guard));
}

// Protects: a site that the router sends past the VPN is noticed by name.
#[test]
fn the_entrance_and_the_missing_sites_come_from_the_answers_of_the_router() {
    let real = Ipv4Addr::new(93, 184, 216, 34);
    let answers = BTreeMap::from([
        ("a.example".to_owned(), vec![EDGE]),
        ("b.example".to_owned(), vec![real]),
    ]);
    assert_eq!(entrance(&answers), Some(EDGE));
    let site = group(&["a.example", "b.example", "c.example"], None);
    assert_eq!(missing(&site, &answers, EDGE), ["b.example", "c.example"]);
    let only_real = BTreeMap::from([("b.example".to_owned(), vec![real])]);
    assert_eq!(entrance(&only_real), None);
    let two = BTreeMap::from([
        ("a.example".to_owned(), vec![EDGE]),
        ("b.example".to_owned(), vec![Ipv4Addr::new(203, 0, 113, 1)]),
    ]);
    assert_eq!(entrance(&two), None);
}

#[test]
fn the_entrance_is_an_exit_that_no_rule_names() {
    let before = json!({"outbounds":[{"tag":"direct","protocol":"freedom"}]});
    let door = Entrance {
        address: EDGE,
        interface: "en0".into(),
    };
    let mut config = before.clone();
    place(&mut config, Some(&door)).unwrap();
    place(&mut config, Some(&door)).unwrap();
    assert!(placed(&config, &door));
    assert_eq!(config["outbounds"].as_array().unwrap().len(), 2);
    place(&mut config, None).unwrap();
    assert_eq!(config, before);
}
