use super::*;
use bez_platform::policy::site_rules::{SiteHost, SiteRoute};
fn policy() -> bez_platform::policy::site_rules::SitePolicy {
    serde_json::from_value(json!({"sites":{},"groups":[{"id":"claude","enabled":true,"name":"Claude","domains":["claude.ai"],"country":"any","strategy":"leastping","egressGuard":{"denyCountries":["RU"],"unknown":"block"}}]})).unwrap()
}
#[test]
fn guards_precede_direct_but_allow_private_canary_and_start_blocked() {
    let mut config = json!({"outbounds":[{"tag":"foreign","protocol":"vless"},{"tag":"direct","protocol":"freedom"}],
   "routing":{"balancers":[],"rules":[{"ruleTag":"bez-api","outboundTag":"api"},
   {"ruleTag":"bez-canary-node-foreign","inboundTag":["probe"],"outboundTag":"foreign"},
   {"ruleTag":"direct-sites","domain":["domain:claude.ai"],"outboundTag":"direct"}]}});
    materialize_guards(&mut config, &policy(), &Default::default()).unwrap();
    let rules = config["routing"]["rules"].as_array().unwrap();
    assert_eq!(rules[1]["ruleTag"], "bez-canary-node-foreign");
    assert_eq!(rules[2]["network"], "udp");
    assert_eq!(rules[2]["outboundTag"], "bez-egress-block");
    assert_eq!(rules[3]["balancerTag"], "bez-egress-guard-claude");
    assert_eq!(
        config["routing"]["balancers"][0]["fallbackTag"],
        "bez-egress-block"
    );
    assert_eq!(rules[4]["ruleTag"], "direct-sites");
    materialize_guards(
        &mut config,
        &bez_platform::policy::site_rules::SitePolicy::default(),
        &Default::default(),
    )
    .unwrap();
    assert!(!enabled(&config));
}
#[test]
fn a_site_the_person_sends_directly_leaves_its_guarded_group() {
    let mut policy = policy();
    for (site, route) in [
        ("cdn.claude.ai", SiteRoute::Direct),
        ("claude.ai", SiteRoute::Proxy),
        ("example.org", SiteRoute::Direct),
    ] {
        policy.sites.insert(SiteHost::parse(site).unwrap(), route);
    }
    let mut config = json!({"outbounds":[{"tag":"direct","protocol":"freedom"}],
        "routing":{"balancers":[],"rules":[{"ruleTag":"bez-api","outboundTag":"api"}]}});
    // Without consent the saved direct rule changes nothing.
    materialize_guards(&mut config, &policy, &Default::default()).unwrap();
    assert_eq!(config["routing"]["rules"].as_array().unwrap().len(), 3);
    let consent = ["cdn.claude.ai", "claude.ai", "example.org"]
        .map(|site| SiteHost::parse(site).unwrap())
        .into();
    // Twice: a second build must not add the rule again.
    materialize_guards(&mut config, &policy, &consent).unwrap();
    materialize_guards(&mut config, &policy, &consent).unwrap();
    let rules = config["routing"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 4);
    assert_eq!(rules[1]["ruleTag"], GUARDED_DIRECT);
    assert_eq!(rules[1]["domain"], json!(["full:cdn.claude.ai"]));
    assert_eq!(rules[1]["outboundTag"], "direct");
    assert_eq!(rules[2]["network"], "udp");
}
#[test]
fn materializer_rejects_reserved_blocker_collision_and_duplicate() {
    for blockers in [
        vec![json!({"tag":"bez-egress-block","protocol":"freedom"})],
        vec![
            json!({"tag":"bez-egress-block","protocol":"blackhole"}),
            json!({"tag":"bez-egress-block","protocol":"blackhole"}),
        ],
    ] {
        let mut config = json!({"outbounds":blockers,"routing":{"balancers":[],"rules":[]}});
        assert!(materialize_guards(&mut config, &policy(), &Default::default()).is_err());
    }
}

#[test]
fn process_binding_requires_owned_supervisor_and_its_actual_xray_child() {
    let supervisor = " 40 1 501 /Users/example/Library/Application Support/BezVPN/bez-native-xray";
    let child = " 41 40 501 /Users/example/Library/Application Support/BezVPN/bin/xray";
    assert!(owned_process_pair(supervisor, child, 40, 41, 501));
    assert!(!owned_process_pair(supervisor, child, 40, 41, 502));
    assert!(!owned_process_pair(
        supervisor,
        "41 99 501 /usr/local/bin/xray",
        40,
        41,
        501
    ));
    assert!(!owned_process_pair(
        "40 1 501 /bin/sleep",
        child,
        40,
        41,
        501
    ));
    assert!(!owned_process_pair(
        supervisor,
        "41 40 501 /bin/sleep",
        40,
        41,
        501
    ));
}
#[test]
fn observation_scope_rejects_restarted_engine_or_changed_overlay() {
    let value = EgressObservation {
        ip: "1.2.3.4".parse().unwrap(),
        country: "US".into(),
        checked_at_unix_ms: 1000,
        config_revision: "config".into(),
        network_key: "wifi".into(),
        network_path: "wifi+vpn-a".into(),
        route_revision: "route".into(),
        engine_pid: 41,
        source: "test".into(),
    };
    assert!(observation_scope_matches(
        &value,
        "config",
        "wifi",
        "wifi+vpn-a",
        "route",
        41
    ));
    assert!(!observation_scope_matches(
        &value,
        "config",
        "wifi",
        "wifi+vpn-b",
        "route",
        41
    ));
    assert!(!observation_scope_matches(
        &value,
        "config",
        "wifi",
        "wifi+vpn-a",
        "route",
        42
    ));
    assert!(!observation_scope_matches(
        &value,
        "config",
        "wifi",
        "wifi+vpn-a",
        "route",
        0
    ));
}

#[test]
fn busy_runtime_lock_defers_the_commit_and_keeps_the_previous_grant() {
    let root = std::env::temp_dir().join(format!("bez-egress-deferred-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let lease = root.join(bez_platform::adapters::egress_guard::LEASE_FILE);
    let granted = br#"{"schema":1,"grants":{"bez-egress-guard-claude":{"outboundTag":"de"}}}"#;
    fs::write(&lease, granted).unwrap();
    let deferred = reconcile_with(&root, || Err(COMMIT_DEFERRED.into()));
    assert_eq!(deferred.unwrap_err().to_string(), COMMIT_DEFERRED);
    assert_eq!(
        fs::read(&lease).unwrap(),
        granted,
        "a deferred tick must not revoke"
    );
    let failed = reconcile_with(&root, || Err("egress context changed during probe".into()));
    assert!(failed.is_err(), "other failures still fail the tick");
    let revoked: Value = serde_json::from_slice(&fs::read(&lease).unwrap()).unwrap();
    assert_eq!(revoked["grants"], json!({}));
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn probes_run_before_the_commit_takes_the_runtime_lock() {
    // The only runtime lock in the reconcile is the commit's, and it is
    // taken after the probe loop; the tick itself takes none.
    let source = include_str!("groups.rs");
    let inner = &source[source.find("fn reconcile_inner(").unwrap()..];
    let commit = inner.find("let _commit = commit_lock()?;").unwrap();
    assert!(inner.rfind("probe_route(").unwrap() < commit);
    assert!(inner.rfind("probe_site(").unwrap() < commit);
    assert!(!inner.contains("RuntimeLock::acquire"));
    let cli = include_str!("../../native_cli.rs");
    let tick = &cli[cli.find("pub(crate) fn egress_guard_tick").unwrap()..];
    let tick = &tick[..tick
        .find(
            "
}
",
        )
        .unwrap()];
    assert!(tick.contains("reconcile_committing_under_runtime_lock"));
    assert!(!tick.contains("RuntimeLock::acquire"));
}
#[test]
fn failed_reconcile_invalidates_previous_grant_for_watchdog() {
    let root = std::env::temp_dir().join(format!(
        "bez-egress-revoke-{}-{}",
        std::process::id(),
        secure_token().unwrap()
    ));
    fs::create_dir(&root).unwrap();
    let lease = root.join(bez_platform::adapters::egress_guard::LEASE_FILE);
    atomic_write(&lease, br#"{"schema":1,"configRevision":"old","enginePid":41,"grants":{"bez-egress-guard-claude":{"outboundTag":"foreign"}}}"#).unwrap();
    let result = finish_reconcile(&root, Err("egress context changed during probe".into()));
    assert!(result.is_err());
    let value: Value = serde_json::from_slice(&fs::read(&lease).unwrap()).unwrap();
    assert_eq!(value["grants"], json!({}));
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn guard_recheck_revokes_denied_exit_ips_even_in_an_allowed_country() {
    let mut observation = EgressObservation {
        ip: "8.8.8.8".parse().unwrap(),
        country: "FI".into(),
        checked_at_unix_ms: 1000,
        config_revision: "config".into(),
        network_key: "wifi".into(),
        network_path: "wifi+vpn".into(),
        engine_pid: 41,
        route_revision: "route".into(),
        source: "test".into(),
    };
    let open_guard =
        serde_json::from_value(json!({"denyCountries":[], "unknown":"block"})).unwrap();
    assert_eq!(
        guard_admission(Some(&observation), &open_guard, 2000),
        egress::Admission::Allowed
    );
    let restricted = serde_json::from_value(json!({
        "denyCountries":[], "denyIps":["8.8.8.0/24"], "unknown":"block"
    }))
    .unwrap();
    assert_eq!(
        guard_admission(Some(&observation), &restricted, 2000),
        egress::Admission::Denied
    );
    observation.ip = "1.1.1.1".parse().unwrap();
    assert_eq!(
        guard_admission(Some(&observation), &restricted, 2000),
        egress::Admission::Allowed
    );
    assert_eq!(
        guard_admission(Some(&observation), &restricted, 1000 + MAX_AGE_MS),
        egress::Admission::Unknown
    );
    assert_eq!(
        guard_admission(None, &restricted, 2000),
        egress::Admission::Unknown
    );
}

fn tags(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| (*v).to_owned()).collect()
}
#[test]
fn unconfirmed_auto_selection_still_offers_balancer_routes() {
    let balancer = tags(&["de-hysteria2", "de-hysteria2", "us-cdn", "bez-system"]);
    let usable = |tag: &str| tag != "bez-system";
    assert_eq!(
        guard_candidates(None, false, None, &balancer, usable),
        tags(&["de-hysteria2", "us-cdn"])
    );
    assert_eq!(
        guard_candidates(Some("us-cdn"), false, Some("fi"), &balancer, |_| true),
        tags(&["us-cdn", "fi", "de-hysteria2", "bez-system"])
    );
}
#[test]
fn manual_choice_is_the_only_guard_candidate() {
    let balancer = tags(&["de-hysteria2", "us-cdn"]);
    assert_eq!(
        guard_candidates(Some("bez-system"), true, Some("us-cdn"), &balancer, |_| {
            true
        }),
        tags(&["bez-system"])
    );
    assert!(guard_candidates(Some("gone"), true, None, &balancer, |t| t != "gone").is_empty());
}
#[test]
fn balancer_routes_put_fallback_first() {
    let config = json!({"routing":{"balancers":[
            {"tag":"other","selector":["x"]},
            {"tag":"bez-user-claude","fallbackTag":"de","selector":["us","de"]}]}});
    assert_eq!(
        balancer_routes(&config, "bez-user-claude"),
        tags(&["de", "us", "de"])
    );
    assert!(balancer_routes(&config, "missing").is_empty());
}
#[test]
fn previous_grant_reads_the_lease() {
    let lease = json!({"grants":{"bez-egress-guard-claude":{"outboundTag":"us-cdn"}}});
    assert_eq!(
        previous_grant(&lease, "bez-egress-guard-claude").as_deref(),
        Some("us-cdn")
    );
    assert_eq!(previous_grant(&json!({}), "bez-egress-guard-claude"), None);
}
#[test]
fn guard_outcome_names_alternatives_and_denials() {
    use egress::Admission::*;
    let allowed_alt = guard_outcome(&[("ru".into(), Denied), ("de".into(), Allowed)], Some("ru"));
    assert_eq!(allowed_alt.state, "allowed");
    assert_eq!(allowed_alt.reason, "alternative-route-allowed");
    assert_eq!(allowed_alt.route.as_deref(), Some("de"));
    let selected = guard_outcome(&[("de".into(), Allowed)], Some("de"));
    assert_eq!(selected.reason, "observed-egress-allowed");
    let first = guard_outcome(&[("de".into(), Allowed)], None);
    assert_eq!(first.reason, "observed-egress-allowed");
    let denied = guard_outcome(&[("ru".into(), Denied), ("x".into(), Unknown)], Some("ru"));
    assert_eq!(
        (denied.state, denied.reason),
        ("blocked", "observed-egress-denied")
    );
    let unknown = guard_outcome(&[], None);
    assert_eq!(
        (unknown.state, unknown.reason, unknown.route),
        ("blocked", "egress-unknown-or-stale", None)
    );
}
#[test]
fn site_trace_targets_ask_the_site_first_then_the_route_default() {
    let targets = trace_targets(Some("claude.ai"));
    assert_eq!(targets[0].0, "https://claude.ai/cdn-cgi/trace");
    assert_eq!(targets[0].1, "cloudflare-trace-site:claude.ai");
    assert_eq!(targets[1].0, "https://1.1.1.1/cdn-cgi/trace");
    assert_eq!(trace_targets(None).len(), 1);
    for bad in [
        "evil.com/x?",
        "a b.com",
        "localhost",
        "-x.com",
        "x..com",
        "EVIL.com",
    ] {
        assert_eq!(trace_targets(Some(bad)).len(), 1, "{bad}");
    }
}
#[test]
fn guarded_tcp_requires_current_grant_and_override_even_with_empty_normal_selector() {
    let tag = "bez-egress-guard-claude";
    let config = json!({"outbounds":[{"tag":"fi","protocol":"vless"}],"routing":{"rules":[
        {"network":"udp","domain":["domain:claude.ai"],"outboundTag":"bez-egress-block"},
        {"network":"tcp","domain":["domain:claude.ai"],"ruleTag":tag,"balancerTag":tag},
        {"domain":["domain:claude.ai"],"balancerTag":"bez-user-claude"}]}});
    let group = serde_json::from_value(json!({"id":"claude","name":"Claude","domains":["claude.ai"],
        "country":"any","strategy":"leastping","egressGuard":{"denyCountries":["RU"],"unknown":"block"}})).unwrap();
    let normal = "- Selecting Override:\n1\n- Selects:\n1";
    assert!(super::super::effective_route(normal, None).is_none());
    assert_eq!(tcp_guard(&config, &group), Some(tag));
    let mut earlier = config.clone();
    earlier["routing"]["rules"]
        .as_array_mut()
        .unwrap()
        .swap(1, 2);
    assert_eq!(tcp_guard(&earlier, &group), None);
    let evidence = json!({"pid":42,"revision":"rev","network":{"key":"wifi","path":"en0"},
        "lease":{"schema":1,"enginePid":42,"configRevision":"rev","networkKey":"wifi","networkPath":"en0",
            "grants":{tag:{"outboundTag":"fi","checkedAtUnixMs":1000,"expiresAtUnixMs":121000}}},
        "applied":{"applied":true,"enginePid":42,"configRevision":"rev","targets":{tag:"fi"}},
        "state":{"groups":[{"id":"claude","state":"allowed","route":"fi","selected":"de","site":"claude.ai",
            "observation":{"ip":"1.1.1.1","country":"FI","source":"cloudflare-trace-site:claude.ai","enginePid":42,
            "configRevision":"rev","networkKey":"wifi","networkPath":"en0","checkedAtUnixMs":1000,
            "routeRevision":route_revision(&config,"fi").unwrap()}}]}});
    let read = |data: &Value, target: &str, now| {
        guard_choice(
            &config,
            &group,
            tag,
            data,
            &format!("- Selecting Override:\n1 {target}\n- Selects:\n1 de"),
            now,
        )
    };
    assert_eq!(
        read(&evidence, "fi", 2000),
        Some(("fi".into(), "FI".into()))
    );
    for target in ["bez-egress-block", "de", ""] {
        assert!(read(&evidence, target, 2000).is_none());
    }
    assert!(read(&evidence, "fi", 121000).is_none());
    for field in [
        "/pid",
        "/revision",
        "/network/key",
        "/network/path",
        "/state/groups/0/state",
        "/applied/targets/bez-egress-guard-claude",
        "/lease/grants/bez-egress-guard-claude/outboundTag",
    ] {
        let mut stale = evidence.clone();
        *stale.pointer_mut(field).unwrap() = json!("changed");
        assert!(read(&stale, "fi", 2000).is_none(), "{field}");
    }
}
#[test]
fn guard_site_prefers_the_service_host() {
    let group: bez_platform::policy::site_rules::SiteGroup = serde_json::from_value(json!({
            "id":"claude","name":"Claude","domains":["anthropic.com","claude.ai"],
            "country":"any","strategy":"leastping","check":"claude"}))
    .unwrap();
    assert_eq!(guard_site(&group).as_deref(), Some("claude.ai"));
    let plain: bez_platform::policy::site_rules::SiteGroup = serde_json::from_value(json!({
            "id":"x","name":"X","domains":["example.org","example.net"],
            "country":"any","strategy":"leastping"}))
    .unwrap();
    assert_eq!(guard_site(&plain).as_deref(), Some("example.org"));
}
#[test]
fn site_observations_are_kept_apart_and_pruned_with_their_routes() {
    let mut state = json!({"schema":1,"routes":{"de":{"ip":"1"}}});
    let current = std::mem::take(slot(&mut state, Some("claude.ai")).unwrap());
    *slot(&mut state, Some("claude.ai")).unwrap() =
        with_route(current, "de", Some(json!({"ip":"2"})));
    assert_eq!(state["routes"]["de"]["ip"], "1");
    assert_eq!(state["sites"]["claude.ai"]["de"]["ip"], "2");
    let pruned = retain_bound(state.clone(), |tag| tag != "de");
    assert_eq!(pruned["routes"], json!({}));
    assert!(pruned.get("sites").is_none());
    let kept = retain_bound(state, |_| true);
    assert_eq!(kept["sites"]["claude.ai"]["de"]["ip"], "2");
}
#[test]
fn refresh_window_rejects_future_and_old_samples() {
    assert!(!needs_refresh(1_000, 30_000, REUSE_MS));
    assert!(needs_refresh(1_000, 62_000, REUSE_MS));
    assert!(needs_refresh(5_000, 1_000, REUSE_MS));
    assert!(
        needs_refresh(1_000, 1_000, 0),
        "a person asked for a new check"
    );
}

#[test]
fn blocked_tick_reaches_beyond_failed_probe_budget() {
    let routes = ["a", "b", "c", "d", "e", "f"].map(String::from);
    let previous = json!({"groups":[{"id":"claude","state":"blocked","checked":[{"route":"a"}]}]});
    let candidates = guard_candidates(None, false, None, &routes, |_| true);
    assert_eq!(retry_order(candidates.clone(), &previous, "other"), routes);
    assert_eq!(retry_order(vec!["a".into()], &previous, "claude"), ["a"]);
    let candidates = retry_order(candidates, &previous, "claude");
    assert_eq!(&candidates[..3], &["d", "e", "f"], "{previous}");
}

#[test]
fn an_observation_replaces_the_former_one_for_a_route_and_for_a_site() {
    for site in [None, Some("claude.ai")] {
        let state = json!({"schema":1,"routes":{"de":{"ip":"old"},"us":{"ip":"kept"}}});
        let state = remembered(state, site, "de", Some(json!({"ip":"new"}))).unwrap();
        let state = remembered(state, site, "fi", Some(json!({"ip":"first"}))).unwrap();
        let state = remembered(state, site, "fi", None).unwrap();
        let map = match site {
            None => &state["routes"],
            Some(host) => &state["sites"][host],
        };
        assert_eq!(map["de"], json!({"ip":"new"}));
        assert!(map.get("fi").is_none());
        assert_eq!(state["routes"]["us"], json!({"ip":"kept"}));
    }
}

#[test]
fn a_check_of_one_server_is_not_taken_over_by_the_guard() {
    // The order that the client's configuration really has: the rule of the
    // local network has no tag and stands before the checks.
    let mut config = json!({"outbounds":[{"tag":"de","protocol":"vless"},{"tag":"direct","protocol":"freedom"}],
        "routing":{"balancers":[],"rules":[
            {"ruleTag":"bez-api","inboundTag":["bez-api"],"outboundTag":"bez-api"},
            {"type":"field","ip":["10.0.0.0/8"],"outboundTag":"direct"},
            {"ruleTag":"bez-dns-no-host","inboundTag":["bez-dns-tls"],"outboundTag":"block"},
            {"ruleTag":"bez-canary-node-de","inboundTag":["bez-canary-node-de"],"outboundTag":"de"}]}});
    materialize_guards(&mut config, &policy(), &Default::default()).unwrap();
    let place = |wanted: &dyn Fn(&Value) -> bool| {
        config["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .position(wanted)
            .unwrap()
    };
    let guard = place(&|rule| rule["ruleTag"] == "bez-egress-guard-claude");
    assert!(place(&|rule| rule["ruleTag"] == "bez-canary-node-de") < guard);
    assert!(place(&|rule| rule["ruleTag"] == "bez-dns-no-host") < guard);
    assert!(guard < place(&|rule| rule["ip"].is_array()));
}
