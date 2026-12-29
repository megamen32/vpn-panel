use super::*;

#[test]
fn chatgpt_sites_refresh() {
    for stale in [true, false] {
        let root = fixture();
        let mut source = base();
        let selector = if stale {
            "full:chatgpt.site"
        } else {
            "domain:chatgpt.site"
        };
        source["routing"]["rules"][2]["domain"]
            .as_array_mut()
            .unwrap()
            .push(json!(selector));
        write(&root, "config-base.json", &source);
        write(
            &root,
            "site-routing.json",
            &json!({"schema":2,"siteOverrides":{"mine.chatgpt.site":"direct"},"groupOverrides":{}}),
        );
        write(&root, "config.json", &source);
        let mut publication = serde_json::to_value(recommended(&root, None).unwrap()).unwrap();
        publication["schema"] = json!(2);
        publication["revision"] = json!("2026-12-09.2");
        if stale {
            write(&root, "recommended-policy.json", &publication);
        }
        publication["revision"] = json!("2026-12-28.2");
        let response = json!({"bezRecommendations":publication});
        let apply = |dir: &Path| {
            let config = super::super::materialize(dir, &source, "smart", "auto-maxspeed")?;
            write(dir, "config.json", &config);
            Ok(String::new())
        };
        if stale {
            assert!(
                super::super::apply_recommendations(&root, &response, |_| Err("offline".into()))
                    .is_err()
            );
            assert_eq!(
                optional_json(&root.join("recommended-policy.json"), json!({})).unwrap()
                    ["revision"],
                "2026-12-09.2"
            );
        } else {
            apply(&root).unwrap();
        }
        super::super::apply_recommendations(&root, &response, apply).unwrap();
        super::super::apply_recommendations(&root, &response, |_| panic!("redundant refresh"))
            .unwrap();
        let runtime = optional_json(&root.join("config.json"), json!({})).unwrap();
        let dns = super::super::dns_rules(&source, &runtime);
        for (host, target) in [
            ("chatgpt.site", Some("bez-ai-us")),
            (
                "artem-merch-review.maha-grossomaha.chatgpt.site",
                Some("bez-ai-us"),
            ),
            (
                "artem-logo-keychains.maha-grossomaha.chatgpt.site",
                Some("bez-ai-us"),
            ),
            ("new.deep.chatgpt.site", Some("bez-ai-us")),
            ("notchatgpt.site", None),
            ("child.cdn.workos.com", None),
            ("mine.chatgpt.site", Some("direct")),
        ] {
            assert_eq!(first_target(&runtime, host).as_deref(), target, "{host}");
            let action = dns
                .iter()
                .find(|r| {
                    r[2].as_array().unwrap().contains(&json!(host))
                        || r[1]
                            .as_array()
                            .unwrap()
                            .iter()
                            .filter_map(Value::as_str)
                            .any(|s| host == s || host.ends_with(&format!(".{s}")))
                })
                .and_then(|r| r[0].as_str());
            assert_eq!(
                action,
                target.map(|s| if s == "direct" { "direct" } else { "proxy" }),
                "{host}"
            );
        }
        fs::remove_dir_all(root).unwrap();
    }
}
fn fixture() -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "bez-group-policy-{}-{}",
        std::process::id(),
        secure_token().unwrap()
    ));
    fs::create_dir(&root).unwrap();
    for (name, value) in [
        ("state", "mode=smart\n"),
        ("endpoint", "auto-maxspeed\n"),
        ("proxy-mode", "mode=http\n"),
        ("ports", "socks=28108\nhttp=28109\n"),
    ] {
        fs::write(root.join(name), value).unwrap();
    }
    root
}
fn base() -> Value {
    json!({
        "inbounds":[{"tag":"socks","listen":"127.0.0.1","port":28108,"protocol":"socks"},{"tag":"http","listen":"127.0.0.1","port":28109,"protocol":"http"}],
        "outbounds":[{"tag":"de-route","protocol":"vless"},{"tag":"us-route","protocol":"vless"},{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}],
        "routing":{"domainStrategy":"AsIs","balancers":[
            {"tag":"bez-de","selector":["de-route"],"fallbackTag":"de-route","strategy":{"type":"leastPing"}},
            {"tag":"bez-ai-us","selector":["us-route"],"fallbackTag":"us-route","strategy":{"type":"leastPing"}}
        ],"rules":[
            {"type":"field","domain":["full:blocked.openai.com"],"outboundTag":"block"},
            {"type":"field","domain":["full:direct.openai.com"],"outboundTag":"direct"},
            {"type":"field","domain":["domain:openai.com","full:cdn.workos.com","domain:antigravity.google","domain:t.me","domain:telegram.org"],"balancerTag":"bez-ai-us"},
            {"type":"field","ip":["149.154.160.0/20","203.0.113.0/24"],"balancerTag":"bez-ai-us"},
            {"type":"field","domain":["geosite:unknown-service"],"balancerTag":"bez-ai-us"},
            {"type":"field","network":"tcp,udp","balancerTag":"bez-de"}
        ]}
    })
}
fn write(root: &Path, name: &str, value: &Value) {
    fs::write(root.join(name), serde_json::to_vec(value).unwrap()).unwrap();
}
fn enabled_patch(enabled: bool) -> Value {
    json!({"schema":2,"siteOverrides":{},"groupOverrides":{"bez-ai-us":{"owned":false,"values":{"enabled":enabled}}}})
}
fn first_target(config: &Value, host: &str) -> Option<String> {
    config["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|rule| rule.get("inboundTag").is_none())
        .find(|rule| {
            rule["domain"].as_array().is_some_and(|selectors| {
                selectors.iter().filter_map(Value::as_str).any(|selector| {
                    selector.strip_prefix("full:") == Some(host)
                        || selector.strip_prefix("domain:").is_some_and(|suffix| {
                            host == suffix || host.ends_with(&format!(".{suffix}"))
                        })
                })
            })
        })
        .and_then(|rule| {
            rule["outboundTag"]
                .as_str()
                .or_else(|| rule["balancerTag"].as_str())
        })
        .map(str::to_owned)
}
#[test]
fn legacy_defaults_preserve_preferences_and_split_telegram_membership() {
    let root = fixture();
    write(&root, "config-base.json", &base());
    write(
        &root,
        "exit-country.json",
        &json!({"profiles":{},"ai":{"country":"auto","maxLatencyMs":850,"minSpeedMbps":5}}),
    );
    let policy = effective(&root, None).unwrap();
    let ai = policy
        .groups
        .iter()
        .find(|group| group.id == LEGACY_AI_ID)
        .unwrap();
    let telegram = policy
        .groups
        .iter()
        .find(|group| group.id == TELEGRAM_ID)
        .unwrap();
    assert_eq!(sites::site_group_tag(ai), LEGACY_AI_ID);
    assert!(ai.enabled && telegram.enabled);
    assert_eq!(ai.country.as_str(), "auto");
    assert_eq!(ai.strategy, sites::SiteGroupStrategy::MaxSpeed);
    assert_eq!(ai.max_latency_ms, Some(850.0));
    assert_eq!(ai.min_speed_mbps, Some(5.0));
    assert!(ai
        .domains
        .iter()
        .any(|host| host.as_str() == "antigravity.google"));
    assert!(!ai.domains.iter().any(|host| host.as_str() == "t.me"));
    assert!(telegram.domains.iter().any(|host| host.as_str() == "t.me"));
    assert_eq!(telegram.country.as_str(), "auto");
    let migrated = migrate_source(&base());
    assert!(migrated["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|rule| rule["ip"] == json!(["149.154.160.0/20"])
            && rule["balancerTag"] == "bez-user-telegram"));
    assert!(migrated["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|rule| rule["ip"] == json!(["203.0.113.0/24"]) && rule["balancerTag"] == "bez-ai-us"));
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn group_off_on_survives_refresh_and_preserves_exact_and_protected_rules() {
    let root = fixture();
    let source = base();
    write(&root, "config-base.json", &source);
    let before = effective(&root, None).unwrap();
    write(&root, "site-routing.json", &enabled_patch(false));
    let disabled = super::super::materialize(&root, &source, "smart", "auto-maxspeed").unwrap();
    let dns = super::super::dns_rules(&source, &disabled);
    assert_eq!(dns[0], json!(["block", [], ["blocked.openai.com"]]));
    assert_eq!(dns[1], json!(["direct", [], ["direct.openai.com"]]));
    assert_eq!(
        first_target(&disabled, "api.openai.com").as_deref(),
        Some("bez-de")
    );
    assert_eq!(
        first_target(&disabled, "blocked.openai.com").as_deref(),
        Some("block")
    );
    assert_eq!(
        first_target(&disabled, "direct.openai.com").as_deref(),
        Some("direct")
    );
    assert_eq!(
        first_target(&disabled, "t.me").as_deref(),
        Some("bez-user-telegram")
    );
    assert!(!disabled["routing"]["balancers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|b| b["tag"] == "bez-ai-us"));
    assert!(!disabled["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .any(|b| b["tag"] == "bez-canary-bez-ai-us"));
    assert!(!crate::native_cli::autoheal::configured_groups(&disabled).contains_key("bez-ai-us"));
    // Recommendation refresh retains subscription additions and local off.
    let mut published = serde_json::to_value(recommended(&root, None).unwrap()).unwrap();
    published["schema"] = json!(2);
    published["revision"] = json!("2026-12-09.1");
    published["groups"][0]["enabled"] = json!(true);
    write(&root, "recommended-policy.json", &published);
    let refreshed = super::super::materialize(&root, &source, "smart", "auto-maxspeed").unwrap();
    assert_eq!(
        first_target(&refreshed, "api.openai.com").as_deref(),
        Some("bez-de")
    );
    write(&root, "site-routing.json", &enabled_patch(true));
    let enabled = super::super::materialize(&root, &source, "smart", "auto-maxspeed").unwrap();
    let after = effective(&root, None).unwrap();
    assert_eq!(before, after);
    assert_eq!(
        first_target(&enabled, "api.openai.com").as_deref(),
        Some("bez-ai-us")
    );
    assert_eq!(
        first_target(&enabled, "cdn.workos.com").as_deref(),
        Some("bez-ai-us")
    );
    assert_eq!(first_target(&enabled, "child.cdn.workos.com"), None);
    write(&root, "config.json", &enabled);
    assert_eq!(
        super::super::route_check(&root, "child.cdn.workos.com").unwrap()["target"],
        "direct"
    );
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn deleted_presets_and_user_groups_remain_main_fallbacks() {
    let root = fixture();
    write(&root, "config-base.json", &base());
    let custom = json!({"id":"work-docs","name":"Documents","enabled":false,"domains":["docs.example.org"],"country":"auto","strategy":"leastping","check":"neutral"});
    write(
        &root,
        "site-routing.json",
        &json!({"schema":2,"siteOverrides":{},"groupOverrides":{
            "bez-ai-us":null,
            "work-docs":{"owned":true,"deleted":true,"values":custom}
        }}),
    );
    let actual = effective(&root, None).unwrap();
    assert!(!actual
        .groups
        .iter()
        .any(|g| g.id == "bez-ai-us" || g.id == "work-docs"));
    let runtime = super::super::materialize(&root, &base(), "smart", "auto").unwrap();
    assert_eq!(
        first_target(&runtime, "api.openai.com").as_deref(),
        Some("bez-de")
    );
    assert_eq!(
        first_target(&runtime, "docs.example.org").as_deref(),
        Some("bez-de")
    );
    assert!(!crate::native_cli::autoheal::configured_groups(&runtime)
        .contains_key("bez-user-work-docs"));
    let refreshed = effective(&root, None).unwrap();
    assert_eq!(actual, refreshed);
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn legacy_maximum_user_groups_fit_alongside_migrated_presets() {
    let root = fixture();
    write(&root, "config-base.json", &base());
    let groups=(0..24).map(|index| json!({"id":format!("{index:012x}"),"name":format!("Group {index}"),
            "domains":[format!("g{index}.example.org")],"country":"auto","strategy":"leastping","check":"neutral"})).collect::<Vec<_>>();
    write(
        &root,
        "site-routing.json",
        &json!({"sites":{},"groups":groups}),
    );
    let effective = effective(&root, None).unwrap();
    assert_eq!(effective.groups.len(), 26);
    let runtime = super::super::materialize(&root, &base(), "smart", "auto").unwrap();
    assert_eq!(
        crate::native_cli::autoheal::configured_groups(&runtime).len(),
        27
    );
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn zero_legacy_speed_is_imported_as_no_threshold() {
    let root = fixture();
    write(&root, "config-base.json", &base());
    write(
        &root,
        "recommended-policy.json",
        &json!({"schema":1,"sites":{},"groups":[],"ai":{"country":"us","maxLatencyMs":850,"minSpeedMbps":0}}),
    );
    assert!(recommended(&root, None)
        .unwrap()
        .groups
        .iter()
        .all(|group| group.min_speed_mbps.is_none()));
    write(
        &root,
        "exit-country.json",
        &json!({"ai":{"minSpeedMbps":0}}),
    );
    assert!(effective(&root, None)
        .unwrap()
        .groups
        .iter()
        .all(|group| group.min_speed_mbps.is_none()));
    let mut legacy = country::recommended_ai_defaults();
    legacy.min_speed_mbps = 0.0;
    let patch = legacy_country_patch(&root, legacy).unwrap();
    assert!(patch["groupOverrides"]["bez-ai-us"]["values"]["minSpeedMbps"].is_null());
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn recommended_domain_move_wins_over_inherited_membership_without_losing_other_extras() {
    let root = fixture();
    let mut source = base();
    source["bezPolicy"] = json!({"schema":1,"groups":[
        {"id":"old","routingTag":"bez-old","name":"Old","domains":["moved.example.org","extra.example.org"],"country":"auto","strategy":"leastping","check":"neutral"},
        {"id":"retired","routingTag":"bez-retired","name":"Retired","domains":["single.example.org"],"country":"auto","strategy":"leastping","check":"neutral"}
    ]});
    source["routing"]["balancers"] = json!([
        {"tag":"bez-de","selector":["de-route"],"fallbackTag":"de-route"},
        {"tag":"bez-old","selector":["us-route"],"fallbackTag":"us-route"},
        {"tag":"bez-retired","selector":["us-route"],"fallbackTag":"us-route"}
    ]);
    source["routing"]["rules"] = json!([
        {"type":"field","domain":["full:moved.example.org","domain:extra.example.org"],"balancerTag":"bez-old"},
        {"type":"field","domain":["full:single.example.org"],"balancerTag":"bez-retired"},
        {"type":"field","ip":["203.0.113.0/24"],"balancerTag":"bez-retired"},
        {"type":"field","network":"tcp,udp","balancerTag":"bez-de"}
    ]);
    write(&root, "config-base.json", &source);
    write(
        &root,
        "recommended-policy.json",
        &json!({"schema":2,"sites":{},"groups":[{
            "id":"new","name":"New owner","domains":["moved.example.org","single.example.org"],"country":"auto","strategy":"leastping","check":"neutral"
        }]}),
    );
    let policy = effective(&root, None).unwrap();
    assert!(policy
        .groups
        .iter()
        .find(|group| group.id == "old")
        .unwrap()
        .domains
        .iter()
        .all(|host| host.as_str() == "extra.example.org"));
    assert!(!policy.groups.iter().any(|group| group.id == "retired"));
    let runtime = super::super::materialize(&root, &source, "smart", "auto").unwrap();
    assert_eq!(
        first_target(&runtime, "moved.example.org").as_deref(),
        Some("bez-user-new")
    );
    assert_eq!(first_target(&runtime, "child.moved.example.org"), None);
    assert_eq!(
        first_target(&runtime, "single.example.org").as_deref(),
        Some("bez-user-new")
    );
    assert_eq!(
        first_target(&runtime, "extra.example.org").as_deref(),
        Some("bez-old")
    );
    assert!(!crate::native_cli::autoheal::configured_groups(&runtime).contains_key("bez-retired"));
    assert!(runtime["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|rule| rule["ip"] == json!(["203.0.113.0/24"]) && rule["balancerTag"] == "bez-de"));
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn legacy_country_updates_are_translated_without_reenabling_deleted_or_disabled_groups() {
    let root = fixture();
    write(&root, "config-base.json", &base());
    write(
        &root,
        "exit-country.json",
        &json!({"profiles":{},"ai":{"country":"auto"}}),
    );
    write(&root, "site-routing.json", &enabled_patch(false));
    let patch = legacy_country_patch(&root, country::recommended_ai_defaults()).unwrap();
    assert_eq!(
        patch["groupOverrides"]["bez-ai-us"]["values"]["enabled"],
        false
    );
    write(&root, "site-routing.json", &patch);
    write(&root, "exit-country.json", &json!({"profiles":{}}));
    let policy = effective(&root, None).unwrap();
    let group = policy
        .groups
        .iter()
        .find(|group| group.id == LEGACY_AI_ID)
        .unwrap();
    assert!(!group.enabled);
    assert_eq!(group.country.as_str(), "us");
    assert_eq!(group.strategy, sites::SiteGroupStrategy::MaxSpeed);
    write(
        &root,
        "site-routing.json",
        &json!({"schema":2,"siteOverrides":{},"groupOverrides":{"bez-ai-us":null}}),
    );
    let patch = legacy_country_patch(&root, country::recommended_ai_defaults()).unwrap();
    assert!(patch["groupOverrides"]["bez-ai-us"].is_null());
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn metadata_defaults_keep_subscription_domains_and_explicit_local_claims() {
    let root = fixture();
    let mut source = base();
    let group = json!({"id":"research","name":"Research","routingTag":"bez-research","enabled":true,"domains":["owned.example.org"],"country":"auto","strategy":"leastping","check":"neutral"});
    source["bezPolicy"] = json!({"schema":1,"groups":[group]});
    write(&root, "config-base.json", &source);
    write(
        &root,
        "recommended-policy.json",
        &json!({"schema":2,"revision":"2026-12-09.1","sites":{},"groups":[{
            "id":"research","name":"Research","domains":["default.example.org"],"country":"us","strategy":"maxspeed","check":"chatgpt","maxLatencyMs":850,"minSpeedMbps":5
        }]}),
    );
    let merged = effective(&root, None).unwrap();
    assert_eq!(merged.groups.len(), 1);
    assert_eq!(sites::site_group_tag(&merged.groups[0]), "bez-research");
    assert_eq!(merged.groups[0].domains.len(), 2);
    write(
        &root,
        "site-routing.json",
        &json!({"schema":2,"siteOverrides":{},"groupOverrides":{"research":{"owned":false,"values":{"enabled":false,"domains":["local.example.org"]}}}}),
    );
    let local = effective(&root, None).unwrap();
    assert!(!local.groups[0].enabled);
    assert_eq!(
        local.groups[0]
            .domains
            .iter()
            .map(|h| h.as_str())
            .collect::<Vec<_>>(),
        vec!["local.example.org"]
    );
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn fallback_without_explicit_ai_preference_has_no_preferred_country() {
    let defaults = merge_defaults(&json!({}), &base()).unwrap();
    let ai = defaults
        .groups
        .iter()
        .find(|group| group.id == LEGACY_AI_ID)
        .unwrap();
    assert_eq!(ai.country.as_str(), "auto");
    assert_eq!(ai.strategy, sites::SiteGroupStrategy::MaxSpeed);
    let telegram = defaults
        .groups
        .iter()
        .find(|group| group.id == TELEGRAM_ID)
        .unwrap();
    assert_eq!(telegram.country.as_str(), "us");
    let explicit = merge_defaults(
        &json!({
            "ai":{"country":"us", "maxLatencyMs":850, "minSpeedMbps":5}
        }),
        &base(),
    )
    .unwrap();
    assert_eq!(
        explicit
            .groups
            .iter()
            .find(|group| group.id == LEGACY_AI_ID)
            .unwrap()
            .country
            .as_str(),
        "us"
    );

    let root = fixture();
    write(&root, "config-base.json", &base());
    write(
        &root,
        "site-routing.json",
        &json!({
            "schema":2, "siteOverrides":{}, "groupOverrides":{
                "bez-ai-us":{"owned":false, "values":{"country":"fi", "strategy":"leastping"}}
            }
        }),
    );
    let preserved = effective(&root, None).unwrap();
    let ai = preserved
        .groups
        .iter()
        .find(|group| group.id == LEGACY_AI_ID)
        .unwrap();
    assert_eq!(ai.country.as_str(), "fi");
    assert_eq!(ai.strategy, sites::SiteGroupStrategy::LeastPing);
    fs::remove_dir_all(root).unwrap();
}
