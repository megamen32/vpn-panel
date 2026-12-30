use super::*;
fn fixture() -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "bez-native-config-{}-{}",
        std::process::id(),
        secure_token().unwrap()
    ));
    fs::create_dir(&root).unwrap();
    fs::write(root.join("state"), "mode=smart\n").unwrap();
    fs::write(root.join("endpoint"), "auto-maxspeed\n").unwrap();
    fs::write(root.join("proxy-mode"), "mode=http\n").unwrap();
    fs::write(root.join("ports"), "socks=28108\nhttp=28109\n").unwrap();
    root
}

struct TransactionFixture(PathBuf);
impl Drop for TransactionFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn transaction_fixture() -> TransactionFixture {
    let root = fixture();
    fs::create_dir(root.join("bin")).unwrap();
    fs::write(root.join("config-base.json"), b"old base").unwrap();
    fs::write(root.join("config.json"), b"old config").unwrap();
    TransactionFixture(root)
}
fn sized_binary(path: &Path, bytes: u64, marker: u8) {
    use std::io::{Seek, SeekFrom};
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).unwrap();
    file.set_len(bytes).unwrap();
    if bytes != 0 {
        file.write_all(&[marker]).unwrap();
        file.seek(SeekFrom::Start(bytes - 1)).unwrap();
        file.write_all(&[marker]).unwrap();
    }
    file.sync_all().unwrap();
}
fn assert_binary(path: &Path, bytes: u64, marker: u8) {
    let data = fs::read(path).unwrap();
    assert_eq!(data.len() as u64, bytes);
    assert_eq!(data[0], marker);
    assert_eq!(data[data.len() - 1], marker);
    assert!(data[1..data.len() - 1].iter().all(|byte| *byte == 0));
}
// Actual bundled P asset sizes: both exceed the JSON/state limit.
const GEOIP_BYTES: u64 = 19_174_472;
const GEOSITE_BYTES: u64 = 10_561_207;

#[test]
fn profile_transaction_does_not_copy_or_modify_unchanged_large_geo_assets() {
    let state = transaction_fixture();
    let root = &state.0;
    let geoip = root.join("bin/geoip.dat");
    let geosite = root.join("bin/geosite.dat");
    sized_binary(&geoip, GEOIP_BYTES, 17);
    sized_binary(&geosite, GEOSITE_BYTES, 29);
    let before = [
        fs::metadata(&geoip).unwrap().modified().unwrap(),
        fs::metadata(&geosite).unwrap().modified().unwrap(),
    ];
    let saved = SavedFiles::capture(root, &profile_saved_paths(&BTreeMap::new()), false).unwrap();
    assert!(
        !saved.backup.join("bin").exists(),
        "unchanged engine assets were copied"
    );
    atomic_write(&root.join("config.json"), b"new config").unwrap();
    saved.finish(Ok("profile committed".to_owned())).unwrap();
    assert_eq!(fs::read(root.join("config.json")).unwrap(), b"new config");
    assert_binary(&geoip, GEOIP_BYTES, 17);
    assert_binary(&geosite, GEOSITE_BYTES, 29);
    assert_eq!(fs::metadata(&geoip).unwrap().modified().unwrap(), before[0]);
    assert_eq!(
        fs::metadata(&geosite).unwrap().modified().unwrap(),
        before[1]
    );
}

#[test]
fn profile_transaction_restores_replaced_large_geo_assets_on_failure() {
    let state = transaction_fixture();
    let root = &state.0;
    let geoip = root.join("bin/geoip.dat");
    let geosite = root.join("bin/geosite.dat");
    sized_binary(&geoip, GEOIP_BYTES, 31);
    sized_binary(&geosite, GEOSITE_BYTES, 43);
    let assets = BTreeMap::from([
        ("geoip.dat".to_owned(), b"new geoip".to_vec()),
        ("geosite.dat".to_owned(), b"new geosite".to_vec()),
    ]);
    let saved = SavedFiles::capture(root, &profile_saved_paths(&assets), false).unwrap();
    let backup = saved.backup.clone();
    atomic_write(&root.join("config.json"), b"candidate config").unwrap();
    for (name, bytes) in &assets {
        atomic_write(&root.join("bin").join(name), bytes).unwrap();
    }
    let error = saved.finish(Err("candidate rejected".into())).unwrap_err();
    assert!(error.to_string().contains("previous state restored"));
    assert_eq!(fs::read(root.join("config.json")).unwrap(), b"old config");
    assert_eq!(
        fs::read(root.join("config-base.json")).unwrap(),
        b"old base"
    );
    assert_eq!(fs::read(root.join("state")).unwrap(), b"mode=smart\n");
    assert_binary(&geoip, GEOIP_BYTES, 31);
    assert_binary(&geosite, GEOSITE_BYTES, 43);
    assert!(
        !backup.exists(),
        "successful rollback left a backup directory"
    );
}

#[test]
fn profile_snapshot_binary_limit_does_not_expand_json_or_other_paths() {
    let state = transaction_fixture();
    let root = &state.0;
    fs::remove_file(root.join("config.json")).unwrap();
    sized_binary(&root.join("config.json"), MAX_FILE + 1, 1);
    assert!(SavedFiles::capture(root, &["config.json"], false).is_err());
    sized_binary(&root.join("bin/geoip.dat"), MAX_GEO_ASSET + 1, 2);
    assert!(SavedFiles::capture(root, &["bin/geoip.dat"], false).is_err());
    sized_binary(&root.join("bin/other.dat"), MAX_FILE + 1, 3);
    assert!(SavedFiles::capture(root, &["bin/other.dat"], false).is_err());
    assert_eq!(
        fs::metadata(root.join("config.json")).unwrap().len(),
        MAX_FILE + 1
    );
    assert_eq!(
        fs::metadata(root.join("bin/geoip.dat")).unwrap().len(),
        MAX_GEO_ASSET + 1
    );
}

#[test]
fn geo_download_reader_accepts_large_binary_and_rejects_empty_or_oversized() {
    let state = transaction_fixture();
    let root = &state.0;
    let asset = root.join("geo-download");
    sized_binary(&asset, GEOIP_BYTES, 47);
    let bytes = read_geo_asset(&asset).unwrap();
    assert_eq!(bytes.len() as u64, GEOIP_BYTES);
    assert_eq!(bytes[0], 47);
    assert_eq!(bytes[bytes.len() - 1], 47);
    fs::remove_file(&asset).unwrap();
    sized_binary(&asset, 0, 0);
    assert!(read_geo_asset(&asset)
        .unwrap_err()
        .to_string()
        .contains("empty geo asset"));
    fs::remove_file(&asset).unwrap();
    sized_binary(&asset, MAX_GEO_ASSET + 1, 0);
    assert!(read_geo_asset(&asset).is_err());
}

fn base() -> Value {
    json!({
        "inbounds":[{"tag":"socks","listen":"127.0.0.1","port":28108,"protocol":"socks"},{"tag":"http","listen":"127.0.0.1","port":28109,"protocol":"http"}],
        "outbounds":[{"tag":"de-route","protocol":"vless"},{"tag":"us-route","protocol":"vless"},{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}],
        "routing":{"domainStrategy":"AsIs","balancers":[
            {"tag":"bez-de","selector":["de-route"],"fallbackTag":"de-route","strategy":{"type":"leastPing"}},
            {"tag":"bez-ai-us","selector":["us-route"],"fallbackTag":"us-route","strategy":{"type":"leastPing"}}
        ],"rules":[
            {"type":"field","domain":["domain:example.org"],"balancerTag":"bez-ai-us"},
            {"type":"field","network":"tcp,udp","balancerTag":"bez-de"}
        ]}
    })
}
#[test]
fn materializer_keeps_independent_scope_and_candidate_canaries() {
    let root = fixture();
    let before = base();
    let next = materialize(&root, &before, "smart", "auto-maxspeed").unwrap();
    assert_eq!(before, base(), "pure input was changed");
    assert!(next["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["domain"] == json!(["domain:example.org"]) && r["balancerTag"] == "bez-ai-us"));
    fs::write(root.join("config.json"), serde_json::to_vec(&next).unwrap()).unwrap();
    let map = bez_probes::xray_config::read_probe_map(&root.join("config.json")).unwrap();
    assert_eq!(map.len(), 2);
    assert_ne!(map["de-route"], map["us-route"]);
    assert_eq!(next["routing"]["rules"][0]["outboundTag"], "bez-api");
    assert_eq!(next["log"]["access"], "none");
    let expected = bez_platform::adapters::infrastructure::load_infrastructure()
        .unwrap()
        .routing
        .control_direct_cidrs;
    let control = next["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["ruleTag"] == "bez-control-direct");
    if expected.is_empty() {
        assert!(control.is_none());
    } else {
        assert_eq!(control.unwrap()["ip"], json!(expected));
    }
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn manual_pin_preserves_each_probe_target_and_custom_override() {
    let root = fixture();
    fs::write(
        root.join("custom-policy.json"),
        r#"{"block":["=blocked.example.org"],"direct":["direct.example.org"],"proxy":[]}"#,
    )
    .unwrap();
    let next = materialize(&root, &base(), "custom", "us-route").unwrap();
    let rules = next["routing"]["rules"].as_array().unwrap();
    assert!(rules
        .iter()
        .any(|r| r["ruleTag"] == "bez-canary-node-de-route" && r["outboundTag"] == "de-route"));
    assert!(rules
        .iter()
        .any(|r| r["ruleTag"] == "bez-custom-block" && r["outboundTag"] == "block"));
    assert!(rules
        .iter()
        .any(|r| r["ruleTag"] == "bez-custom-direct" && r["outboundTag"] == "direct"));
    assert!(rules
        .iter()
        .filter(|r| r["inboundTag"].is_null())
        .all(|r| r["balancerTag"].is_null()));
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn everything_through_the_vpn_ignores_marks_for_the_direct_way_and_forgets_none() {
    let root = fixture();
    let policy =
        r#"{"schema":2,"siteOverrides":{"direct.example.org":"direct"},"groupOverrides":{}}"#;
    fs::write(root.join("site-routing.json"), policy).unwrap();
    let marked = |profile: &str| {
        let next = materialize(&root, &base(), profile, "auto").unwrap();
        next["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| {
                rule["outboundTag"] == "direct"
                    && rule["domain"].to_string().contains("direct.example.org")
            })
    };
    assert!(marked("smart") && marked("ru"));
    assert!(!marked("all"));
    assert!(marked("smart"));
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn disabled_heal_overlay_is_not_reactivated_during_refresh() {
    let root = fixture();
    fs::write(root.join("heal-rules.json"), br#"{"enabled":false,"rules":[{"host":"repair.example.org","route":"proxy","expiresAt":4102444800}]}"#).unwrap();
    let next = materialize(&root, &base(), "smart", "auto").unwrap();
    assert!(!next["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|rule| rule["domain"] == json!(["full:repair.example.org"])));
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn save_only_custom_policy_does_not_activate_current_custom_profile() {
    let root = fixture();
    fs::write(root.join("state"), "mode=custom\n").unwrap();
    let desired = json!({"block":[],"direct":["example.org"],"proxy":[]});
    write_custom_policy(&root, &desired, false).unwrap();
    assert_eq!(
        optional_json(&root.join("custom-policy.json"), Value::Null).unwrap(),
        desired
    );
    assert!(!root.join("config.json").exists());
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn route_check_handles_compiled_lan_rules_without_relaxing_public_input() {
    let root = fixture();
    let mut config = base();
    config["routing"]["rules"] = json!([
        {"ruleTag":"lan-domains","type":"field","domain":["domain:local","domain:lan","domain:localhost","full:router.lan"],"outboundTag":"direct"},
        {"ruleTag":"lan-ip","type":"field","ip":["geoip:private"],"outboundTag":"direct"},
        {"type":"field","domain":["full:chatgpt.com","domain:openai.com"],"balancerTag":"bez-ai-us"},
        {"type":"field","network":"tcp,udp","balancerTag":"bez-de"}
    ]);
    let original = serde_json::to_vec(&config).unwrap();
    fs::write(root.join("config.json"), &original).unwrap();
    let decision = route_check(&root, "chatgpt.com").unwrap();
    assert_eq!(decision["host"], "chatgpt.com");
    assert_eq!(decision["route"], "proxy");
    assert_eq!(decision["target"], "bez-ai-us");
    assert_eq!(
        route_check(&root, "api.openai.com").unwrap()["target"],
        "bez-ai-us"
    );
    assert_eq!(
        route_check(&root, "example.net").unwrap()["target"],
        "bez-de",
        "a nonmatching LAN-only rule must never become an unconditional direct rule"
    );
    for input in [
        "local",
        "router.lan",
        "printer.local",
        "localhost",
        "127.0.0.1",
    ] {
        assert!(
            route_check(&root, input).is_err(),
            "private user input must remain rejected: {input}"
        );
    }
    assert_eq!(
        fs::read(root.join("config.json")).unwrap(),
        original,
        "inspection must preserve compiled LAN/direct rules byte-for-byte"
    );
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn route_check_preserves_mixed_internal_public_and_suffix_selectors() {
    let root = fixture();
    let mut config = base();
    config["routing"]["rules"] = json!([
        {"type":"field","domain":["domain:local","full:chatgpt.com"],"outboundTag":"direct"},
        {"type":"field","domain":["domain:org"],"outboundTag":"block"},
        {"type":"field","network":"tcp,udp","balancerTag":"bez-de"}
    ]);
    fs::write(
        root.join("config.json"),
        serde_json::to_vec(&config).unwrap(),
    )
    .unwrap();
    assert_eq!(
        route_check(&root, "chatgpt.com").unwrap()["route"],
        "direct"
    );
    assert_eq!(
        route_check(&root, "chatgpt.com.example.net").unwrap()["route"],
        "proxy"
    );
    assert_eq!(route_check(&root, "example.org").unwrap()["route"], "block");
    assert_eq!(route_check(&root, "example.net").unwrap()["route"], "proxy");
    fs::remove_dir_all(root).unwrap();
}
fn import_order_policy() -> Value {
    json!({
        "sites":{"exact.example.org":"direct"},
        "groups":[
            {"id":"alpha","enabled":true,"name":"Parent","domains":["example.org"],"country":"auto","strategy":"maxspeed",
             "selection":{"mode":"sticky","affinity":"egress-ip","allowSystem":true},
             "egressGuard":{"denyCountries":["RU"],"unknown":"block"},"maxLatencyMs":2000,"minSpeedMbps":5},
            {"id":"zulu","enabled":true,"name":"Child","domains":["api.example.org"],"country":"auto","strategy":"leastping"}
        ]
    })
}

#[test]
fn site_policy_import_accepts_reordered_equivalent_groups_without_runtime_writes() {
    let root = fixture();
    let mut config = base();
    config["routing"]["rules"] =
        json!([{"type":"field","network":"tcp,udp","balancerTag":"bez-de"}]);
    let config_bytes = serde_json::to_vec(&config).unwrap();
    fs::write(root.join("config.json"), &config_bytes).unwrap();
    fs::write(root.join("config-base.json"), &config_bytes).unwrap();
    fs::write(
        root.join("recommended-policy.json"),
        serde_json::to_vec(&import_order_policy()).unwrap(),
    )
    .unwrap();
    let local_bytes = br#"{ "schema":2, "siteOverrides":{}, "groupOverrides":{} }"#;
    fs::write(root.join("site-routing.json"), local_bytes).unwrap();
    let current = serde_json::to_value(merged_site_policy(&root).unwrap()).unwrap();
    assert_eq!(
        current["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|group| group["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["alpha", "zulu"]
    );
    let mut reordered = current.clone();
    reordered["groups"].as_array_mut().unwrap().reverse();
    let result = write_site_policy(&root, &reordered);
    assert!(
        result.is_ok(),
        "an equivalent import must not refresh the runtime: {result:?}"
    );
    let returned: Value = serde_json::from_str(&result.unwrap()).unwrap();
    assert_eq!(
        returned, current,
        "readback must use the persisted group order"
    );
    assert_eq!(
        serde_json::to_value(merged_site_policy(&root).unwrap()).unwrap(),
        current
    );
    assert_eq!(fs::read(root.join("config.json")).unwrap(), config_bytes);
    assert_eq!(
        fs::read(root.join("site-routing.json")).unwrap(),
        local_bytes
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn site_policy_import_group_order_preserves_specific_domain_priority() {
    let root = fixture();
    let config = site_config(&root, &base()).unwrap();
    let policy: sites::SitePolicy = serde_json::from_value(import_order_policy()).unwrap();
    sites::validate_site_policy(&policy).unwrap();
    let before = sites::site_materialize(&config, &policy, "bez-de", None).unwrap();
    let mut reordered = policy.clone();
    reordered.groups.reverse();
    let after = sites::site_materialize(&config, &reordered, "bez-de", None).unwrap();
    assert_eq!(
        serde_json::to_value(&before.overlay).unwrap(),
        serde_json::to_value(&after.overlay).unwrap(),
        "group display order must not alter domain matching priority"
    );
    assert_eq!(before.overlay[0].domain, ["full:exact.example.org"]);
    assert_eq!(before.overlay[0].outbound_tag.as_deref(), Some("direct"));
    assert_eq!(before.overlay[1].domain, ["domain:api.example.org"]);
    assert_eq!(
        before.overlay[1].balancer_tag.as_deref(),
        Some("bez-user-zulu")
    );
    assert_eq!(before.overlay[2].domain, ["domain:example.org"]);
    assert_eq!(
        before.overlay[2].balancer_tag.as_deref(),
        Some("bez-user-alpha")
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn current_site_overrides_do_not_drop_inherited_policy() {
    let root = fixture();
    fs::write(
        root.join("recommended-policy.json"),
        r#"{"sites":{"inherited.example.org":"proxy","changed.example.org":"direct"},"groups":[]}"#,
    )
    .unwrap();
    fs::write(root.join("site-routing.json"),r#"{"schema":2,"siteOverrides":{"changed.example.org":"proxy","local.example.org":"direct"},"groupOverrides":{}}"#).unwrap();
    let p = serde_json::to_value(merged_site_policy(&root).unwrap()).unwrap();
    assert_eq!(p["sites"]["inherited.example.org"], "proxy");
    assert_eq!(p["sites"]["changed.example.org"], "proxy");
    assert_eq!(p["sites"]["local.example.org"], "direct");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn smart_ru_direct_and_site_evidence_follow_compiled_order() {
    let state = TransactionFixture(fixture());
    let root = &state.0;
    let save = |profile| {
        let config = materialize(root, &base(), profile, "auto").unwrap();
        fs::write(
            root.join("config.json"),
            serde_json::to_vec(&config).unwrap(),
        )
        .unwrap();
    };
    save("smart");
    for (host, suffix) in [
        ("login.robokassa.ru", "ru"),
        ("soc-proof.su", "su"),
        ("test.xn--p1ai", "xn--p1ai"),
        ("m.vk.com", "vk.com"),
    ] {
        let result = route_check(root, host).unwrap();
        assert_eq!(result["route"], "direct", "{host}");
        assert_eq!(
            result["matchedRule"]["selector"],
            format!("domain:{suffix}")
        );
    }
    let other = route_check(root, "login.robokassa.ru.example.net").unwrap();
    assert_eq!(other["route"], "direct");
    assert_eq!(route_check(root, "example.org").unwrap()["route"], "proxy");
    assert_eq!(other["matchedRule"]["fallback"], true);
    save("all");
    assert_eq!(
        route_check(root, "login.robokassa.ru").unwrap()["route"],
        "proxy"
    );
}
#[test]
fn a_country_chosen_for_a_site_is_strict_visible_and_leaves_no_trace() {
    use bez_core::policy::{exit_country::ExitCountry, site_choice};
    let root = fixture();
    let host = sites::site_host("video.example.net").unwrap();
    let none = sites::SitePolicy::default();
    let us = site_choice::SiteChoice::Only(ExitCountry::Us);
    let chosen = site_choice::choose(&none, &none, &host, us).unwrap();
    let group = serde_json::to_value(&chosen.groups[0]).unwrap();
    let save = |overrides: Value| {
        let value = json!({"schema":2,"siteOverrides":{},"groupOverrides":overrides});
        fs::write(root.join("site-routing.json"), value.to_string()).unwrap();
        let config = materialize(&root, &base(), "smart", "auto-maxspeed").unwrap();
        fs::write(root.join("config.json"), config.to_string()).unwrap();
        config
    };
    let before = save(json!({}));
    let plain = route_check(&root, host.as_str()).unwrap();
    let config = save(json!({"only-us":{"owned":true,"values":group}}));
    let rules = config["routing"]["rules"].as_array().unwrap();
    assert!(rules
        .iter()
        .any(|rule| rule["ruleTag"] == "bez-egress-guard-only-us"));
    let decision = route_check(&root, host.as_str()).unwrap();
    assert_eq!(decision["route"], "proxy", "{decision}");
    assert_eq!(decision["group"], "Только США");
    assert_eq!(save(json!({}))["routing"], before["routing"]);
    assert_eq!(route_check(&root, host.as_str()).unwrap(), plain);
    fs::remove_dir_all(root).unwrap();
}
