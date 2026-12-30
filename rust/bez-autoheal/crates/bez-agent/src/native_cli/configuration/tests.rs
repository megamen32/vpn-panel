use super::*;

// Protects: Smart DNS under the profile "everything through the VPN" still
// knows the ordinary list, and the person's own rules go first.
#[test]
fn the_ordinary_list_helps_a_profile_without_one() {
    let rule = |tag: &str, name: &str, way: &str| json!({"ruleTag":tag,"domain":[format!("domain:{name}")],"outboundTag":way});
    let running = json!({"api":{"tag":"bez-api"},"routing":{"rules":[
            rule("bez-user-1", "own.example", "direct"), rule("all", "everything.example", "server")]}});
    let ordinary = json!({"routing":{"rules":[rule("list", "blocked.example", "server")]}});
    let sites = dns_rules(&ordinary, &own_rules(running));
    assert_eq!(sites[0], json!(["direct", ["own.example"], []]));
    assert_eq!(sites[1], json!(["proxy", ["blocked.example"], []]));
    assert!(!json!(sites).to_string().contains("everything"));
}

#[test]
fn old_full_policy_editor_preserves_system_candidate_but_explicit_false_clears_it() {
    let current = json!({"groups":[{"id":"claude","selection":{"mode":"sticky","affinity":"egress-ip","allowSystem":true}}]});
    let older =
        json!({"groups":[{"id":"claude","selection":{"mode":"adaptive","affinity":"egress-ip"}}]});
    assert_eq!(
        preserve_selection_compat(&current, &older)["groups"][0]["selection"]["allowSystem"],
        true
    );
    let explicit = json!({"groups":[{"id":"claude","selection":{"mode":"adaptive","affinity":"egress-ip","allowSystem":false}}]});
    assert_eq!(
        preserve_selection_compat(&current, &explicit)["groups"][0]["selection"]["allowSystem"],
        false
    );
}

#[test]
fn clearing_optional_guard_removes_local_override_and_can_suppress_inherited_guard() {
    let guard = json!({"denyCountries":["RU"],"unknown":"block"});
    let before = json!({"id":"claude","egressGuard":guard});
    let after = json!({"id":"claude"});
    let fields = serde_json::from_value(json!({"egressGuard":guard})).unwrap();
    let cleared = changed_group_fields(fields, Some(&before), &after, &after, false).unwrap();
    assert!(!cleared.contains_key("egressGuard"));
    let inherited = changed_group_fields(
        serde_json::Map::new(),
        Some(&before),
        &after,
        &before,
        false,
    )
    .unwrap();
    assert_eq!(inherited.get("egressGuard"), Some(&Value::Null));
}
#[test]
fn dns_policy_preserves_order_and_ignores_ip_scopes() {
    let base = json!({"routing":{"rules":[
        {"domain":["domain:example.org"],"outboundTag":"direct"},
        {"domain":["full:chatgpt.com"],"balancerTag":"bez-us"},
        {"ip":["1.1.1.1"],"domain":["full:ignored.test"],"outboundTag":"block"}
    ]}});
    let runtime = json!({"routing":{"rules":[{"ruleTag":"bez-site-proxy","domain":["full:example.org"],"balancerTag":"bez-de"}]}});
    let rules = dns_rules(&base, &runtime);
    assert_eq!(rules[0], json!(["proxy", [], ["example.org"]]));
    assert_eq!(rules[1], json!(["direct", ["example.org"], []]));
    assert!(!serde_json::to_string(&rules)
        .unwrap()
        .contains("ignored.test"));
}

// Protects: one name in other letters does not switch Smart DNS off.
#[test]
fn names_reach_smart_dns_as_dns_carries_them() {
    let runtime = json!({"api":{"tag":"bez-api"},"routing":{"rules":[
        {"outboundTag":"direct","domain":["domain:рф","full:Пример.РФ","domain:a_b.example"]}
    ]}});
    let rules = dns_rules(&runtime, &runtime);
    assert_eq!(
        rules[0],
        json!(["direct", ["xn--p1ai"], ["xn--e1afmkfd.xn--p1ai"]])
    );
    bez_platform::policy::smart_dns::compile_smart_dns_config(
        &json!({"service":"","socksPort":28108,"rules":rules}),
        "macos",
        std::path::Path::new("/tmp/cache.db"),
        28108,
    )
    .unwrap();
}
