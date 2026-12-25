use super::*;

#[test]
fn compiler_emits_complete_macos_config_for_empty_policy() {
    let config = compile_smart_dns_config(
        &json!({"rules": []}),
        "macos",
        Path::new("/tmp/smart-dns-cache.db"),
        28_108,
    )
    .expect("Smart DNS config");

    assert!(config.get("dns").is_some());
    assert!(config.get("route").is_some());
    assert_eq!(config["inbounds"][0]["listen_port"], 28_153);
}

#[test]
fn compiler_preserves_proxy_and_direct_policy_shapes() {
    let config = compile_smart_dns_config(
        &json!({
            "rules": [
                ["direct", [], ["direct.example"]],
                ["proxy", ["proxy.example"], []]
            ]
        }),
        "macos",
        Path::new("/tmp/smart-dns-cache.db"),
        28_108,
    )
    .expect("Smart DNS config");
    let rules = config["dns"]["rules"].as_array().expect("DNS rules");

    assert!(rules
        .iter()
        .any(|rule| { rule["domain"] == json!(["direct.example"]) && rule["action"] == "route" }));
    assert!(rules.iter().any(|rule| {
        rule["domain"] == json!(["proxy.example"])
            && rule["answer"] == json!(["*. 5 IN A 203.0.113.1"])
    }));
}

#[test]
fn compiler_keeps_the_shared_windows_composition_complete() {
    let config = compile_smart_dns_config(
        &json!({"rules": []}),
        "windows",
        Path::new("C:/BezVPN/dns.db"),
        28_108,
    )
    .expect("Smart DNS config");

    assert_eq!(config["inbounds"][0]["listen_port"], 53);
    assert_eq!(config["inbounds"][1]["tag"], "dns6");
    assert_eq!(config["inbounds"][2]["interface_name"], "BezVPN Smart DNS");
    assert_eq!(
        [0, 1].map(|rule| &config["route"]["rules"][rule]["inbound"]),
        [&json!(["dns", "dns6"]); 2]
    );
}
