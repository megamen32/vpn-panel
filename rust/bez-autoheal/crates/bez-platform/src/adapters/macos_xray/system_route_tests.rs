use super::*;
#[test]
fn native_tun_suppresses_system_route_before_binding_physical_interface() {
    let source = serde_json::json!({
        "inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":28108},
            {"tag":"bez-canary-node-bez-system","listen":"127.0.0.1","port":49191,"protocol":"socks","settings":{"auth":"noauth"}}],
        "outbounds":[{"tag":"de-route","protocol":"vless"},{"tag":"bez-system","protocol":"freedom","settings":{"domainStrategy":"UseIPv4"}}],
        "routing":{"balancers":[{"tag":"docs","selector":["de-route","bez-system"],"fallbackTag":"bez-system"}],"rules":[
            {"type":"field","ruleTag":"bez-canary-node-bez-system","inboundTag":["bez-canary-node-bez-system"],"outboundTag":"bez-system"},
            {"type":"field","domain":["domain:claude.ai"],"balancerTag":"docs"}]}
    });
    let (bytes, _) =
        prepare_native_tun_config(&serde_json::to_vec(&source).unwrap(), "en0").unwrap();
    let config: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(!config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["tag"] == "bez-system"));
    assert!(!config["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["tag"] == "bez-canary-node-bez-system"));
    assert!(!config["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["outboundTag"] == "bez-system"));
    assert_eq!(
        config["routing"]["balancers"][0]["selector"],
        serde_json::json!(["de-route"])
    );
    assert_ne!(
        config["routing"]["balancers"][0]["fallbackTag"],
        "bez-system"
    );
}
