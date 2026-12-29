use bez_core::policy::smart_dns::{compile_smart_dns_config, prepare_voice};
use serde_json::json;

#[test]
fn live_voice() {
    let mut engine = json!({"inbounds":[{"protocol":"socks","listen":"127.0.0.1"}],"routing":{"balancers":[{"tag":"guard","selector":["sticky"]}],"rules":[{"type":"field","domain":["domain:claude.ai"],"balancerTag":"guard"},{"type":"field","network":"tcp,udp","outboundTag":"direct"}]}});
    prepare_voice(&mut engine, "guard", 31000).unwrap();
    let dns = compile_smart_dns_config(
        &json!({"rules":[],"voicePort":31000}),
        "macos",
        "cache".as_ref(),
        28108,
    )
    .unwrap();
    assert_eq!(dns["outbounds"][2]["server_port"], 31000);
    assert_eq!(
        dns["inbounds"][1]["route_address"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    if std::env::var_os("VOICE_PACKETS").is_some() {
        assert!(std::process::Command::new("python3")
            .args(["tests/voice_live.py", &engine.to_string(), &dns.to_string()])
            .status()
            .unwrap()
            .success());
    }
}
