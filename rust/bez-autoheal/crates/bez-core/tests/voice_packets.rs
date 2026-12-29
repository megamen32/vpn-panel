use bez_core::policy::smart_dns::install_voice;
use serde_json::json;
use std::process::Command;

#[test]
#[ignore = "requires Xray and Python with PySocks"]
fn voice_packets() {
    for (current, other) in [("8.8.4.4", "1.1.1.1"), ("1.1.1.1", "8.8.4.4")] {
        let mut config = json!({
            "inbounds":[{"protocol":"socks","listen":"127.0.0.1","settings":{"auth":"noauth"}}],
            "routing":{"balancers":[{"tag":"bez-egress-guard-claude","selector":["sticky"]}],
            "rules":[{"type":"field","domain":["domain:claude.ai"],"balancerTag":"bez-egress-guard-claude"},
                     {"type":"field","network":"tcp,udp","outboundTag":"direct"}]}
        });
        install_voice(&mut config, &json!([current]), "bez-egress-guard-claude").unwrap();
        assert!(Command::new("python3")
            .args([
                "tests/voice_packets.py",
                current,
                other,
                &config.to_string()
            ])
            .status()
            .unwrap()
            .success());
    }
}
