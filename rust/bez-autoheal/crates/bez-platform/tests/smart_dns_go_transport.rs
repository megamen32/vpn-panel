use bez_platform::policy::smart_dns::compile_smart_dns_go_transport;
use serde_json::json;
use std::{net::SocketAddrV4, path::Path};

fn candidate(endpoint: &str, platform: &str) -> serde_json::Value {
    compile_smart_dns_go_transport(
        &json!({"rules": [["proxy", ["via.example"], []]]}),
        platform,
        Path::new("unused-cache"),
        28108,
        endpoint.parse::<SocketAddrV4>().unwrap(),
    )
    .unwrap()
}

#[test]
fn desktop_dns_has_one_policy_authority_while_origin_resolution_stays_separate() {
    for platform in ["macos", "windows"] {
        let config = candidate("127.0.0.1:21553", platform);
        assert_eq!(config["dns"]["final"], "go-policy");
        assert_eq!(config["dns"]["disable_cache"], true);
        assert!(config["dns"].get("rules").is_none());
        assert!(config.get("experimental").is_none());
        assert_eq!(
            config["dns"]["servers"][0],
            json!({"type":"udp","tag":"go-policy","server":"127.0.0.1","server_port":21553})
        );
        assert_eq!(config["route"]["default_domain_resolver"], "upstream");
        let routes = config["route"]["rules"].as_array().unwrap();
        assert!(routes
            .iter()
            .any(|rule| rule["action"] == "resolve" && rule["server"] == "upstream"));
        assert!(routes.iter().any(|rule| rule["action"] == "reject"));
        let tun = config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["type"] == "tun")
            .unwrap();
        assert_eq!(
            tun["route_address"],
            json!(["203.0.113.1/32", "198.18.0.0/15"])
        );
    }
}

#[test]
fn refuses_nonlocal_resolvers_and_colliding_ports() {
    for endpoint in [
        "192.0.2.1:21553",
        "0.0.0.0:21553",
        "127.0.0.1:53",
        "127.0.0.1:28153",
        "127.0.0.1:28108",
        "127.0.0.1:0",
    ] {
        assert!(
            compile_smart_dns_go_transport(
                &json!({"rules":[]}),
                "macos",
                Path::new("unused-cache"),
                28108,
                endpoint.parse().unwrap()
            )
            .is_err(),
            "{endpoint}"
        );
    }
}
