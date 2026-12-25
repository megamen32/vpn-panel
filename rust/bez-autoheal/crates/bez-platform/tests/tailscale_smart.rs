use bez_platform::adapters::tailscale_smart::{
    client_plan, gateway_plan, ClientConfig, ClientPlatform, GatewayConfig, Observation,
};
use serde_json::json;

fn config() -> ClientConfig {
    serde_json::from_value(json!({
        "gateway": "100.64.77.10",
        "prefixes": ["203.0.113.1/32"],
        "domains": ["claude.ai", "anthropic.com"]
    }))
    .unwrap()
}
fn observation() -> Observation {
    Observation::from_json(
        &json!({
            "BackendState":"Running",
            "Self":{"ID":"self-id","TailscaleIPs":["100.84.94.127"]},
            "Peer":{"key":{"ID":"gateway-id","Online":true,"Active":true,
                "TailscaleIPs":["100.64.77.10"],
                "PrimaryRoutes":["203.0.113.1/32"],
                "AllowedIPs":["100.64.77.10/32","203.0.113.1/32"],
                "CurAddr":"10.77.0.40:41641","Relay":"hel"}}
        }),
        &json!({"RouteAll":false, "CorpDNS":true, "WantRunning":true,
            "ExitNodeID":"unrelated-existing-exit"}),
    )
    .unwrap()
}
#[test]
fn mac_plan_uses_scoped_resolvers_and_keeps_default_route_and_magicdns() {
    let p = client_plan(&config(), &observation(), ClientPlatform::Macos).unwrap();
    assert!(p.ready, "{:?}", p.blockers);
    assert_eq!(p.domains, vec!["anthropic.com", "claude.ai"]);
    assert!(p.enable_route_acceptance);
    assert_eq!(p.resolvers.len(), 2);
    assert!(p
        .resolvers
        .iter()
        .all(|r| r.contents.contains("nameserver 100.64.77.10")));
    assert!(p
        .resolvers
        .iter()
        .all(|r| r.path.starts_with("/etc/resolver/bez-tailscale-")));
    assert!(p
        .resolvers
        .iter()
        .any(|r| r.contents.contains("domain claude.ai")));
    let v = serde_json::to_string(&p).unwrap();
    assert!(!v.contains("--exit-node"));
    assert!(!v.contains("networksetup"));
}
#[test]
fn default_route_advertisement_does_not_authorize_smart_subnet() {
    let mut o = observation();
    o.peers[0].primary_routes = vec!["0.0.0.0/0".into(), "::/0".into()];
    o.peers[0].allowed_ips = vec!["100.64.77.10/32".into(), "0.0.0.0/0".into()];
    let p = client_plan(&config(), &o, ClientPlatform::Macos).unwrap();
    assert!(!p.ready);
    assert!(p.blockers.iter().any(|s| s.contains("203.0.113.1/32")));
}
#[test]
fn disabled_tailnet_is_a_blocker_not_an_implicit_login() {
    let mut o = observation();
    o.backend_state = "Stopped".into();
    let p = client_plan(&config(), &o, ClientPlatform::Macos).unwrap();
    assert!(!p.ready);
    assert!(p.blockers.iter().any(|s| s.contains("Stopped")));
}
#[test]
fn route_ownership_must_match_selected_gateway() {
    let mut o = observation();
    o.peers[0].primary_routes.clear();
    let mut foreign = o.peers[0].clone();
    foreign.id = "other".into();
    foreign.addresses = vec!["100.64.1.1".into()];
    foreign.primary_routes = vec!["203.0.113.1/32".into()];
    o.peers.push(foreign);
    assert!(
        !client_plan(&config(), &o, ClientPlatform::Macos)
            .unwrap()
            .ready
    );
}
#[test]
fn reject_default_routes_public_gateways_and_invalid_domains() {
    for value in [
        json!({"gateway":"8.8.8.8","domains":["claude.ai"]}),
        json!({"gateway":"100.64.77.10","prefixes":["0.0.0.0/0"],"domains":["claude.ai"]}),
        json!({"gateway":"100.64.77.10","prefixes":["10.77.0.0/24"],"domains":["claude.ai"]}),
        json!({"gateway":"100.64.77.10","domains":["x\nnameserver 1.1.1.1"]}),
        json!({"gateway":"100.64.77.10","domains":["tailbb5a62.ts.net"]}),
        json!({"gateway":"100.64.77.10","domains":["localhost"]}),
    ] {
        let c: ClientConfig = serde_json::from_value(value).unwrap();
        assert!(client_plan(&c, &observation(), ClientPlatform::Macos).is_err());
    }
}
#[test]
fn normalizes_suffix_selectors_without_shell_interpolation() {
    let mut c = config();
    c.domains = vec![
        "*.Claude.AI.".into(),
        "domain:anthropic.com".into(),
        "claude.ai".into(),
    ];
    let p = client_plan(&c, &observation(), ClientPlatform::Windows).unwrap();
    assert!(p.ready);
    assert_eq!(p.domains, vec!["anthropic.com", "claude.ai"]);
    assert!(p.resolvers.is_empty());
    assert_eq!(
        p.nrpt_namespaces,
        vec![".anthropic.com", "anthropic.com", ".claude.ai", "claude.ai"]
    );
}
#[test]
fn relay_home_region_is_not_reported_as_active_derp_when_direct() {
    let o = observation();
    assert_eq!(o.peers[0].connection_type(), "direct");
    let mut o = o;
    o.peers[0].current_address.clear();
    assert_eq!(o.peers[0].connection_type(), "derp");
    o.peers[0].peer_relay = "100.64.1.2".into();
    assert_eq!(o.peers[0].connection_type(), "peer-relay");
}
#[test]
fn gateway_plan_preserves_existing_advertisements_and_uses_scoped_rules() {
    let c: GatewayConfig = serde_json::from_value(json!({
        "gateway":"100.64.77.10",
        "dnsTarget":"10.77.0.40:2053",
        "tlsTarget":"10.77.0.40:2443"
    }))
    .unwrap();
    let p = gateway_plan(
        &c,
        &["0.0.0.0/0".into(), "::/0".into(), "10.0.0.0/24".into()],
    )
    .unwrap();
    assert!(p.advertise_routes.contains(&"0.0.0.0/0".into()));
    assert!(p.advertise_routes.contains(&"10.0.0.0/24".into()));
    assert!(p.advertise_routes.contains(&"203.0.113.1/32".into()));
    assert!(p.nft_rules.contains("iifname \"tailscale0\""));
    assert!(p.nft_rules.contains("10.77.0.40:2053"));
    assert!(p.nft_rules.contains("10.77.0.40:2443"));
    assert!(!p.nft_rules.contains("flush ruleset"));
    assert!(!p.nft_rules.contains("masquerade"));
}
