use bez_platform::policy::windows_full_tun::{
    compile, FullTunError, FullTunRequest, TransportProof,
};
use serde_json::json;

fn fixture() -> FullTunRequest {
    FullTunRequest {
        socks_port: 10808,
        upstream: "203.0.113.42".parse().unwrap(),
        control_plane: vec![
            "2001:db8::1".parse().unwrap(),
            "203.0.113.42".parse().unwrap(),
        ],
        transport: TransportProof {
            ipv4_tcp: true,
            ipv4_udp: true,
            ipv6_tcp: true,
            ipv6_udp: true,
        },
    }
}

#[test]
fn full_has_both_default_routes_and_no_direct_final() {
    let value = compile(&fixture()).unwrap();
    let tun = &value["inbounds"][0];
    assert_eq!(tun["route_address"], json!(["0.0.0.0/0", "::/0"]));
    assert_eq!(
        tun["address"],
        json!(["172.19.0.1/30", "fdfe:dcba:9876::1/126"])
    );
    assert_eq!(tun["auto_route"], true);
    assert_eq!(tun["strict_route"], true);
    assert_eq!(value["route"]["final"], "bez-xray");
    assert_eq!(value["outbounds"].as_array().unwrap().len(), 1);
    assert_eq!(value["outbounds"][0]["server"], "127.0.0.1");
    assert_eq!(value["outbounds"][0]["server_port"], 10808);
    assert!(value["outbounds"][0].get("network").is_none());
}

#[test]
fn only_exact_upstream_and_control_addresses_are_excluded() {
    let value = compile(&fixture()).unwrap();
    assert_eq!(
        value["inbounds"][0]["route_exclude_address"],
        json!(["203.0.113.42/32", "2001:db8::1/128"])
    );
}

#[test]
fn unproven_transports_cannot_yield_full() {
    type TransportToggle = fn(&mut TransportProof);
    let cases: [(&str, TransportToggle); 4] = [
        ("ipv4_tcp", |p| p.ipv4_tcp = false),
        ("ipv4_udp", |p| p.ipv4_udp = false),
        ("ipv6_tcp", |p| p.ipv6_tcp = false),
        ("ipv6_udp", |p| p.ipv6_udp = false),
    ];
    for (name, turn_off) in cases {
        let mut req = fixture();
        turn_off(&mut req.transport);
        assert!(matches!(
            compile(&req),
            Err(FullTunError::UnverifiedTransport(_))
        ));
        assert!(compile(&req).unwrap_err().to_string().contains(name));
    }
}

#[test]
fn invalid_addresses_or_unavailable_socks_fail_before_config() {
    let mut req = fixture();
    req.socks_port = 0;
    assert!(matches!(compile(&req), Err(FullTunError::InvalidSocksPort)));
    for invalid in [
        "::",
        "0.0.0.0",
        "127.0.0.1",
        "::ffff:8.8.8.8",
        "224.1.2.3",
        "ff02::1",
        "255.255.255.255",
        "fe80::1",
    ] {
        let mut req = fixture();
        req.upstream = invalid.parse().unwrap();
        assert!(matches!(
            compile(&req),
            Err(FullTunError::InvalidExclusion(_))
        ));
    }
}

#[test]
fn ordinary_dns_inside_tun_uses_the_same_tunnel() {
    let value = compile(&fixture()).unwrap();
    assert_eq!(
        value["route"]["rules"],
        json!([{"inbound":["tun-in"],"port":[53],"action":"hijack-dns"}])
    );
    let resolver = &value["dns"]["servers"][0];
    assert_eq!(resolver["detour"], "bez-xray");
    assert_eq!(resolver["type"], "https");
    assert!(resolver["server"]
        .as_str()
        .unwrap()
        .parse::<std::net::IpAddr>()
        .is_ok());
    assert_eq!(resolver["tls"]["server_name"], "cloudflare-dns.com");
}
