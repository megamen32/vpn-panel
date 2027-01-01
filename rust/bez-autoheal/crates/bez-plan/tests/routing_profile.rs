use serde_json::{json, Value};

fn request(body: Value) -> Result<Value, String> {
    let args = ["routing-profile-plan".to_owned(), "--json".to_owned()];
    bez_plan::execute(&args, serde_json::to_vec(&body).unwrap().as_slice())
        .and_then(|result| result.ok_or_else(|| "planner returned no result".into()))
        .and_then(|result| Ok(serde_json::from_str::<Value>(&result)?))
        .map_err(|error| error.to_string())
}

#[test]
fn gateway_smart_is_the_default_and_never_takes_over_its_own_host() {
    let output = request(json!({"family":"routing_profile","profile":"gateway"})).unwrap();
    assert_eq!(
        output["plan"],
        json!({
            "profile":"gateway","policy":"smart","dns_integration":"dns_tun","host":"unchanged","lan":"smart"
        })
    );
}

#[test]
fn standalone_smart_captures_host_but_does_not_serve_the_lan() {
    let output =
        request(json!({"family":"routing_profile","profile":"standalone","policy":"smart"}))
            .unwrap();
    assert_eq!(
        output["plan"],
        json!({
            "profile":"standalone","policy":"smart","dns_integration":"dns_tun","host":"smart_dns","lan":null
        })
    );
}

#[test]
fn full_is_independent_of_the_profile() {
    for (profile, host, lan) in [
        ("standalone", "full_tunnel", json!(null)),
        ("gateway", "unchanged", json!("full")),
    ] {
        let output =
            request(json!({"family":"routing_profile","profile":profile,"policy":"full"})).unwrap();
        assert_eq!(output["plan"]["host"], host);
        assert_eq!(output["plan"]["lan"], lan);
    }
}

#[test]
fn adapters_use_explicit_capabilities_and_cannot_fallback_or_change_scope() {
    for (profile, policy, capability, action) in [
        ("gateway", "smart", "serve_lan_smart", "serve_lan_smart"),
        ("standalone", "full", "route_host_full", "route_host_full"),
    ] {
        let output = request(json!({"family":"routing_profile","profile":profile,
            "policy":policy,"capabilities":[capability]}))
        .unwrap();
        assert_eq!(output["action"], action);
    }
    for (profile, policy, capability) in [
        ("gateway", "full", "serve_lan_smart"),
        ("standalone", "smart", "serve_lan_smart"),
        ("gateway", "smart", "route_host_smart"),
    ] {
        assert!(request(json!({"family":"routing_profile","profile":profile,
            "policy":policy,"capabilities":[capability]}))
        .unwrap_err()
        .contains("unsupported"));
    }
}

#[test]
fn role_is_explicit_and_never_inferred_from_an_os() {
    for invalid in [
        json!({"family":"routing_profile","policy":"smart"}),
        json!({"family":"routing_profile","profile":"linux"}),
        json!({"family":"routing_profile","profile":"gateway","os":"linux"}),
        json!({"family":"routing_profile","profile":"gateway","policy":"bogus"}),
    ] {
        assert!(request(invalid).is_err());
    }
}

#[test]
fn dns_only_is_supported_for_either_smart_role_without_tun() {
    for (profile, host, cap, lan) in [
        ("gateway", "unchanged", "serve_lan_dns", json!("smart")),
        (
            "standalone",
            "system_dns",
            "configure_host_dns",
            json!(null),
        ),
    ] {
        let output = request(json!({"family":"routing_profile","profile":profile,
            "dns_integration":"dns_only","capabilities":[cap]}))
        .unwrap();
        assert_eq!(
            output["plan"],
            json!({
                "profile":profile, "policy":"smart", "dns_integration":"dns_only",
                "host":host, "lan":lan
            })
        );
        assert_eq!(output["action"], cap);
    }
}

#[test]
fn dns_only_must_not_claim_full_data_plane_or_fall_back_to_tun() {
    for profile in ["gateway", "standalone"] {
        let error = request(json!({"family":"routing_profile","profile":profile,
            "policy":"full","dns_integration":"dns_only"}))
        .unwrap_err();
        assert!(error.contains("full routing requires dns_tun"), "{error}");
    }
    let error = request(json!({"family":"routing_profile","profile":"standalone",
        "dns_integration":"dns_only","capabilities":["route_host_smart"]}))
    .unwrap_err();
    assert!(error.contains("unsupported"), "{error}");
}

#[test]
fn the_cli_checks_its_family_and_exposes_a_versioned_plan() {
    let args = ["routing-profile-plan".to_owned(), "--json".to_owned()];
    let data =
        br#"{"family":"routing_profile","profile":"gateway","capabilities":["serve_lan_smart"]}"#;
    let output = bez_plan::execute(&args, data.as_slice()).unwrap().unwrap();
    let output: Value = serde_json::from_str(&output).unwrap();
    assert_eq!(output["schema_version"], 1);
    assert_eq!(output["family"], "routing_profile");
    assert_eq!(output["action"], "serve_lan_smart");

    let other = br#"{"family":"geo_route"}"#;
    let err = bez_plan::execute(&args, other.as_slice()).unwrap_err();
    assert!(err
        .to_string()
        .contains("accepts only the routing_profile family"));
}

#[test]
fn malformed_or_duplicate_routing_config_is_rejected() {
    for raw in [
        br#"{"family":"routing_profile","profile":"gateway","profile":"standalone"}"#.as_slice(),
        br#"{"family":"routing_profile","profile":"gateway","dns_integration":"off"}"#.as_slice(),
        br#"{"family":"routing_profile","profile":"gateway","capabilities":null}"#.as_slice(),
        br#"{"family":"routing_profile","profile":"gateway","advertised_resolver":null}"#
            .as_slice(),
    ] {
        let args = ["routing-profile-plan".to_owned(), "--json".to_owned()];
        assert!(bez_plan::execute(&args, raw).is_err());
    }
}

#[test]
fn resolver_contract_distinguishes_lan_answers_from_local_tun_synthetics() {
    for (profile, integration, placement, scope) in [
        ("gateway", "dns_only", "lan_listener", "client_reachable"),
        (
            "standalone",
            "dns_only",
            "host_resolver",
            "client_reachable",
        ),
        ("standalone", "dns_tun", "host_resolver", "tun_reachable"),
    ] {
        let output = request(json!({"family":"routing_profile","profile":profile,
            "dns_integration":integration}))
        .unwrap();
        assert_eq!(
            output["resolver"],
            json!({
                "placement":placement, "required_answer_scope":scope, "advertised_endpoint":null
            })
        );
    }
}

#[test]
fn accepts_explicit_client_endpoint_without_assuming_the_bind_address_or_port() {
    let output = request(json!({"family":"routing_profile","profile":"gateway","dns_integration":"dns_only",
        "capabilities":["serve_lan_dns"],
        "advertised_resolver":{"address":"10.77.0.5","port":2053,"answer_scope":"client_reachable"}
    })).unwrap();
    assert_eq!(output["action"], "serve_lan_dns");
    assert_eq!(
        output["resolver"]["advertised_endpoint"],
        json!({"address":"10.77.0.5","port":2053})
    );
    let desktop = request(
        json!({"family":"routing_profile","profile":"standalone","dns_integration":"dns_tun",
            "advertised_resolver":{"address":"::1","port":53,"answer_scope":"tun_reachable"}
        }),
    )
    .unwrap();
    assert_eq!(desktop["resolver"]["advertised_endpoint"]["address"], "::1");
}

#[test]
fn rejects_advertising_local_or_tun_only_dns_as_lan_dns() {
    for address in [
        "0.0.0.0",
        "127.0.0.1",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "169.254.0.1",
        "fe80::1",
        "224.0.0.1",
        "ff02::1",
        "255.255.255.255",
    ] {
        let error = request(json!({"family":"routing_profile","profile":"gateway","dns_integration":"dns_only",
            "advertised_resolver":{"address":address,"port":53,"answer_scope":"client_reachable"}
        })).unwrap_err();
        assert!(
            error.contains("invalid advertised resolver"),
            "{address}: {error}"
        );
    }
    let error = request(
        json!({"family":"routing_profile","profile":"gateway","dns_integration":"dns_only",
            "advertised_resolver":{"address":"10.77.0.5","port":2053,"answer_scope":"tun_reachable"}
        }),
    )
    .unwrap_err();
    assert!(error.contains("resolver answer scope"), "{error}");
    let error = request(
        json!({"family":"routing_profile","profile":"gateway","dns_integration":"dns_only",
            "advertised_resolver":{"address":"10.77.0.5","port":0,"answer_scope":"client_reachable"}
        }),
    )
    .unwrap_err();
    assert!(error.contains("invalid advertised resolver"), "{error}");
}

#[test]
fn routed_lan_edge_is_not_a_tun_only_slot() {
    use bez_domain::routing_profile::{
        plan, DnsIntegration, RoutingConfig, RoutingPolicy, RoutingProfile, SyntheticAnswer,
        SyntheticPath,
    };

    let resolver = |profile, dns_integration| {
        plan(RoutingConfig {
            profile,
            policy: RoutingPolicy::Smart,
            dns_integration,
        })
        .unwrap()
        .resolver_contract()
        .required_answer_scope
    };
    let lan = resolver(RoutingProfile::Gateway, DnsIntegration::DnsOnly);
    let mac = resolver(RoutingProfile::Standalone, DnsIntegration::DnsTun);
    let classify = |ip: &str| SyntheticAnswer::classify(ip.parse().unwrap());
    let edge = classify("203.0.113.1").unwrap();
    let slot = classify("198.19.0.42").unwrap();

    assert!(lan.accepts_synthetic(edge, SyntheticPath::ClientNetwork));
    assert!(!lan.accepts_synthetic(slot, SyntheticPath::ClientNetwork));
    assert!(!lan.accepts_synthetic(slot, SyntheticPath::OwnedTun));
    assert!(!mac.accepts_synthetic(edge, SyntheticPath::ClientNetwork));
    assert!(!mac.accepts_synthetic(slot, SyntheticPath::ClientNetwork));
    assert!(mac.accepts_synthetic(edge, SyntheticPath::OwnedTun));
    assert!(mac.accepts_synthetic(slot, SyntheticPath::OwnedTun));
    assert_eq!(classify("192.0.2.42"), None); // An ordinary upstream answer.
    assert_eq!(classify("203.0.113.2"), None); // Not the managed edge.
}
