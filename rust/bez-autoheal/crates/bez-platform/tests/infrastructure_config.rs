use bez_platform::adapters::infrastructure::{load_from_paths, InfrastructureLoadError};
use bez_platform::model::endpoints::EndpointId;
use bez_platform::model::infrastructure::InfrastructureConfig;
use bez_platform::policy::smart_dns::{
    default_smart_dns_policy_with_infrastructure, plan_smart_dns_route, ResolvedRoute,
};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

fn configuration() -> Value {
    json!({
        "version": 1,
        "app": {"publicBaseUrl": "https://panel.example.org", "fixedClientLogin": "example-client"},
        "catalog": {
            "retiredEndpointIds": ["old"],
            "endpointOrder": ["new"], "subscriptionEndpointOrder": ["new"]
        },
        "routing": {"directDomains": ["control.example.org"], "directSuffixes": ["private.example.org"], "protectedControlDomains": ["control.example.org"]},
        "vpsRegistry": [{
            "id": "test-exit", "label": "Configured exit", "domain": "exit.example.org",
            "publicIp": "192.0.2.41", "countryCode": "AA", "endpoint": "test-exit",
            "xrayConfigPath": "/etc/xray/config.json", "realityPort": 23443,
            "realityBind": "127.0.0.1", "nginxStream": true, "sshHost": "ssh.example.org",
            "transportPort": 24443, "healthUrl": "https://example.org/", "sni": "exit.example.org",
            "clientId": "DO-NOT-RETAIN-THIS-CREDENTIAL", "clientAddress": "192.0.2.42",
            "clientPort": 25443, "clientSni": "relay.example.org", "clientVia": null,
            "originAddress": "192.0.2.41", "originPort": 24443, "aliases": ["example-alias"]
        }]
    })
}

#[test]
fn shared_configuration_owns_endpoint_addresses_and_catalogs() {
    let c =
        InfrastructureConfig::from_json(&serde_json::to_vec(&configuration()).unwrap()).unwrap();
    let endpoints = c.endpoint_registry().unwrap();
    assert_eq!(endpoints.len(), 1);
    assert_eq!(endpoints[0].id.as_str(), "test-exit");
    assert_eq!(endpoints[0].metadata.domain, "exit.example.org");
    assert_eq!(endpoints[0].metadata.client_port, 25443);
    assert_eq!(
        c.canonical_endpoint_id(Some("example-alias"))
            .unwrap()
            .as_str(),
        "test-exit"
    );
    assert_eq!(c.app.fixed_client_login, "example-client");
    assert_eq!(c.catalog.endpoint_order, vec!["new"]);
    assert!(!format!("{c:?}").contains("DO-NOT-RETAIN"));
    let encoded = serde_json::to_string(&endpoints).unwrap();
    assert!(!encoded.contains("DO-NOT-RETAIN"));
}

#[test]
fn shared_configuration_rejects_bad_versions_duplicate_ids_and_dangling_relays() {
    for mutate in [
        |v: &mut Value| {
            v["version"] = json!(2);
        },
        |v: &mut Value| {
            let e = v["vpsRegistry"][0].clone();
            v["vpsRegistry"].as_array_mut().unwrap().push(e);
        },
        |v: &mut Value| {
            v["vpsRegistry"][0]["clientVia"] = json!("missing");
        },
        |v: &mut Value| {
            v["vpsRegistry"][0]["clientPort"] = json!(0);
        },
        |v: &mut Value| {
            v["vpsRegistry"][0]["id"] = json!("");
        },
    ] {
        let mut v = configuration();
        mutate(&mut v);
        assert!(InfrastructureConfig::from_json(&serde_json::to_vec(&v).unwrap()).is_err());
    }
}

#[test]
fn configured_catalog_can_relay_between_arbitrary_ids() {
    let mut v = configuration();
    let mut relay = v["vpsRegistry"][0].clone();
    relay["id"] = json!("test-relay");
    relay["clientVia"] = Value::Null;
    v["vpsRegistry"][0]["clientVia"] = json!("test-relay");
    v["vpsRegistry"].as_array_mut().unwrap().push(relay);
    let config = InfrastructureConfig::from_json(&serde_json::to_vec(&v).unwrap()).unwrap();
    let endpoints = config.endpoint_registry().unwrap();
    assert_eq!(
        endpoints[0].relay_via.as_ref().unwrap().as_str(),
        "test-relay"
    );
    assert!(endpoints[1].has_role(bez_platform::model::endpoints::EndpointRole::Relay));
}

#[test]
fn legacy_endpoint_ids_keep_their_serialized_form() {
    for (id, value) in [
        (EndpointId::Vpn2, "vpn2"),
        (EndpointId::Vusa, "vusa"),
        (EndpointId::Finland, "finland"),
    ] {
        assert_eq!(serde_json::to_string(&id).unwrap(), format!("\"{value}\""));
        assert_eq!(
            serde_json::from_str::<EndpointId>(&format!("\"{value}\"")).unwrap(),
            id
        );
    }
}

#[test]
fn private_control_domains_are_explicit_policy_inputs() {
    let config =
        InfrastructureConfig::from_json(&serde_json::to_vec(&configuration()).unwrap()).unwrap();
    let policy = default_smart_dns_policy_with_infrastructure(&config).unwrap();
    for host in ["control.example.org", "one.private.example.org"] {
        let plan = plan_smart_dns_route(host, &policy).unwrap();
        assert_eq!(plan.external_dns, ResolvedRoute::Direct);
        assert_eq!(plan.internal_dns, ResolvedRoute::Direct);
    }
}

static COUNTER: AtomicU64 = AtomicU64::new(0);
fn isolated_directory() -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "bez-infra-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&p).unwrap();
    p
}

fn write_private(path: &Path, value: &Value) {
    std::fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[test]
fn explicit_missing_or_malformed_config_never_falls_back() {
    let dir = isolated_directory();
    let private = dir.join("private.json");
    write_private(&private, &configuration());
    let missing = dir.join("missing.json");
    assert!(matches!(
        load_from_paths(Some(&missing), &private),
        Err(InfrastructureLoadError::Read)
    ));
    let invalid = dir.join("invalid.json");
    write_private(&invalid, &json!({"version": 7, "secret": "DO-NOT-LOG"}));
    let err = load_from_paths(Some(&invalid), &private).unwrap_err();
    assert!(!err.to_string().contains("DO-NOT-LOG"));
    assert!(load_from_paths(None, &private).is_ok());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn explicit_infrastructure_file_requires_private_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = isolated_directory();
    let path = dir.join("private.json");
    write_private(&path, &configuration());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        load_from_paths(Some(&path), &dir.join("absent")),
        Err(InfrastructureLoadError::Permissions)
    ));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn no_private_file_loads_the_bundled_example() {
    let dir = isolated_directory();
    let config = load_from_paths(None, &dir.join("absent")).unwrap();
    assert_eq!(config.version, 1);
    assert!(!config.vps_registry.is_empty());
    assert!(config
        .vps_registry
        .iter()
        .all(|v| v.metadata.domain.ends_with(".example.com")
            || v.metadata.domain.ends_with(".example.org")
            || v.metadata.domain.ends_with(".invalid")));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn configured_retirement_and_provider_defaults_do_not_depend_on_the_example() {
    let mut value = configuration();
    value["app"]["happProviderCode"] = json!("operator-provider");
    let infrastructure =
        InfrastructureConfig::from_json(&serde_json::to_vec(&value).unwrap()).unwrap();
    let secure = json!({"nodes":[{"id":"old","address":"exit.example.org","port":443}]});
    let config = bez_platform::model::config::SecureConfig::from_json_with_infrastructure(
        &serde_json::to_vec(&secure).unwrap(),
        &infrastructure,
    )
    .unwrap();
    assert!(!config.nodes[0].enabled);
    assert_eq!(config.happ.provider_code, "operator-provider");
    let explicit = json!({"nodes":[],"happ":{"provider_code":""}});
    let config = bez_platform::model::config::SecureConfig::from_json_with_infrastructure(
        &serde_json::to_vec(&explicit).unwrap(),
        &infrastructure,
    )
    .unwrap();
    assert!(config.happ.provider_code.is_empty());
}

#[test]
fn tailscale_plan_protects_configured_control_domains_and_their_parent_zone() {
    use bez_platform::adapters::tailscale_smart::{
        client_plan_with_infrastructure, ClientConfig, ClientPlatform, Observation,
    };
    let infrastructure =
        InfrastructureConfig::from_json(&serde_json::to_vec(&configuration()).unwrap()).unwrap();
    let observation = Observation {
        backend_state: "Unknown".into(),
        accept_routes: false,
        peers: vec![],
        self_id: String::new(),
    };
    for domain in [
        "control.example.org",
        "child.control.example.org",
        "example.org",
    ] {
        let config = ClientConfig {
            gateway: "100.64.0.10".into(),
            prefixes: vec!["203.0.113.1/32".into()],
            domains: vec![domain.into()],
        };
        assert!(client_plan_with_infrastructure(
            &config,
            &observation,
            ClientPlatform::Macos,
            &infrastructure
        )
        .is_err());
    }
    let config = ClientConfig {
        gateway: "100.64.0.10".into(),
        prefixes: vec!["203.0.113.1/32".into()],
        domains: vec!["unrelated.example.net".into()],
    };
    assert!(client_plan_with_infrastructure(
        &config,
        &observation,
        ClientPlatform::Macos,
        &infrastructure
    )
    .is_ok());
}

#[test]
fn empty_operator_alias_does_not_match_an_unrelated_endpoint() {
    let mut value = configuration();
    value["vpsRegistry"][0]["aliases"] = json!([""]);
    let config = InfrastructureConfig::from_json(&serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(config
        .canonical_endpoint_id(Some("unrelated.invalid"))
        .is_none());
}

#[test]
fn operator_home_network_and_control_routes_are_validated() {
    let mut value = configuration();
    value["routing"]["controlDirectCidrs"] = json!(["192.0.2.17/32", "2001:db8::1/128"]);
    value["routing"]["homeNetwork"] = json!({
        "probeAddress":"192.168.10.100", "cidr":"192.168.10.0/24", "gateway":"10.77.1.49"
    });
    let config = InfrastructureConfig::from_json(&serde_json::to_vec(&value).unwrap()).unwrap();
    let home = config.routing.home_network.as_ref().unwrap();
    assert!(home.matches("192.168.10.20", "10.77.1.49"));
    assert!(!home.matches("192.168.11.20", "10.77.1.49"));
    assert!(!home.matches("192.168.10.20", "192.168.10.2"));
    value["routing"]["controlDirectCidrs"] = json!(["not-a-network/32"]);
    assert!(InfrastructureConfig::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
}
