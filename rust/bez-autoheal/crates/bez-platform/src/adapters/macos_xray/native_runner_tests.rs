use super::*;

fn tun_state(config_revision: Option<&str>) -> XrayState {
    XrayState {
        backend: "xray".into(),
        pid: 10,
        child_pid: 11,
        interface: "utun7".into(),
        physical_interface: "en0".into(),
        config_revision: config_revision.map(str::to_owned),
        started_at_unix_ms: config_revision.map(|_| 1_700_000_000_000),
    }
}

#[test]
fn tun_state_publishes_the_loaded_configuration_revision() {
    let state = tun_state(Some("revision-a"));
    let bytes = render_state(&state).unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["configRevision"], "revision-a");
    assert_eq!(value["startedAtUnixMs"], 1_700_000_000_000_u64);
    assert_eq!(parse_state(&bytes).unwrap(), state);
}

#[test]
fn tun_state_from_an_older_engine_still_parses_without_a_revision() {
    let bytes = render_state(&tun_state(None)).unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(value.get("configRevision").is_none());
    assert_eq!(parse_state(&bytes).unwrap(), tun_state(None));
}

#[test]
fn a_plan_carries_the_revision_it_was_given() {
    let plan = MacosXrayPlan::new("/x", "/c", Vec::new(), "/s", "/h", "l", 501, "en0", 1080);
    assert_eq!(plan.config_revision, None);
    assert_eq!(
        plan.with_config_revision("revision-a")
            .config_revision
            .as_deref(),
        Some("revision-a")
    );
}

#[test]
fn native_readiness_shares_route_ack_and_helper_exit_deadline() {
    let start = Instant::now();
    let elapsed = std::cell::Cell::new(Duration::ZERO);
    finish_native_startup(
        NATIVE_XRAY_READY_TIMEOUT,
        || start + elapsed.get(),
        |budget| {
            assert_eq!(budget, NATIVE_XRAY_READY_TIMEOUT);
            elapsed.set(Duration::from_secs(18));
            Ok(())
        },
        |budget| {
            assert_eq!(budget, Duration::from_secs(5));
            elapsed.set(elapsed.get() + Duration::from_secs(1));
            Ok(())
        },
    )
    .expect("complete route ACK plus helper exit may publish state");
    assert_eq!(elapsed.get(), Duration::from_secs(19));
}

#[test]
fn native_readiness_rejects_late_ack_or_helper_exit_without_a_fresh_tail() {
    for late_ack in [false, true] {
        let start = Instant::now();
        let elapsed = std::cell::Cell::new(Duration::ZERO);
        let waited = std::cell::Cell::new(false);
        let result = finish_native_startup(
            NATIVE_XRAY_READY_TIMEOUT,
            || start + elapsed.get(),
            |_| {
                elapsed.set(if late_ack {
                    NATIVE_XRAY_READY_TIMEOUT
                } else {
                    NATIVE_XRAY_READY_TIMEOUT - Duration::from_secs(2)
                });
                Ok(())
            },
            |budget| {
                waited.set(true);
                assert_eq!(budget, Duration::from_secs(2));
                elapsed.set(elapsed.get() + budget);
                Ok(())
            },
        );
        assert!(matches!(result, Err(MacosXrayError::Timeout(_))));
        assert_eq!(waited.get(), !late_ack);
    }
}

#[test]
fn native_config_is_prepared_without_changing_original_or_other_inbounds() {
    let original = serde_json::json!({"inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":28108}],"outbounds":[{"tag":"direct","protocol":"freedom"}]});
    let (prepared, port) =
        prepare_native_tun_config(&serde_json::to_vec(&original).unwrap(), "en0").unwrap();
    assert_eq!(port, 28108);
    let prepared = bind_native_tun_name(&prepared, "utun123").unwrap();
    let value: Value = serde_json::from_slice(&prepared).unwrap();
    assert_eq!(value["inbounds"][1]["settings"]["name"], "utun123");
    // A site's name, not the address from the local DNS, goes to the server.
    assert_eq!(value["inbounds"][1]["sniffing"]["routeOnly"], false);
    assert_eq!(value["inbounds"][1]["sniffing"]["enabled"], true);
    assert_eq!(
        value["inbounds"][1]["settings"]["autoOutboundsInterface"],
        "en0"
    );
    assert_eq!(value["outbounds"], original["outbounds"]);
    assert_eq!(original["inbounds"].as_array().unwrap().len(), 1);
}
#[test]
fn native_config_rejects_external_listener_duplicate_tun_and_bad_interface() {
    let source = serde_json::json!({"inbounds":[{"tag":"socks-in","protocol":"socks","listen":"0.0.0.0","port":28108}]});
    assert!(prepare_native_tun_config(&serde_json::to_vec(&source).unwrap(), "en0").is_err());
    let source = serde_json::json!({"inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":28108},{"protocol":"tun","tag":"old"}]});
    assert!(prepare_native_tun_config(&serde_json::to_vec(&source).unwrap(), "en0").is_err());
    assert!(prepare_native_tun_config(b"{}", "utun0").is_err());
    assert!(prepare_native_tun_config(b"{}", "en0; x").is_err());
}
