use bez_platform::model::endpoints::{parse_active_tunnels, ActiveTunnel, ActiveTunnelInput};

#[test]
fn rust_parser_preserves_the_legacy_address_and_owner_contract() {
    let rows = parse_active_tunnels(&ActiveTunnelInput::new(
        "utun8: flags=8051\n\tinet 172.19.0.2 --> 172.19.0.1\nutun9: flags=8051\n\tinet 10.0.0.2 --> 10.0.0.1",
        "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nxray 123 user 5u IPv4 0 0 0 utun8\nwireguard 456 user 5u IPv4 0 0 0 utun9",
    ));
    assert_eq!(
        rows,
        [
            ActiveTunnel {
                interface_name: "utun8".into(),
                address: "172.19.0.2".into(),
                owner: "xray".into(),
                pid: Some(123),
                bez_owned: true,
            },
            ActiveTunnel {
                interface_name: "utun9".into(),
                address: "10.0.0.2".into(),
                owner: "wireguard".into(),
                pid: Some(456),
                bez_owned: false,
            },
        ]
    );
}

#[test]
fn parser_is_a_deterministic_transform_with_no_process_dependency() {
    let mut input = ActiveTunnelInput::new(
        "utun11: flags=8051\n\tinet 10.0.0.11\nutun12: flags=8051\n\tinet 10.0.0.12",
        "custom-agent invalid user utun11",
    );
    input.bez_patterns = vec!["custom-agent".into()];
    let rows = parse_active_tunnels(&input);
    assert_eq!(parse_active_tunnels(&input), rows);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].pid, None);
    assert!(rows[0].bez_owned);
    assert_eq!(rows[1].owner, "unknown");
    assert!(!rows[1].bez_owned);
}
