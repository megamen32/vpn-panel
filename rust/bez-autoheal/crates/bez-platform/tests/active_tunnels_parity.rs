use bez_platform::model::tunnels::{parse_active_tunnels, TunnelObservationInput};
use serde_json::json;

#[test]
fn utun_owner_and_address_match_the_retired_typescript_fixture() {
    let input = TunnelObservationInput::new(
        "utun8: flags=8051\n\tinet 172.19.0.2 --> 172.19.0.1\nutun9: flags=8051\n\tinet 10.0.0.2 --> 10.0.0.1",
        "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nxray 123 user 5u IPv4 0 0 0 utun8\nwireguard 456 user 5u IPv4 0 0 0 utun9",
    );
    let observed = serde_json::to_value(parse_active_tunnels(&input)).unwrap();
    assert_eq!(
        observed,
        json!([
            {"interfaceName":"utun8","address":"172.19.0.2","owner":"xray","pid":123,"bezOwned":true},
            {"interfaceName":"utun9","address":"10.0.0.2","owner":"wireguard","pid":456,"bezOwned":false}
        ])
    );
}
