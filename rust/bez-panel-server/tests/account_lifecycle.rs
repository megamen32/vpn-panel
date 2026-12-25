use bez_panel_server::account_lifecycle::{
    canonical_account_id, parse_create, prepare_create, token_from_entropy, uuid_v4,
};
use serde_json::Value;
#[test]
fn actual_node_create_schema_and_entropy() {
    let root: Value =
        serde_json::from_str(include_str!("fixtures/account-lifecycle-node-oracle.json")).unwrap();
    for c in root["schemaCases"].as_array().unwrap() {
        let parsed = parse_create(&c["input"]);
        assert_eq!(
            parsed.is_ok(),
            c["valid"].as_bool().unwrap(),
            "{}",
            c["name"]
        );
        if let Ok(p) = parsed {
            assert_eq!(p.login, c["parsed"]["login"].as_str().unwrap());
            assert_eq!(p.display_name, c["parsed"]["displayName"].as_str().unwrap());
            assert_eq!(p.password, c["parsed"]["password"].as_str().unwrap());
            assert_eq!(
                p.xray_uuid.as_deref(),
                c["parsed"]["xrayUuid"].as_str().filter(|v| !v.is_empty())
            );
            assert_eq!(
                p.endpoint_ids,
                c["endpointIds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_owned())
                    .collect::<Vec<_>>()
            )
        }
    }
    let p = parse_create(&root["success"]["input"]).unwrap();
    let mut uuid = [0u8; 16];
    uuid[15] = 0x77;
    let prepared = prepare_create(p, [0x11; 16], [0x22; 32], uuid).unwrap();
    assert_eq!(
        prepared.password_hash,
        root["expectedHash"].as_str().unwrap()
    );
    assert_eq!(prepared.token, root["expectedToken"].as_str().unwrap());
    assert_eq!(prepared.xray_uuid, root["generatedUuid"].as_str().unwrap());
    assert_eq!(prepared.endpoint_ids, ["disabled", "enabled-A", "disabled"]);
    assert_eq!(
        token_from_entropy([0x22; 32]),
        root["expectedToken"].as_str().unwrap()
    );
    assert_eq!(uuid_v4(uuid), root["generatedUuid"].as_str().unwrap());
    let explicit = prepare_create(
        parse_create(&root["explicit"]["input"]).unwrap(),
        [0x11; 16],
        [0x22; 32],
        uuid,
    )
    .unwrap();
    assert_eq!(
        explicit.xray_uuid,
        root["explicit"]["input"]["xrayUuid"].as_str().unwrap()
    );
}
#[test]
fn target_is_decimal_bigint() {
    assert_eq!(canonical_account_id("0007"), Some(7));
    for s in ["0", "-1", "1.2", "7 OR 1=1", "", "9223372036854775808"] {
        assert_eq!(canonical_account_id(s), None)
    }
}
