#![cfg(feature = "native-login-runtime")]
use bez_panel_server::smart_dns_client_mutation::{client_id, parse_toggle};
use serde_json::json;
#[test]
fn legacy_toggle_body_and_entropy() {
    assert_eq!(
        parse_toggle(&json!({"enabled":"true","ignored":"x"})),
        Some(true)
    );
    assert_eq!(parse_toggle(&json!({"enabled":"false"})), Some(false));
    for v in [
        json!({"enabled":true}),
        json!({"enabled":false}),
        json!({"enabled":"TRUE"}),
        json!({"enabled":""}),
        json!({"enabled":null}),
        json!({"enabled":["true","false"]}),
        json!({}),
        json!([]),
    ] {
        assert_eq!(parse_toggle(&v), None)
    }
    assert_eq!(client_id(&[0xabu8; 24]), "ab".repeat(24));
}
#[test]
fn actual_node_fixture_matches_parsing_and_random_hex() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("admin_smart_dns_client_node_fixture.json")).unwrap();
    for key in ["enabled", "disabled"] {
        let row = &v[key];
        assert_eq!(
            parse_toggle(&row["body"]).map(serde_json::Value::Bool),
            Some(row["trace"].as_array().unwrap().last().unwrap()["args"][1].clone())
        );
    }
    for row in v["invalid"].as_array().unwrap() {
        assert_eq!(parse_toggle(&row["body"]), None);
        assert_eq!(row["code"], 400)
    }
    assert_eq!(
        client_id(&[0xabu8; 24]),
        v["generated"]["trace"].as_array().unwrap().last().unwrap()["args"][1]
            .as_str()
            .unwrap()
    );
}
