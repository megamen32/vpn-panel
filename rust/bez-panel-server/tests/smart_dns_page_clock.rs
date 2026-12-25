#![cfg(feature = "subscription-pg-sqlx")]
use bez_panel_server::{
    smart_dns_page_clock::RuntimeRestrictedSyntax,
    smart_dns_restricted_status::RestrictedStatusSyntax,
};
use serde_json::Value;
#[test]
fn actual_node_canonical_status_timestamp_and_url_oracle() {
    let fixture: Value = serde_json::from_str(include_str!(
        "fixtures/smart-dns-status-syntax/legacy-oracle.json"
    ))
    .unwrap();
    let syntax = RuntimeRestrictedSyntax;
    for case in fixture["times"].as_array().unwrap() {
        assert_eq!(
            syntax.timestamp_ms(case["input"].as_str().unwrap()),
            case["result"].as_i64(),
            "{}",
            case["input"]
        );
    }
    for case in fixture["urls"].as_array().unwrap() {
        assert_eq!(
            syntax.is_https_url(case["input"].as_str().unwrap()),
            case["result"].as_bool().unwrap()
        );
    }
    assert!(!syntax.is_https_url("https://user:secret@example.test"));
}
