#![cfg(feature = "subscription-pg-sqlx")]
use bez_domain::routing_policy::RoutingRule;
use bez_panel_server::smart_dns_route_check::{check_route, parse_query};
use serde_json::Value;
#[test]
fn actual_node_route_check_oracle() {
    let fixture: Value = serde_json::from_str(include_str!(
        "fixtures/smart-dns-route-check/legacy-oracle.json"
    ))
    .unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let input = case["input"].as_str().unwrap();
        let rules: Vec<RoutingRule> = serde_json::from_value(case["rules"].clone()).unwrap();
        let actual = check_route(input, &rules);
        if let Some(error) = case.get("error") {
            assert_eq!(
                actual.unwrap_err(),
                error.as_str().unwrap(),
                "{}",
                case["id"]
            );
        } else {
            assert_eq!(actual.unwrap(), case["result"], "{}", case["id"]);
        }
    }
}
#[test]
fn actual_node_query_validation() {
    let fixture: Value = serde_json::from_str(include_str!(
        "fixtures/smart-dns-route-check/legacy-oracle.json"
    ))
    .unwrap();
    for (case, query) in fixture["validation"].as_array().unwrap().iter().zip([
        None,
        Some("url="),
        Some("url=a&url=b"),
        Some("url=abc&ignored=x"),
    ]) {
        let result = parse_query(query);
        if let Some(error) = case.get("error") {
            assert_eq!(result.unwrap_err(), error.as_str().unwrap());
        } else {
            assert_eq!(result.unwrap(), case["result"]["url"].as_str().unwrap());
        }
    }
}
