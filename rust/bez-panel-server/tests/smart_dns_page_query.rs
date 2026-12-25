#![cfg(feature = "subscription-pg-sqlx")]
use bez_panel_server::smart_dns_page_query::{page_notices, parse_page_query};
use serde_json::{json, Value};
#[test]
fn actual_node_page_query_and_verdict() {
    let cases: Value = serde_json::from_str(include_str!(
        "fixtures/smart-dns-page-query/legacy-oracle.json"
    ))
    .unwrap();
    for case in cases.as_array().unwrap() {
        let parsed = parse_page_query(case["raw"].as_str());
        if case.get("query").is_none() {
            assert_eq!(parsed.unwrap_err(), case["error"].as_str().unwrap());
            continue;
        }
        let query = parsed.unwrap();
        assert_eq!(query.check.as_deref(), case["query"]["check"].as_str());
        assert_eq!(
            query.edge_message.as_deref(),
            case["query"]["edgeMessage"].as_str()
        );
        assert_eq!(
            query.edge_error.as_deref(),
            case["query"]["edgeError"].as_str()
        );
        let (result, error) = page_notices(&query, &[]);
        assert_eq!(result.unwrap_or(Value::Null), case["check"]);
        assert_eq!(json!(error), case["error"]);
    }
}
