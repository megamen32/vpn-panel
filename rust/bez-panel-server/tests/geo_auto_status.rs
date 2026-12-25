#![cfg(feature = "subscription-pg-sqlx")]
use bez_panel_server::geo_auto_status::{display, parse, Failure};
use serde_json::Value;
#[test]
fn exact_actual_node_parse_and_redacted_display() {
    let v: Value =
        serde_json::from_str(include_str!("fixtures/geo-auto-status-oracle.json")).unwrap();
    let now = v["now"].as_f64().unwrap();
    let moscow = |t: f64| {
        v["moscow"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r[0].as_f64() == Some(t))
            .and_then(|r| r[1].as_str())
            .unwrap_or("Invalid Date")
            .to_owned()
    };
    for case in v["cases"].as_array().unwrap() {
        let actual = parse(&case["input"]);
        if case["expected"].is_null() {
            assert!(actual.is_none(), "{}", case["name"]);
        } else {
            let actual = display(Ok(&actual.expect("valid legacy status")), now, moscow);
            assert_eq!(actual, case["expected"], "{}", case["name"]);
            let text = actual.to_string();
            assert!(!text.contains("private-") && !text.contains("DO_NOT_LEAK"));
        }
    }
    let fresh = parse(&v["cases"][0]["input"]).unwrap();
    for case in v["failures"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let source = match name {
            "success" => Ok(&fresh),
            "404" => Err(Failure::Http(Some(404))),
            "503" => Err(Failure::Http(Some(503))),
            "bad-json" | "invalid-shape" => Err(Failure::InvalidResponse),
            "unreachable" => Err(Failure::Unreachable),
            "timeout" => Err(Failure::Timeout),
            _ => panic!("unknown fixture"),
        };
        assert_eq!(display(source, now, moscow), case["expected"], "{name}");
    }
}
