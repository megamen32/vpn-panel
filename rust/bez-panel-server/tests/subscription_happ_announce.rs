#![cfg(feature = "subscription-pg-sqlx")]

use bez_panel_server::subscription_sqlx::happ_announce::{announce, HappGreetingInput};
use serde_json::Value;
use std::collections::BTreeMap;

#[test]
fn same_header_and_rng_consumption_as_legacy_typescript() {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/happ-announce/legacy.json")).unwrap();
    let pools: BTreeMap<String, Vec<String>> =
        serde_json::from_value(fixture["pools"].clone()).unwrap();
    let overrides: BTreeMap<String, String> =
        serde_json::from_value(fixture["overrides"].clone()).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let draws = case["draws"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_f64().unwrap())
            .collect::<Vec<_>>();
        let input = HappGreetingInput {
            login: case["login"].as_str().unwrap(),
            display_name: case["display"].as_str().unwrap(),
            weekday: case["weekday"].as_u64().unwrap() as u8,
            hour: case["hour"].as_u64().unwrap() as u8,
            overrides: &overrides,
            pools: &pools,
        };
        let mut draws = draws.into_iter();
        assert_eq!(
            announce(input, &mut draws).unwrap(),
            case["header"].as_str().unwrap(),
            "{case}"
        );
        assert_eq!(
            draws.len(),
            case["unused"].as_u64().unwrap() as usize,
            "{case}"
        );
    }
}

#[test]
fn authoritative_catalog_matches_full_typescript_pool_predictions() {
    use bez_panel_server::subscription_sqlx::happ_announce::{
        authoritative_announce, AuthoritativeHappGreeting,
    };
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/happ-announce/full-legacy.json")).unwrap();
    let overrides: BTreeMap<String, String> =
        serde_json::from_value(fixture["overrides"].clone()).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let draws = case["draws"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_f64().unwrap())
            .collect::<Vec<_>>();
        let input = AuthoritativeHappGreeting {
            login: case["login"].as_str().unwrap(),
            display_name: case["display"].as_str().unwrap(),
            weekday: case["weekday"].as_u64().unwrap() as u8,
            hour: case["hour"].as_u64().unwrap() as u8,
            overrides: &overrides,
        };
        let mut draws = draws.into_iter();
        assert_eq!(
            authoritative_announce(input, &mut draws).unwrap(),
            case["header"].as_str().unwrap(),
            "{case}"
        );
        assert_eq!(
            draws.len(),
            case["unused"].as_u64().unwrap() as usize,
            "{case}"
        );
    }
}
