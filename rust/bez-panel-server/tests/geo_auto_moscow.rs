#![cfg(all(target_os = "linux", feature = "subscription-pg-sqlx"))]
use bez_panel_server::geo_auto_moscow::load_system_moscow;
#[test]
fn system_tzdata_matches_node() {
    let root: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/geo-moscow-oracle.json")).unwrap();
    let z = load_system_moscow().unwrap();
    for c in root["cases"].as_array().unwrap() {
        let s = match c["special"].as_str() {
            Some("nan") => f64::NAN,
            Some("inf") => f64::INFINITY,
            Some("neg-inf") => f64::NEG_INFINITY,
            _ => c["seconds"].as_f64().unwrap(),
        };
        assert_eq!(
            z.format(s),
            c["expected"].as_str().unwrap(),
            "{}",
            c["name"]
        );
    }
}
