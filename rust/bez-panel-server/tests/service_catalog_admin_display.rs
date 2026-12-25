#![cfg(all(target_os = "linux", feature = "subscription-pg-sqlx"))]
use bez_panel_server::service_catalog_plan_http::project_admin_display;
use serde_json::Value;
#[test]
fn actual_node_admin_only_display_projection() {
    let infra: Value =
        serde_json::from_str(include_str!("../../../config/infrastructure.example.json")).unwrap();
    let cases: Value = serde_json::from_str(include_str!(
        "fixtures/catalog-admin-display/legacy-oracle.json"
    ))
    .unwrap();
    for case in cases.as_array().unwrap() {
        let opt = |key: &str| case.get(key).filter(|v| !v.is_null());
        let actual = project_admin_display(
            &infra,
            &case["secure"],
            opt("overrides"),
            opt("edge"),
            "/fixture/smart-edge-targets.json",
            case["approvedOutput"].as_str(),
        )
        .unwrap();
        assert_eq!(actual["display"], case["display"], "{}", case["id"]);
        assert_eq!(
            actual["capabilities"], case["capabilities"],
            "{}",
            case["id"]
        );
        assert!(!actual.to_string().contains("SYNTHETIC-NEVER-EXPORT"));
    }
}
#[test]
fn refuses_nonempty_raw_action_output_without_approved_projection() {
    let infra: Value =
        serde_json::from_str(include_str!("../../../config/infrastructure.example.json")).unwrap();
    let cases: Value = serde_json::from_str(include_str!(
        "fixtures/catalog-admin-display/legacy-oracle.json"
    ))
    .unwrap();
    let case = cases
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "override-replace")
        .unwrap();
    assert!(project_admin_display(
        &infra,
        &case["secure"],
        Some(&case["overrides"]),
        Some(&case["edge"]),
        "/fixture/smart-edge-targets.json",
        None
    )
    .is_err());
}
