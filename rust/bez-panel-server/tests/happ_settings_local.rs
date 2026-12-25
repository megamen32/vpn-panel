use bez_panel_server::happ_admin_settings::{
    merge_happ_settings, plan_settings, BoundSettings, SettingsError,
};
use serde_json::{json, Value};
#[test]
fn legacy_happ_settings_local_merge_and_bound_target() {
    let cases: Value =
        serde_json::from_str(include_str!("happ-settings-local-oracle.json")).unwrap();
    for c in cases.as_array().unwrap() {
        assert_eq!(
            merge_happ_settings(&c["old"], &c["body"]).unwrap(),
            c["expected"]
        );
        let plan = plan_settings(
            "7",
            BoundSettings {
                account_id: "7",
                updated_at: "fixture-revision",
                settings: &c["old"],
            },
            &c["body"],
        )
        .unwrap();
        assert_eq!(plan.next, c["expected"]);
        assert_eq!(plan.target_id, "7");
        assert_eq!(plan.observed_updated_at, "fixture-revision");
        assert!(matches!(
            plan_settings(
                "8",
                BoundSettings {
                    account_id: "7",
                    updated_at: "fixture-revision",
                    settings: &c["old"]
                },
                &c["body"]
            ),
            Err(SettingsError::WrongTarget)
        ));
    }
    assert_eq!(
        merge_happ_settings(&json!({}), &json!({"happ___proto__":{"bad":true}})),
        Err(SettingsError::InvalidKey)
    );
    assert_eq!(
        merge_happ_settings(&json!({}), &json!(null)),
        Err(SettingsError::InvalidBody)
    );
    assert_eq!(
        merge_happ_settings(&json!([]), &json!({})),
        Err(SettingsError::InvalidStoredSettings)
    );
}
