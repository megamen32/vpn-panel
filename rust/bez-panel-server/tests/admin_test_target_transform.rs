use bez_panel_server::admin_test_target_change::{target_enabled, TargetChangeError};
use serde_json::Value;
#[test]
fn legacy_target_transform_preserves_every_other_field() {
    let cases: Value =
        serde_json::from_str(include_str!("admin-test-target-transform.json")).unwrap();
    for c in cases.as_array().unwrap() {
        let result = target_enabled(
            &c["plan"],
            c["id"].as_str().unwrap(),
            c["enabled"].as_bool().unwrap(),
        );
        if let Some(error) = c["error"].as_str() {
            assert_eq!(format!("{:?}", result.err().unwrap()), error);
        } else {
            let r = result.unwrap();
            assert_eq!(r.next, c["expected"]["next"]);
            assert_eq!(r.reply, c["expected"]["reply"]);
        }
    }
    for id in ["", "../unsafe", "A", "a/b", "a\n"] {
        assert!(matches!(
            target_enabled(&serde_json::json!({}), id, true),
            Err(TargetChangeError::InvalidRequest)
        ));
    }
}
