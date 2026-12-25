#![cfg(all(target_os = "linux", feature = "native-login-runtime"))]
use bez_panel_server::account_delete_fixture::strict_target;
use serde_json::Value;

#[test]
fn actual_node_delete_contract_and_intentional_canonical_hardening() {
    let oracle: Value =
        serde_json::from_str(include_str!("account_delete_node_fixture.json")).unwrap();
    assert_eq!(
        oracle["good"]["trace"][1]["sql"],
        "delete from accounts where id = $1 and role = 'user'"
    );
    assert_eq!(oracle["good"]["body"], serde_json::json!({"ok":true}));
    assert_eq!(oracle["absent"]["body"], serde_json::json!({"ok":true}));
    assert_eq!(oracle["denied"]["code"], 401);
    assert_eq!(oracle["rollback"]["code"], 500);
    assert_eq!(oracle["alias"]["code"], 200);
    assert_eq!(oracle["alias"]["trace"][1]["args"][0], "07");
    assert_eq!(strict_target("7"), Some(7));
    assert_eq!(strict_target("9223372036854775807"), Some(i64::MAX));
    for id in [
        "07",
        "0",
        "-1",
        "+1",
        " 1",
        "1 ",
        "9223372036854775808",
        "1/2",
        "",
    ] {
        assert_eq!(strict_target(id), None)
    }
}
