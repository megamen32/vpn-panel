use bez_panel_server::smart_dns_allowlist_contract::{
    confirm_mutation, parse_snapshot, plan_add, plan_remove, Command,
};
use serde_json::{json, Value};
#[test]
fn actual_node_allowlist_wire_contract() {
    let root: Value = serde_json::from_str(include_str!(
        "fixtures/smart-dns-allowlist-contract-oracle.json"
    ))
    .unwrap();
    for c in root.as_array().unwrap() {
        if c["authorized"] != true || c["configured"] != true {
            continue;
        }
        let action = c["action"].as_str().unwrap();
        let result = if action == "add" {
            plan_add(&c["body"], "fixture")
        } else {
            plan_remove(&c["body"])
        };
        if c["code"] == 400 || c["body"]["ttlMs"] == "Infinity" {
            assert!(result.is_err());
            continue;
        }
        let cmd = result.unwrap();
        let (method, path, body) = cmd.wire();
        let wire = &c["trace"][1];
        assert_eq!(method, wire["method"].as_str().unwrap());
        assert_eq!(path, wire["path"].as_str().unwrap());
        assert_eq!(body.unwrap_or(Value::Null), wire["body"]);
    }
}
#[test]
fn owner_receipt_is_not_transport_success() {
    let cmd = plan_add(&json!({"ip":"::ffff:192.0.2.1"}), "fixture").unwrap();
    assert!(confirm_mutation(
        &cmd,
        &json!({"ok":true,"ip":"192.0.2.1","until":0,"source":"panel:fixture","permanent":true})
    )
    .is_ok());
    for x in [
        json!({"ok":false}),
        json!({"ok":true,"ip":"wrong","until":1}),
        json!({"ok":true,"ip":"192.0.2.1","until":0,"permanent":false}),
    ] {
        assert!(confirm_mutation(&cmd, &x).is_err());
    }
    assert!(plan_add(&json!({"ip":"invalid"}), "fixture").is_err());
    assert!(plan_add(&json!({"ip":"192.0.2.1","ttlMs":"1.5"}), "fixture").is_err());
    let remove = plan_remove(&json!({"ip":"legacy erroneous key"})).unwrap();
    assert!(confirm_mutation(&remove, &json!({"ok":true,"ip":"legacy erroneous key"})).is_ok());
    assert!(confirm_mutation(&remove, &json!({"ok":true,"ip":"another"})).is_err());
    let snapshot=parse_snapshot(&json!({"ok":true,"now":100,"ttlMs":86400000,"allowed":[{"ip":"192.0.2.1","until":0,"source":"panel:fixture","permanent":true,"lastSeen":99,"domain":"fixture.invalid"}]}),2).unwrap();
    assert_eq!(
        snapshot.allowed[0].domain.as_deref(),
        Some("fixture.invalid")
    );
    assert!(parse_snapshot(&json!({"ok":false,"now":100,"ttlMs":1}), 2).is_err());
    assert!(parse_snapshot(&json!({"ok":true,"now":100,"ttlMs":1,"allowed":[{}]}), 2).is_err());
    assert!(parse_snapshot(
        &json!({"ok":true,"now":100,"ttlMs":1,"allowed":[{"ip":"x","until":0,"source":"legacy"}]}),
        0
    )
    .is_err());
    assert!(confirm_mutation(&Command::List, &json!({"ok":true,"ip":"x"})).is_err());
}
#[test]
fn exact_current_go_receipt_and_normalization_fail_closed() {
    let cmd = plan_add(&json!({"ip":"::ffff:192.0.2.1"}), "fixture").unwrap();
    for bad in [
        json!({"ok":true,"ip":"192.0.2.1","until":0}),
        json!({"ok":true,"ip":"192.0.2.1","source":"panel:fixture","permanent":true,"until":1}),
        json!({"ok":true,"ip":"192.0.2.1","source":"panel:other","permanent":true,"until":0}),
    ] {
        assert!(confirm_mutation(&cmd, &bad).is_err());
    }
    let ttl = plan_add(
        &json!({"ip":"192.0.2.1","source":"Panel:manual","ttlMs":"-1"}),
        "fixture",
    )
    .unwrap();
    assert!(confirm_mutation(&ttl,&json!({"ok":true,"ip":"192.0.2.1","source":"Panel:manual","permanent":false,"until":1700000000000_i64})).is_ok());
    assert!(confirm_mutation(
        &ttl,
        &json!({"ok":true,"ip":"192.0.2.1","source":"Panel:manual","permanent":false,"until":0})
    )
    .is_err());
    assert!(plan_add(&json!({"ip":"::ffff: 192.0.2.1"}), "fixture").is_err());
    assert!(plan_add(
        &json!({"ip":"192.0.2.1","ttlMs":"9007199254740991"}),
        "fixture"
    )
    .is_err());
    let duplicate = json!({"ok":true,"now":100,"ttlMs":1,"allowed":[{"ip":"192.0.2.1","until":0,"source":"legacy"},{"ip":"192.0.2.1","until":0,"source":"legacy2"}]});
    assert!(parse_snapshot(&duplicate, 2).is_err());
}
