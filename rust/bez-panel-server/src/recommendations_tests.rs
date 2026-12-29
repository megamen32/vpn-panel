use super::*;

fn base() -> Value {
    json!({"schema":2,"revision":"2026-12-01.3","sites":{},"groups":[]})
}

#[test]
fn only_valid_sites_and_groups_are_accepted() {
    let good = json!({"example.org":"direct"});
    assert_eq!(
        accepted(&base(), &good, &json!([])),
        Some(json!({"sites":good,"groups":[]}))
    );
    for (sites, groups) in [
        (json!({"router.lan":"direct"}), json!([])),
        (json!({"example.org":"block"}), json!([])),
        (json!({}), json!([{"id":"x"}])),
        (Value::Null, json!([])),
        (json!({}), Value::Null),
    ] {
        assert!(accepted(&base(), &sites, &groups).is_none(), "{sites}");
    }
}
