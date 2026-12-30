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

#[test]
fn a_group_name_is_as_long_as_the_client_allows() {
    let groups = |letters: usize| json!([{"id":"work","name":"🙂".repeat(letters),"domains":["work.example"],"country":"auto","strategy":"leastping"}]);
    assert!(accepted(&base(), &json!({}), &groups(80)).is_some());
    assert!(accepted(&base(), &json!({}), &groups(81)).is_none());
}

#[test]
fn a_group_that_a_client_would_refuse_is_not_accepted() {
    let groups = json!([{"id":"work","name":"Work","domains":["work.example"],"country":"auto","strategy":"leastping",
        "selection":{"mode":"sticky","affinity":"egress-ip","switchGainPercent":0}}]);
    assert!(accepted(&base(), &json!({}), &groups).is_none());
}
