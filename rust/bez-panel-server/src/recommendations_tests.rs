use super::*;

fn base() -> Value {
    json!({"schema":2,"revision":"2026-12-01.3","sites":{},"groups":[]})
}
fn body() -> Value {
    json!({"sites":{"example.org":"direct"},"groups":[]})
}

#[test]
fn every_revision_is_newer_than_the_current_one() {
    let current = json!({"revision":"2026-12-28.2"});
    for (today, expected) in [
        ("2026-12-29", "2026-12-29.1"),
        ("2026-12-28", "2026-12-28.3"),
        // A computer with a slow clock must not hide the change from clients.
        ("2026-12-01", "2026-12-28.3"),
    ] {
        let doc = next(&base(), &current, today, &body()).unwrap();
        assert_eq!(doc["revision"], expected);
        assert_eq!(doc["sites"], body()["sites"]);
    }
}

#[test]
fn only_valid_sites_and_groups_are_accepted() {
    for bad in [
        json!({"sites":{"router.lan":"direct"},"groups":[]}),
        json!({"sites":{"example.org":"block"},"groups":[]}),
        json!({"sites":{},"groups":[{"id":"x"}]}),
        json!({"sites":{},"groups":[],"token":"x"}),
        json!({"sites":{}}),
        json!([]),
    ] {
        assert!(
            next(&base(), &base(), "2026-12-29", &bad).is_none(),
            "{bad}"
        );
    }
}

#[test]
fn the_newer_document_is_served() {
    let doc = |revision: &str| Some(json!({"revision":revision}));
    for (operator, shared, wins) in [
        (doc("2026-12-28.2"), doc("2026-12-28.10"), true),
        (doc("2026-12-28.2"), doc("2026-12-28.2"), false),
        (doc("2026-12-29.1"), doc("2026-12-28.10"), false),
        (None, doc("2026-12-28.2"), true),
        (doc("2026-12-28.2"), None, false),
        (None, None, false),
    ] {
        let expected = if wins {
            shared.clone()
        } else {
            operator.clone()
        };
        let current = newest(operator, shared);
        assert_eq!((current.publication, current.shared), (expected, wins));
    }
}
