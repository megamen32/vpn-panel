use bez_panel_server::presentation_dashboard::{render, route_verdict, RouteVerdict, User};
use serde_json::{json, Value};

#[test]
fn dashboard_shows_health_states_and_cards_do_not_repeat_them() {
    let now = 10_000;
    let route = |id, enabled, pass, fail, latest, stamp| {
        json!({"id": id, "label": id, "enabled": enabled, "pass_count": pass,
               "fail_count": fail, "last_ok": latest, "stamp": stamp})
    };
    let paired = |id, foreign_stamp, ok| {
        let mut row = route(id, true, 0, 5, false, now - 60);
        row["foreign"] = json!({"foreign_stamp": foreign_stamp, "ok": ok});
        row
    };
    let routes = [
        route("ready", true, 3, 0, true, now),
        route("recovering", true, 1, 3, true, now),
        route("one-pass", true, 1, 0, true, now),
        route("one-fail", true, 0, 1, false, now),
        paired("down", now, false),
        paired("home-only-fail", now, true),
        paired("newer-home-run", now - 600, true),
        paired("far-pair", now - 1900, true),
        paired("future-pair", now + 1, true),
        route("stale", true, 3, 0, true, now - 4501),
        route("disabled", false, 3, 0, true, now),
    ];
    let user = User {
        data: json!({"profiles": ["ready", "one-pass", "down", "disabled"]}),
        grants: None,
        activity: Default::default(),
    };
    let html = render("", &[user], &routes, &Value::Null, &Value::Null, now);
    assert!(html.contains("2 of 10 ready"));
    for (id, state) in [
        ("ready", "ready"),
        ("recovering", "ready"),
        ("one-pass", "insufficient"),
        ("one-fail", "insufficient"),
        ("down", "fail"),
        ("home-only-fail", "home-unreachable"),
        ("newer-home-run", "home-unreachable"),
        ("far-pair", "unknown"),
        ("future-pair", "unknown"),
        ("stale", "unknown"),
        ("disabled", "disabled"),
    ] {
        assert!(html.contains(&format!(
            r#"data-route-id="{id}" data-route-state="{state}""#
        )));
    }
    assert!(html.contains(r#"class="route-node unknown" data-route-id="one-pass""#));
    for label in ["работает", "не открывается из дома", "сломан", "нет данных"]
    {
        assert!(html.contains(label));
    }
    assert!(html.contains("<span>1/1 checks</span><strong>100%</strong>"));
    // The user card shows measured activity, not a second list of routes.
    assert!(!html.contains("user-endpoints"));
    assert!(html.contains("No recorded client activity"));
}

#[test]
fn verdict_for_every_pair_of_observations() {
    use RouteVerdict::{Broken, HomeUnreachable, Ready, Unknown};
    let observations = [Some(true), Some(false), None];
    let expected = [
        [Ready, Ready, Ready],
        [HomeUnreachable, Broken, Unknown],
        [Unknown, Unknown, Unknown],
    ];
    for (i, home) in observations.into_iter().enumerate() {
        for (j, foreign) in observations.into_iter().enumerate() {
            assert_eq!(
                route_verdict(home, foreign),
                expected[i][j],
                "{home:?}/{foreign:?}"
            );
        }
    }
}

#[test]
fn copied_health_snapshot() {
    let Ok(path) = std::env::var("BEZ_HEALTH_SNAPSHOT") else {
        return;
    };
    let snapshot: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let html = render(
        "",
        &[],
        snapshot["routes"].as_array().unwrap(),
        &Value::Null,
        &Value::Null,
        snapshot["now"].as_i64().unwrap(),
    );
    let ready = snapshot["routes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|route| {
            let id = route["id"].as_str().unwrap();
            html.contains(&format!(r#"data-route-id="{id}" data-route-state="ready""#))
        })
        .count();
    let enabled = snapshot["enabled"].as_u64().unwrap();
    println!("{ready} of {enabled} ready");
    assert_eq!(ready as u64, snapshot["latest_passed"].as_u64().unwrap());
    if let Some(expected) = snapshot["expected"].as_object() {
        for (id, verdict) in expected {
            let state = verdict.as_str().unwrap();
            assert!(
                html.contains(&format!(
                    r#"data-route-id="{id}" data-route-state="{state}""#
                )),
                "{id} should be {state}"
            );
            println!("{id}: {state}");
        }
    }
    assert!(html.contains(&format!("{ready} of {enabled} ready")));
}
