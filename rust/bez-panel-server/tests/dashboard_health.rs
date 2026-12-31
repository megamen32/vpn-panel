use bez_panel_server::presentation_dashboard::{render, User};
use serde_json::{json, Value};

#[test]
fn dashboard_and_user_cards_share_health_states() {
    let now = 10_000;
    let route = |id, enabled, pass, fail, latest, stamp| {
        json!({"id": id, "label": id, "enabled": enabled, "pass_count": pass,
               "fail_count": fail, "last_ok": latest, "stamp": stamp})
    };
    let routes = [
        route("ready", true, 3, 0, true, now),
        route("recovering", true, 1, 3, true, now),
        route("one-pass", true, 1, 0, true, now),
        route("one-fail", true, 0, 1, false, now),
        route("down", true, 4, 1, false, now),
        route("stale", true, 3, 0, true, now - 4501),
        route("disabled", false, 3, 0, true, now),
    ];
    let user = User {
        data: json!({"profiles": ["ready", "one-pass", "down", "disabled"]}),
        grants: None,
    };
    let html = render("", &[user], &routes, &Value::Null, &Value::Null, now);
    assert!(html.contains("2 of 6 ready"));
    for (id, state) in [
        ("ready", "ready"),
        ("recovering", "ready"),
        ("one-pass", "insufficient"),
        ("one-fail", "insufficient"),
        ("down", "fail"),
        ("stale", "unknown"),
        ("disabled", "disabled"),
    ] {
        assert!(html.contains(&format!(
            r#"data-route-id="{id}" data-route-state="{state}""#
        )));
    }
    assert!(html.contains(r#"class="route-node unknown" data-route-id="one-pass""#));
    assert!(html.contains("<span>1/1 checks</span><strong>100%</strong>"));
    for (tone, label) in [
        ("success", "ready · Ready"),
        ("neutral", "one-pass · Not enough data"),
        ("error", "down · Not working"),
        ("neutral", "disabled · Disabled"),
    ] {
        assert!(html.contains(&format!(
            r#"class="tag tag-{tone}" title="">{label}</span>"#
        )));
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
    assert!(html.contains(&format!("{ready} of {enabled} ready")));
}
