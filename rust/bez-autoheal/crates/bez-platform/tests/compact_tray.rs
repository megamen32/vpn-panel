//! The tray menu as a person sees it, from the state of the client.
use bez_platform::ui::tray::{
    tray_view, turn::Turn, DesktopMenuNode, DesktopTrayContext, DesktopTraySnapshot, TrayView,
};
use serde_json::{json, Value};

const NOW: u64 = 1_000_000;

fn group(id: &str, role: &str, selected: &str, endpoint: &str) -> Value {
    json!({
        "group": id, "role": role, "endpoint": endpoint, "verified": true,
        "latencyMs": 42.0, "latencyMeasuredAt": "2026-12-13T12:00:00Z",
        "latencyAgeSeconds": 20, "speedTestMbps": null, "speedTestMeasuredAt": null,
        "speedTestAgeSeconds": null,
        "measurementSource": "endpoint-diagnostics", "measurementScope": "endpoint",
        "selected": selected, "why": "Самый быстрый из разрешённых",
        "choices": [
            {"id":"us","label":"USA","latencyMs":120.0,"reachable":true},
            {"id":"dead","label":"Old","reachable":false},
            {"id":"fi","label":"Finland","latencyMs":41.6,"reachable":true},
            {"id":"new","label":"New"}
        ]
    })
}

fn input() -> Value {
    let mode = |id: &str, label: &str| {
        json!({"id":format!("mode:{id}"),"kind":"action","label":label,"enabled":true,
            "checked":id == "smart","payload":{"action":"mode","value":id}})
    };
    json!({
        "schema": "bez.desktop.state.v1", "contractVersion": 1, "clientVersion": "1.6.0",
        "connection": "smart-dns", "routing": {"mode": "smart"},
        "statusLabel": "Работает", "connectionStatus": "Smart DNS",
        "trayStatus": {
            "routingMode": "smart", "selectedEndpoint": "auto", "observedAtUnixMs": NOW,
            "active": null,
            "groups": [group("main", "Main", "fi", "fi"), group("ai", "AI", "auto", "us")],
            "traffic": {
                "status": "measured", "downloadBytesPerSecond": 2_000_000.0,
                "uploadBytesPerSecond": 125_000.0, "measuredAtUnixMs": NOW,
                "ageSeconds": 0, "sampleSeconds": 1.0,
                "source": "macos-nettop", "scope": "client-process"
            }
        },
        "menu": [
            {"id":"status","kind":"status","label":"BezVPN 1.6.0"},
            {"id":"mode","kind":"submenu","label":"Что через VPN","enabled":true,"children":[
                mode("smart", "Умный"), mode("except-ru", "Всё, кроме русского"),
                mode("full", "Всё"), mode("proxy", "Выключен")]},
            {"id":"update","kind":"action","label":"Обновить","enabled":true,"payload":{"action":"update"}}
        ]
    })
}

fn snapshot(value: Value) -> DesktopTraySnapshot {
    DesktopTraySnapshot::from_value(value).unwrap()
}

fn view_with(value: Value, context: DesktopTrayContext<'_>) -> TrayView {
    let now_unix_ms = NOW;
    tray_view(
        Some(&snapshot(value)),
        DesktopTrayContext {
            now_unix_ms,
            ..context
        },
    )
}

fn view(value: Value) -> TrayView {
    view_with(value, DesktopTrayContext::default())
}

fn labels(rows: &[DesktopMenuNode]) -> Vec<&str> {
    rows.iter()
        .map(|row| match row.kind.as_str() {
            "separator" => "-",
            _ => row.label.as_str(),
        })
        .collect()
}

fn find<'a>(rows: &'a [DesktopMenuNode], id: &str) -> &'a DesktopMenuNode {
    fn seek<'a>(rows: &'a [DesktopMenuNode], id: &str) -> Option<&'a DesktopMenuNode> {
        rows.iter().find_map(|row| {
            if row.id == id {
                Some(row)
            } else {
                seek(&row.children, id)
            }
        })
    }
    seek(rows, id).unwrap_or_else(|| panic!("missing menu item: {id}"))
}

#[test]
fn the_whole_menu_is_the_state_the_mode_the_servers_and_two_ways_out() {
    let view = view(input());
    assert_eq!(
        labels(&view.menu),
        [
            "Работает",
            "-",
            "Что через VPN",
            "Умный",
            "Всё, кроме русского",
            "Всё",
            "Выключен",
            "-",
            "Через какой сервер",
            "Основная: Finland · вручную",
            "ИИ: USA",
            "-",
            "Открыть BezVPN",
            "Выйти из BezVPN"
        ]
    );
    assert!(find(&view.menu, "mode:smart").checked);
    assert_eq!(
        view.tooltip,
        "BezVPN: Работает\nОсновная: Finland · вручную\nТрафик BezVPN: ↓ 16.0 Мбит/с · ↑ 1.0 Мбит/с"
    );
}

#[test]
fn the_main_group_offers_servers_like_any_other() {
    let menu = view(input()).menu;
    let main = find(&menu, "group:main");
    assert_eq!(
        labels(&main.children),
        [
            "Авто",
            "-",
            "Finland · 42 мс",
            "USA · 120 мс",
            "New",
            "Old · не отвечает"
        ]
    );
    // A pinned group changes its server at once, without "Auto" before it.
    let other = find(&menu, "group:main:to:us");
    assert!(other.enabled && find(&menu, "group:main:to:fi").checked);
    assert_eq!(
        other.payload,
        Some(json!({"action":"group-endpoint","group":"main","value":"us"}))
    );
    let ai = find(&menu, "group:ai");
    assert_eq!(ai.children[0].label, "Самый быстрый из разрешённых");
    assert_eq!(ai.children.len(), main.children.len() + 1);
    assert!(find(&menu, "group:ai:auto").checked);
    assert_eq!(find(&menu, "group:ai:to:us").label, "USA · 120 мс · сейчас");
}

#[test]
fn a_client_without_the_list_of_groups_shows_routes_and_offers_nothing() {
    let mut value = input();
    let main = &mut value["trayStatus"]["groups"][0];
    for key in ["selected", "why", "choices"] {
        main.as_object_mut().unwrap().remove(key);
    }
    main["endpointLabel"] = json!("Finland");
    let menu = view(value).menu;
    let main = find(&menu, "group:main");
    assert_eq!((main.kind.as_str(), main.enabled), ("status", false));
    assert_eq!(main.label, "Основная: Finland");
}

#[test]
fn a_server_is_named_only_after_the_engine_confirmed_it() {
    let mut value = input();
    let ai = &mut value["trayStatus"]["groups"][1];
    ai["verified"] = json!(false);
    ai["endpoint"] = Value::Null;
    let menu = view(value).menu;
    assert_eq!(find(&menu, "group:ai").label, "ИИ: выбираю сервер");
}

#[test]
fn a_group_left_to_the_router_says_so_and_can_still_get_a_server() {
    let mut value = input();
    for group in value["trayStatus"]["groups"].as_array_mut().unwrap() {
        group["atRouter"] = json!(true);
        group["endpoint"] = Value::Null;
        group["verified"] = json!(false);
    }
    let menu = view(value).menu;
    assert_eq!(find(&menu, "group:ai").label, "ИИ: через роутер");
    assert!(find(&menu, "group:ai:to:us").enabled);
    // A server picked by hand keeps the group on this computer.
    assert_eq!(
        find(&menu, "group:main").label,
        "Основная: Finland · вручную"
    );
}

#[test]
fn a_group_closed_by_the_country_guard_says_so() {
    let mut value = input();
    value["autoHeal"] = json!({"state":{"egressGuard":{"enabled":true,"groups":[
        {"id":"ai","state":"blocked"},{"id":"main","state":"allowed"}]}}});
    let menu = view(value).menu;
    assert_eq!(
        find(&menu, "group:ai").label,
        "ИИ: закрыто, нет разрешённого сервера"
    );
    assert_eq!(
        find(&menu, "group:main").label,
        "Основная: Finland · вручную"
    );
}

#[test]
fn a_connection_that_cannot_do_the_mode_is_said_plainly() {
    let limited = |mode: &str, connection: &str| {
        let mut value = input();
        value["routing"]["mode"] = json!(mode);
        value["connection"] = json!(connection);
        let menu = view(value).menu;
        menu.iter().any(|row| row.id == "mode:limited")
    };
    assert!(limited("full", "smart-dns") && limited("except-ru", "smart-dns"));
    assert!(!limited("smart", "smart-dns") && !limited("full", "vpn"));
}

#[test]
fn rules_of_the_person_are_shown_as_what_is_on() {
    let mut value = input();
    value["routing"]["mode"] = json!("custom");
    let menu = view(value.clone()).menu;
    assert!(find(&menu, "mode:custom").checked);
    value["connection"] = json!("local");
    assert!(view(value).menu.iter().all(|row| row.id != "mode:custom"));
}

#[test]
fn switched_off_shows_no_servers_and_still_offers_the_modes() {
    let mut value = input();
    value["connection"] = json!("off");
    let view = view(value);
    assert_eq!(view.menu[0].label, "Выключено");
    assert!(find(&view.menu, "mode:full").enabled);
    assert!(view.menu.iter().all(|row| !row.id.starts_with("group:")));
    assert_eq!(view.tooltip, "BezVPN: Выключено");
}

#[test]
fn without_the_client_the_menu_still_opens_and_quits() {
    let lost = DesktopTrayContext {
        api_error: Some("Локальный API BezVPN недоступен"),
        ..Default::default()
    };
    let view = view_with(input(), lost);
    assert_eq!(view.menu[0].label, "Нет связи с BezVPN");
    assert!(!find(&view.menu, "mode:full").enabled);
    assert!(!find(&view.menu, "group:main:to:us").enabled);
    assert!(find(&view.menu, "open").enabled && find(&view.menu, "quit").enabled);
    assert!(view.tooltip.contains("недоступен") && !view.tooltip.contains("Finland"));
    let empty = tray_view(None, lost).menu;
    assert_eq!(
        labels(&empty),
        [
            "Нет связи с BezVPN",
            "-",
            "Открыть BezVPN",
            "Выйти из BezVPN"
        ]
    );
}

#[test]
fn the_first_line_tells_the_change_then_the_failure() {
    let choice = json!({"action":"group-endpoint","group":"ai","value":"fi"});
    let turn = Turn::default().choose(&choice).0;
    let first = |value: Value, turn: &Turn, failure: Option<&str>| {
        let context = DesktopTrayContext {
            turn: Some(turn),
            failure,
            ..Default::default()
        };
        view_with(value, context).menu[0].label.clone()
    };
    assert_eq!(first(input(), &turn, Some("Сервер не отвечает")), "Меняю…");
    let still = Turn::default();
    assert_eq!(
        first(input(), &still, Some("Сервер не отвечает")),
        "Сервер не отвечает"
    );
    let mut value = input();
    value["statusLabel"] = json!("Переключаю сервер");
    value["transition"] = json!({"stage":"switching","active":true});
    assert_eq!(first(value, &turn, None), "Переключаю сервер");
}

#[test]
fn old_traffic_is_not_shown_as_the_speed_of_now() {
    let mut value = input();
    value["trayStatus"]["traffic"]["measuredAtUnixMs"] = json!(NOW - 20_000);
    assert!(view(value).tooltip.ends_with("данные устарели"));
}

#[test]
fn malformed_or_unbounded_observations_fail_closed_before_rendering() {
    let broken = |place: &str, wrong: Value| {
        let mut value = input();
        *value.pointer_mut(place).unwrap() = wrong;
        DesktopTraySnapshot::from_value(value).is_err()
    };
    let choices = "/trayStatus/groups/0/choices";
    let choice = json!({"id":"fi","label":"Finland"});
    assert!(broken("/trayStatus/groups/0/latencyMs", json!(-1)));
    assert!(broken(&format!("{choices}/0/label"), json!("bad\0label")));
    assert!(broken(&format!("{choices}/0/id"), json!("")));
    assert!(broken(choices, json!(vec![choice; 257])));
    assert!(broken("/trayStatus/groups/1/group", json!("main")));
    assert!(broken(
        "/trayStatus/traffic/downloadBytesPerSecond",
        json!(-1)
    ));
}

#[test]
fn every_row_a_person_can_choose_explains_itself() {
    fn unexplained(rows: &[DesktopMenuNode], missing: &mut Vec<String>) {
        for row in rows {
            if row.kind != "separator" && row.enabled && row.hint.is_none() {
                missing.push(row.label.clone());
            }
            unexplained(&row.children, missing);
        }
    }
    let mut missing = Vec::new();
    let mut state = input();
    state["proxy"] = json!({"socks": "socks5h://127.0.0.1:20808"});
    let menu = view(state).menu;
    unexplained(&menu, &mut missing);
    assert_eq!(missing, Vec::<String>::new());
    let off = find(&menu, "mode:proxy").hint.as_ref().unwrap();
    assert!(off.contains("Telegram") && off.contains("порт 20808"));
    assert!(find(&menu, "mode-title").hint.is_some());
}

#[test]
fn without_the_vpn_the_menu_says_switched_off() {
    for connection in ["off", "local"] {
        let mut state = input();
        state["connection"] = json!(connection);
        let menu = view(state).menu;
        assert_eq!(menu[0].label, "Выключено");
        // After a full stop Telegram finds no proxy until this row is chosen.
        let hint = find(&menu, "mode:proxy").hint.as_ref().unwrap();
        assert_eq!(hint.contains("остановлен"), connection == "off");
    }
}
