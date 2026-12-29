use bez_platform::ui::tray::{
    compact_mac_tray_view, CompactMacTrayView, DesktopMenuNode, DesktopTrayContext,
    DesktopTraySnapshot,
};
use serde_json::{json, Value};

const NOW: u64 = 1_000_000;

fn route(group: &str, role: &str, endpoint: &str) -> Value {
    json!({
        "group": group, "role": role, "endpoint": endpoint, "verified": true,
        "endpointLabel": null,
        "latencyMs": 42.0, "latencyMeasuredAt": "2026-12-13T12:00:00Z",
        "latencyAgeSeconds": 20,
        "speedTestMbps": 37.5, "speedTestMeasuredAt": "2026-12-13T11:55:00Z",
        "speedTestAgeSeconds": 320,
        "measurementSource": "endpoint-diagnostics", "measurementScope": "endpoint"
    })
}

fn input() -> Value {
    json!({
        "schema": "bez.desktop.state.v1", "contractVersion": 1,
        "clientVersion": "1.4.1", "connection": "local", "routing": {"mode": "smart"},
        "statusLabel": "BezVPN: локальный прокси", "connectionStatus": "Локальный прокси",
        "trayStatus": {
            "routingMode": "smart", "selectedEndpoint": "manually-selected",
            "observedAtUnixMs": NOW,
            "active": route("primary", "Основной", "fi-actual"),
            "groups": [
                route("ai", "AI", "us-actual"),
                route("video", "Видео", "fi-actual"),
                route("default", "Остальное", "direct")
            ],
            "traffic": {
                "status": "measured", "downloadBytesPerSecond": 2_000_000.0,
                "uploadBytesPerSecond": 125_000.0, "measuredAtUnixMs": NOW,
                "ageSeconds": 0, "sampleSeconds": 1.0,
                "source": "macos-nettop", "scope": "client-process"
            }
        },
        "menu": [
            {"id":"status","kind":"status","label":"BezVPN: локальный прокси"},
            {"id":"release","kind":"status","label":"BezVPN 1.4.1"},
            {"id":"network","kind":"status","label":"Сеть: Wi-Fi · abc123"},
            {"id":"connection-state","kind":"status","label":"Локальный прокси"},
            {"id":"open","kind":"action","label":"Открыть BezVPN","enabled":true,"local":"open"},
            {"id":"routing","kind":"submenu","label":"Маршрутизация","enabled":true,"children":[
                {"id":"profile:smart","kind":"action","label":"Smart","enabled":true,"checked":true,"payload":{"action":"profile","value":"smart"}},
                {"id":"profile:full","kind":"action","label":"Full","enabled":false,"payload":{"action":"profile","value":"full"}}
            ]},
            {"id":"connection","kind":"submenu","label":"Подключение","enabled":true,"children":[
                {"id":"connection-mode:local","kind":"action","label":"Локальный proxy","enabled":true,"checked":true,"payload":{"action":"connection","value":"local"}}
            ]},
            {"id":"endpoint","kind":"submenu","label":"Выход","enabled":true,"children":[
                {"id":"endpoint:auto","kind":"action","label":"Авто: задержка","enabled":true,"payload":{"action":"endpoint-auto-ping"}}
            ]},
            {"id":"update","kind":"action","label":"Обновить конфигурацию","enabled":true,"payload":{"action":"update"}},
            {"id":"future-action","kind":"action","label":"Новая возможность","enabled":true,"payload":{"action":"check"}},
            {"id":"off","kind":"action","label":"Выключить","enabled":true,"payload":{"action":"off"}},
            {"id":"separator","kind":"separator","label":""},
            {"id":"quit","kind":"action","label":"Закрыть трей","enabled":true,"local":"quit"}
        ],
        "csrfToken": "DEMO-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL"
    })
}

fn snapshot(value: Value) -> DesktopTraySnapshot {
    DesktopTraySnapshot::from_value(value).unwrap()
}

fn view(value: Value) -> CompactMacTrayView {
    compact_mac_tray_view(
        Some(&snapshot(value)),
        DesktopTrayContext {
            now_unix_ms: NOW,
            ..Default::default()
        },
    )
}

fn find<'a>(nodes: &'a [DesktopMenuNode], id: &str) -> &'a DesktopMenuNode {
    nodes
        .iter()
        .find(|node| node.id == id)
        .or_else(|| {
            nodes.iter().find_map(|node| {
                if node.children.is_empty() {
                    None
                } else {
                    find_optional(&node.children, id)
                }
            })
        })
        .unwrap_or_else(|| panic!("missing menu item: {id}"))
}

fn find_optional<'a>(nodes: &'a [DesktopMenuNode], id: &str) -> Option<&'a DesktopMenuNode> {
    nodes.iter().find(|node| node.id == id).or_else(|| {
        nodes
            .iter()
            .find_map(|node| find_optional(&node.children, id))
    })
}

fn actions(nodes: &[DesktopMenuNode]) -> Vec<(String, Option<Value>, Option<String>, bool)> {
    let mut result = Vec::new();
    for node in nodes {
        if node.kind == "action" {
            result.push((
                node.id.clone(),
                node.payload.clone(),
                node.local.clone(),
                node.enabled,
            ));
        }
        result.extend(actions(&node.children));
    }
    result.sort_by(|left, right| left.0.cmp(&right.0));
    result
}

#[test]
fn icon_only_status_keeps_connection_and_policy_accessible() {
    for connection in ["local", "global", "vpn", "smart-dns", "off", "unknown"] {
        let mut value = input();
        value["connection"] = json!(connection);
        let presentation = view(value);
        assert!(presentation.button_title.is_empty());
        assert!(!presentation.icon_plan.glyphs.is_empty());
        assert!(presentation.accessibility_label.contains("BezVPN"));
        assert!(presentation
            .accessibility_label
            .contains("Маршрутизация: Умная"));
    }
    let presentation = view(input());
    assert_eq!(
        find(&presentation.menu, "compact-summary").label,
        "BezVPN: локальный прокси"
    );
    assert_eq!(
        find(&presentation.menu, "compact-mode").label,
        "Smart · Локальный прокси"
    );
    assert_eq!(
        presentation
            .menu
            .iter()
            .filter(|node| node.label.contains("Локальный"))
            .count(),
        1
    );
    assert!(!presentation.menu.iter().any(|node| [
        "release",
        "network",
        "connection-state",
        "status"
    ]
    .contains(&node.id.as_str())));
    let details = find(&presentation.menu, "compact-details");
    assert!(details.children.iter().any(|node| node.id == "release"));
    assert!(details.children.iter().any(|node| node.id == "network"));
}

#[test]
fn primary_and_group_routes_are_actual_and_not_selected_policy() {
    let presentation = view(input());
    assert_eq!(
        find(&presentation.menu, "compact-primary").label,
        "Основной выход: Финляндия"
    );
    let groups = find(&presentation.menu, "compact-groups");
    assert!(groups.children[0].label.contains("ИИ → США"));
    assert!(groups.children[1].label.contains("Видео → Финляндия"));
    assert_eq!(groups.children[2].label, "Остальное → напрямую");
    assert!(!groups.children.iter().any(|node| node.label.contains('↓')));
    let mut value = input();
    value["trayStatus"]["active"] = Value::Null;
    let presentation = view(value);
    assert_eq!(
        find(&presentation.menu, "compact-primary").label,
        "Основной выход: не определён"
    );
    assert!(!find(&presentation.menu, "compact-primary")
        .label
        .contains("manually-selected"));
}

#[test]
fn split_routes_use_russian_group_names_without_leaking_endpoint_ids() {
    let mut value = input();
    value["trayStatus"]["active"]["endpointLabel"] = json!("Финляндия · основной");
    value["trayStatus"]["active"]["latencyMs"] = json!(91.0);
    value["trayStatus"]["groups"][0]["endpointLabel"] = json!("Германия · мобильный");
    value["trayStatus"]["groups"][0]["latencyMs"] = json!(528.0);
    value["trayStatus"]["groups"][0]["speedTestMbps"] = json!(4.0);
    value["trayStatus"]["groups"][1]["endpointLabel"] = json!("Финляндия · основной");
    value["trayStatus"]["groups"][1]["latencyMs"] = json!(33.0);
    value["trayStatus"]["groups"][1]["speedTestMbps"] = json!(88.0);
    let presentation = view(value);
    assert_eq!(
        find(&presentation.menu, "compact-primary").label,
        "Основной выход: Финляндия · основной"
    );
    let groups = find(&presentation.menu, "compact-groups");
    assert_eq!(
        groups.children[0].label,
        "ИИ → Германия · мобильный · 528 мс (20 с назад) · замер 4.0 Мбит/с (5 мин назад)"
    );
    assert_eq!(
        groups.children[1].label,
        "Видео → Финляндия · основной · 33 мс (20 с назад) · замер 88.0 Мбит/с (5 мин назад)"
    );
    assert!(find(&presentation.menu, "compact-measurements")
        .label
        .contains("91 мс"));
    assert!(presentation
        .tooltip
        .contains("Основной выход: Финляндия · основной"));
    let rendered = serde_json::to_string(&presentation).unwrap();
    for id in ["fi-actual", "us-actual", "manually-selected"] {
        assert!(!rendered.contains(id), "leaked raw route id: {id}");
    }
}

#[test]
fn smart_snapshot_shows_distinct_ai_claude_and_openai_routes() {
    let mut value = input();
    value["trayStatus"]["groups"] = json!([
        {"group":"bez-ai-us", "role":"ai", "endpoint":"de-ai", "endpointLabel":"Германия · AI",
         "verified":true, "latencyMs":51.0, "latencyMeasuredAt":"2026-12-28T12:00:00Z", "latencyAgeSeconds":2,
         "speedTestMbps":80.0, "speedTestMeasuredAt":"2026-12-28T11:59:00Z", "speedTestAgeSeconds":62,
         "measurementSource":"endpoint-diagnostics", "measurementScope":"endpoint"},
        {"group":"bez-user-claude", "role":"claude", "endpoint":"fi-guarded", "endpointLabel":"Финляндия · защищённый маршрут",
         "routeSource":"guard-tcp", "verified":true, "latencyMs":63.0, "latencyMeasuredAt":"2026-12-28T12:00:00Z", "latencyAgeSeconds":3,
         "speedTestMbps":70.0, "speedTestMeasuredAt":"2026-12-28T11:59:00Z", "speedTestAgeSeconds":63,
         "measurementSource":"endpoint-diagnostics", "measurementScope":"endpoint"},
        {"group":"openai-work", "role":"openai", "endpoint":"de-openai", "endpointLabel":"Германия · OpenAI",
         "verified":true, "latencyMs":45.0, "latencyMeasuredAt":"2026-12-28T12:00:00Z", "latencyAgeSeconds":1,
         "speedTestMbps":90.0, "speedTestMeasuredAt":"2026-12-28T11:59:00Z", "speedTestAgeSeconds":61,
         "measurementSource":"endpoint-diagnostics", "measurementScope":"endpoint"},
        route("default", "Остальное", "direct")
    ]);

    let presentation = view(value.clone());
    let groups = find(&presentation.menu, "compact-groups");
    assert!(groups.children[0]
        .label
        .starts_with("ИИ → Германия · AI · 51 мс"));
    assert!(groups.children[1]
        .label
        .starts_with("Claude → Финляндия · защищённый маршрут · Правило с защитой · 63 мс"));
    assert!(groups.children[2]
        .label
        .starts_with("OpenAI → Германия · OpenAI · 45 мс"));
    assert_eq!(groups.children[3].label, "Остальное → напрямую");

    value["trayStatus"]["groups"][1]["verified"] = json!(false);
    let unverified = view(value.clone());
    assert_eq!(
        find(&unverified.menu, "compact-groups").children[1].label,
        "Claude → не подтверждён · Правило с защитой"
    );

    value["trayStatus"]["groups"][1]["verified"] = json!(true);
    let disconnected = compact_mac_tray_view(
        Some(&snapshot(value)),
        DesktopTrayContext {
            api_error: Some("offline"),
            now_unix_ms: NOW,
            ..Default::default()
        },
    );
    let stale_groups = find(&disconnected.menu, "compact-groups");
    assert!(stale_groups.children[0]
        .label
        .starts_with("Последнее: ИИ → Германия · AI"));
    assert!(stale_groups.children[1]
        .label
        .starts_with("Последнее: Claude → Финляндия"));
    assert!(disconnected.tooltips["compact-group-1"].starts_with("Последние сохранённые данные"));
}

#[test]
fn disconnected_api_marks_group_routes_as_last_known_not_current() {
    let state = snapshot(input());
    let presentation = compact_mac_tray_view(
        Some(&state),
        DesktopTrayContext {
            api_error: Some("API unavailable"),
            now_unix_ms: NOW,
            ..Default::default()
        },
    );
    assert_eq!(
        find(&presentation.menu, "compact-primary").label,
        "Последний основной выход: Финляндия"
    );
    assert_eq!(
        find(&presentation.menu, "compact-groups").label,
        "Выходы групп · последние данные"
    );
    assert!(presentation.tooltip.contains("последние данные"));
}

#[test]
fn direct_default_and_manual_route_are_named_without_claiming_a_vpn_exit() {
    let mut value = input();
    value["trayStatus"]["groups"][2]["endpoint"] = json!("direct");
    value["trayStatus"]["groups"][2]["endpointLabel"] = Value::Null;
    value["trayStatus"]["groups"][2]["routeSource"] = json!("manual");
    let presentation = view(value);
    let groups = find(&presentation.menu, "compact-groups");
    assert_eq!(groups.children[2].label, "Остальное → напрямую · Вручную");
    assert!(!groups.children[2].label.contains("выход:"));
}

#[test]
fn guarded_claude_displays_only_its_current_scoped_route() {
    let mut value = input();
    value["trayStatus"]["groups"][0] = route("claude", "Claude", "fi-guarded");
    value["trayStatus"]["groups"][0]["routeSource"] = json!("guard-tcp");
    value["trayStatus"]["groups"][0]["endpointLabel"] = json!("Финляндия · защищённый маршрут");
    value["trayStatus"]["groups"][0]["exitCountry"] = json!("Финляндия");
    let presentation = view(value);
    let row = &find(&presentation.menu, "compact-groups").children[0];
    assert!(row
        .label
        .starts_with("Claude → Финляндия · защищённый маршрут · Правило с защитой · 42 мс"));
    assert!(presentation.tooltips["compact-group-0"].contains("37.5 Мбит/с"));
    assert!(!row.label.contains("США"));
}

// Protects: a person sees where the sites think they are, once, and only when
// it was observed.
#[test]
fn an_observed_country_is_named_unless_the_server_already_names_it() {
    let shown = |label: &str, country: Value| {
        let mut value = input();
        value["trayStatus"]["active"]["endpointLabel"] = json!(label);
        value["trayStatus"]["active"]["exitCountry"] = country;
        find(&view(value).menu, "compact-primary").label.clone()
    };
    assert_eq!(
        shown("Berlin 1", json!("Германия")),
        "Основной выход: Berlin 1 · выход: Германия"
    );
    assert_eq!(
        shown("Германия · Hysteria 2", json!("Германия")),
        "Основной выход: Германия · Hysteria 2"
    );
    assert_eq!(shown("Berlin 1", Value::Null), "Основной выход: Berlin 1");
}

#[test]
fn unverified_or_blocked_routes_never_inherit_latency_and_speed() {
    let mut value = input();
    value["trayStatus"]["active"]["verified"] = json!(false);
    value["trayStatus"]["groups"][0]["verified"] = json!(false);
    value["trayStatus"]["groups"][1]["endpoint"] = json!("block");
    let presentation = view(value);
    assert_eq!(
        find(&presentation.menu, "compact-primary").label,
        "Основной выход: не подтверждён"
    );
    assert!(!find(&presentation.menu, "compact-measurements")
        .label
        .contains("42"));
    let groups = find(&presentation.menu, "compact-groups");
    assert_eq!(groups.children[0].label, "ИИ → не подтверждён");
    assert_eq!(groups.children[1].label, "Видео → заблокировано");
}

#[test]
fn measurements_keep_age_source_and_last_test_separate_from_live_traffic() {
    let presentation = view(input());
    let measurements = &find(&presentation.menu, "compact-measurements").label;
    assert!(measurements.contains("Задержка: 42 мс (20 с назад)"));
    assert!(measurements.contains("замер скорости: 37.5 Мбит/с (5 мин назад)"));
    let tooltip = &presentation.tooltips["compact-measurements"];
    assert!(tooltip.contains("endpoint-diagnostics"));
    assert!(tooltip.contains("2026-12-13T11:55:00Z"));
    let traffic = &find(&presentation.menu, "compact-traffic").label;
    assert_eq!(traffic, "Трафик BezVPN: ↓ 16.0 Мбит/с · ↑ 1.0 Мбит/с");
    assert!(!traffic.contains("37.5"));
    assert!(presentation.tooltips["compact-traffic"].contains("процесса Xray"));
}

#[test]
fn known_human_label_retains_actual_endpoint_identity_in_tooltip() {
    let mut value = input();
    value["trayStatus"]["active"]["endpointLabel"] = json!("Хельсинки · основной");
    let presentation = view(value);
    assert_eq!(
        find(&presentation.menu, "compact-primary").label,
        "Основной выход: Хельсинки · основной"
    );
    assert!(presentation.tooltips["compact-primary"].contains("Выход: Хельсинки · основной"));
}

#[test]
fn missing_and_stale_observations_do_not_render_invented_zeroes_or_current_speed() {
    let mut value = input();
    value["trayStatus"]["active"]["latencyMs"] = Value::Null;
    value["trayStatus"]["active"]["speedTestMbps"] = Value::Null;
    value["trayStatus"]["traffic"]["status"] = json!("unavailable");
    value["trayStatus"]["traffic"]["downloadBytesPerSecond"] = Value::Null;
    value["trayStatus"]["traffic"]["uploadBytesPerSecond"] = Value::Null;
    let presentation = view(value);
    assert_eq!(
        find(&presentation.menu, "compact-traffic").label,
        "Трафик BezVPN: нет счётчиков"
    );
    assert!(!find(&presentation.menu, "compact-measurements")
        .label
        .contains("0 мс"));
    for field in ["measuredAtUnixMs", "ageSeconds"] {
        let mut value = input();
        value["trayStatus"]["traffic"][field] = Value::Null;
        assert_eq!(
            find(&view(value).menu, "compact-traffic").label,
            "Трафик BezVPN: данные устарели"
        );
    }
    let state = snapshot(input());
    let presentation = compact_mac_tray_view(
        Some(&state),
        DesktopTrayContext {
            now_unix_ms: NOW + 60_000,
            ..Default::default()
        },
    );
    assert_eq!(
        find(&presentation.menu, "compact-traffic").label,
        "Трафик BezVPN: данные устарели"
    );
    assert!(find(&presentation.menu, "compact-measurements")
        .label
        .contains("1 мин назад"));
}

#[test]
fn compaction_preserves_every_shared_action_payload_and_capability() {
    let state = snapshot(input());
    let presentation = compact_mac_tray_view(
        Some(&state),
        DesktopTrayContext {
            now_unix_ms: NOW,
            ..Default::default()
        },
    );
    let original = actions(&state.menu);
    let rendered: Vec<_> = actions(&presentation.menu)
        .into_iter()
        .filter(|action| {
            !matches!(
                action.0.as_str(),
                "compact-refresh" | "compact-check" | "compact-smart" | "compact-logs"
            )
        })
        .collect();
    assert_eq!(rendered, original);
    assert_eq!(
        find(&presentation.menu, "compact-logs").local.as_deref(),
        Some("logs")
    );
    assert_eq!(
        find(&presentation.menu, "compact-check").payload,
        Some(json!({"action":"check"}))
    );
    assert!(!find(&presentation.menu, "profile:full").enabled);
    assert!(find(&presentation.menu, "profile:smart").checked);
}

#[test]
fn api_failure_blocks_writes_but_a_busy_tray_accepts_stop_and_exit_changes() {
    let state = snapshot(input());
    for context in [
        DesktopTrayContext {
            busy: true,
            now_unix_ms: NOW,
            ..Default::default()
        },
        DesktopTrayContext {
            api_error: Some("API unavailable"),
            now_unix_ms: NOW,
            ..Default::default()
        },
    ] {
        let presentation = compact_mac_tray_view(Some(&state), context);
        for (_, payload, local, enabled) in actions(&presentation.menu) {
            if let Some(payload) = payload {
                let allowed = context.busy
                    && matches!(
                        payload["action"].as_str(),
                        Some("off" | "endpoint-auto-ping" | "check")
                    );
                assert_eq!(enabled, allowed, "{payload}");
            }
            if local.is_some() {
                assert!(enabled);
            }
        }
        assert!(presentation.button_title.is_empty());
    }
    let presentation = compact_mac_tray_view(
        None,
        DesktopTrayContext {
            api_error: Some("unavailable"),
            ..Default::default()
        },
    );
    assert!(actions(&presentation.menu)
        .iter()
        .any(|action| action.2.as_deref() == Some("open") && action.3));
    assert!(actions(&presentation.menu)
        .iter()
        .any(|action| action.2.as_deref() == Some("refresh") && action.3));
    assert!(actions(&presentation.menu)
        .iter()
        .any(|action| action.2.as_deref() == Some("quit") && action.3));
}

#[test]
fn routine_cli_success_is_not_repeated_as_a_top_level_status() {
    let state = snapshot(input());
    let presentation = compact_mac_tray_view(
        Some(&state),
        DesktopTrayContext {
            action_message: Some("BezVPN: connection local"),
            now_unix_ms: NOW,
            ..Default::default()
        },
    );
    assert!(!presentation
        .menu
        .iter()
        .any(|node| node.label.contains("BezVPN: connection local")));
    assert_eq!(
        presentation.tooltips["compact-last-action"],
        "BezVPN: connection local"
    );
    let failed = compact_mac_tray_view(
        Some(&state),
        DesktopTrayContext {
            action_failed: true,
            action_message: Some("Выход недоступен"),
            now_unix_ms: NOW,
            ..Default::default()
        },
    );
    assert!(find(&failed.menu, "compact-action-error")
        .label
        .contains("Выход недоступен"));
    assert!(!serde_json::to_string(&presentation)
        .unwrap()
        .contains("never-render-or-persist-me"));
}

#[test]
fn old_snapshot_is_compatible_but_cannot_claim_new_observations() {
    let mut value = input();
    value.as_object_mut().unwrap().remove("trayStatus");
    let presentation = view(value);
    assert_eq!(
        find(&presentation.menu, "compact-primary").label,
        "Основной выход: не определён"
    );
    assert_eq!(
        find(&presentation.menu, "compact-traffic").label,
        "Трафик BezVPN: нет счётчиков"
    );
}

#[test]
fn malformed_or_unbounded_observations_fail_closed_before_rendering() {
    for field in ["latencyMs", "speedTestMbps"] {
        let mut value = input();
        value["trayStatus"]["active"][field] = json!(-1);
        assert!(DesktopTraySnapshot::from_value(value).is_err());
    }
    let mut value = input();
    value["trayStatus"]["groups"] = json!(vec![route("same", "group", "exit"); 129]);
    assert!(DesktopTraySnapshot::from_value(value).is_err());
    let mut value = input();
    value["trayStatus"]["traffic"]["downloadBytesPerSecond"] = json!(-1);
    assert!(DesktopTraySnapshot::from_value(value).is_err());
    let mut value = input();
    value["trayStatus"]["active"]["endpointLabel"] = json!("bad\0label");
    assert!(DesktopTraySnapshot::from_value(value).is_err());
}

#[test]
fn compact_view_retains_independent_icons_and_metrics_during_actions() {
    for (routing, left) in [("smart", "bez.grave.half"), ("full", "bez.grave.fill")] {
        for (connection, right) in [
            ("smart-dns", "network"),
            ("vpn", "shield"),
            ("local", "arrow.left.arrow.right"),
        ] {
            let mut value = input();
            value["routing"]["mode"] = json!(routing);
            value["connection"] = json!(connection);
            let state = snapshot(value);
            let before = state.clone();
            for (busy, action_failed) in [(false, false), (true, false), (false, true)] {
                let presentation = compact_mac_tray_view(
                    Some(&state),
                    DesktopTrayContext {
                        busy,
                        action_failed,
                        now_unix_ms: NOW,
                        ..Default::default()
                    },
                );
                let rendered = serde_json::to_value(&presentation).unwrap();
                assert_eq!(
                    rendered["iconPlan"]["glyphs"]
                        .as_array()
                        .map(|glyphs| glyphs
                            .iter()
                            .map(|glyph| glyph["symbol"].clone())
                            .collect::<Vec<_>>()),
                    Some(vec![json!(left), json!(right)]),
                );
                assert_eq!(rendered["iconPlan"]["width"], 30);
                assert_eq!(rendered["iconPlan"]["height"], 18);
                assert!(presentation.button_title.is_empty());
                assert!(find(&presentation.menu, "compact-group-0")
                    .label
                    .contains("ИИ → США"));
                assert_eq!(
                    find(&presentation.menu, "compact-traffic").label,
                    "Трафик BezVPN: ↓ 16.0 Мбит/с · ↑ 1.0 Мбит/с",
                );
            }
            assert_eq!(
                state, before,
                "rendering cannot change routing or connection"
            );
        }
    }
}

#[test]
fn compact_view_uses_typed_routing_and_invalidates_icons_on_api_failure() {
    let mut value = input();
    // The retained action menu and diagnostic projection may describe an older state.
    value["routing"]["mode"] = json!("full");
    let state = snapshot(value);
    let presentation = compact_mac_tray_view(
        Some(&state),
        DesktopTrayContext {
            now_unix_ms: NOW,
            ..Default::default()
        },
    );
    assert_eq!(
        find(&presentation.menu, "compact-mode").label,
        "Full · Локальный прокси"
    );
    let unavailable = compact_mac_tray_view(
        Some(&state),
        DesktopTrayContext {
            api_error: Some("API unavailable"),
            now_unix_ms: NOW,
            ..Default::default()
        },
    );
    let rendered = serde_json::to_value(&unavailable).unwrap();
    assert_eq!(
        rendered["iconPlan"]["glyphs"]
            .as_array()
            .map(|glyphs| glyphs
                .iter()
                .map(|glyph| glyph["symbol"].clone())
                .collect::<Vec<_>>()),
        Some(vec![
            json!("questionmark.circle"),
            json!("questionmark.circle")
        ]),
    );
    assert_eq!(
        find(&unavailable.menu, "compact-traffic").label,
        "Трафик BezVPN: данные устарели"
    );
    assert_eq!(
        find(&unavailable.menu, "compact-summary").label,
        "Состояние BezVPN недоступно"
    );
}

#[test]
fn a_reported_connection_change_shows_its_stage_instead_of_an_unknown_state() {
    let mut value = input();
    value["statusLabel"] = json!("Переключаю выход");
    value["transition"] = json!({"stage": "switching", "active": true});
    let presentation = view(value);
    assert_eq!(
        find(&presentation.menu, "compact-busy").label,
        "Переключаю выход"
    );
    assert!(presentation.tooltip.contains("Переключаю выход"));
    assert!(!find(&presentation.menu, "profile:smart").enabled);

    let mut finished = input();
    finished["transition"] = json!({"stage": "ready", "active": false});
    let presentation = view(finished);
    assert!(presentation
        .menu
        .iter()
        .all(|node| node.id != "compact-busy"));
}

#[test]
fn a_manual_choice_is_visible_without_claiming_verified_traffic() {
    let mut state = input();
    state["trayStatus"]["active"] = Value::Null;
    state["trayStatus"]["selectedEndpoint"] = json!("us");
    let menu = state["menu"].as_array_mut().unwrap();
    let exits = menu.iter_mut().find(|x| x["id"] == "endpoint").unwrap();
    exits["children"] = json!([{"id":"endpoint-item:us","kind":"action","label":"USA","checked":true,"payload":{"action":"endpoint","value":"us"}}]);
    assert_eq!(
        find(&view(state.clone()).menu, "compact-primary").label,
        "Выбран выход: USA · трафик не подтверждён"
    );
    assert!(find_optional(&view(state).menu, "compact-measurements").is_none());
}

#[test]
fn mac_on_uses_available_smart_dns_only_when_off() {
    let mut value = input();
    value["connection"] = json!("off");
    let modes = value["menu"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|row| row["id"] == "connection")
        .unwrap();
    for mode in ["global", "smart-dns"] {
        modes["children"].as_array_mut().unwrap().push(json!({"id":format!("connection-mode:{mode}"),"kind":"action","label":mode,"enabled":true,"payload":{"action":"connection","value":mode}}));
    }
    let menu = view(value.clone()).menu;
    assert_eq!(
        find(&menu, "compact-on").payload,
        Some(json!({"action":"connection","value":"smart-dns"}))
    );
    assert_eq!(
        find(&menu, "connection-mode:global")
            .payload
            .as_ref()
            .unwrap()["value"],
        "global"
    );
    value["connection"] = json!("vpn");
    assert!(!view(value).menu.iter().any(|row| row.id == "compact-on"));
}

fn protected_input() -> Value {
    let mut state = input();
    state["configRevision"] = json!("cfg");
    state["network"] = json!({"key":"home","path":"wifi"});
    state["trayStatus"]["groups"][0] = route("bez-user-ai", "Мой Claude", "us-private");
    state["autoHeal"] = json!({"state":{"egressGuard":{
        "enabled":true, "checkedAtUnixMs":NOW,
        "applied":{"enabled":true,"enginePid":7,"configRevision":"cfg","revoked":false},
        "groups":[
            {"id":"ai","state":"allowed","site":"claude.ai","route":"us-private",
             "observation":{"country":"DE","ip":"192.0.2.1","checkedAtUnixMs":NOW,
             "configRevision":"cfg","networkKey":"home","networkPath":"wifi","enginePid":7}},
            {"id":"other","site":"example.org","state":"blocked","reason":"observed-egress-denied"}
        ]
    }}});
    state
}

#[test]
fn protected_groups_show_measured_country_and_blocked_site_without_actions() {
    let menu = view(protected_input()).menu;
    let guard = menu
        .iter()
        .find(|row| row.id == "protected-groups")
        .unwrap();
    assert_eq!(guard.children.len(), 2);
    assert_eq!(guard.children[0].label, "Мой Claude · Разрешено · Германия");
    assert_eq!(guard.children[1].label, "example.org · Заблокировано");
    assert!(guard
        .children
        .iter()
        .all(|row| !row.enabled && row.payload.is_none() && row.local.is_none()));
    let output = serde_json::to_string(guard).unwrap();
    assert!(!output.contains("192.0.2.1") && !output.contains("us-private"));
    assert!(find_optional(&view(input()).menu, "protected-groups").is_none());
}

#[test]
fn protected_groups_never_keep_a_stale_or_unconfirmed_exit() {
    let saved = snapshot(protected_input());
    for (time, connected) in [(NOW - 1, true), (NOW + 120_000, true), (NOW, false)] {
        let menu = saved.menu_at(time, connected);
        assert!(!find(&menu, "protected-group-0").label.contains("Разрешено"));
    }
    for (path, value) in [
        ("/network/key", json!("another")),
        ("/network/path", json!("cellular")),
        ("/configRevision", json!("changed")),
        ("/autoHeal/state/egressGuard/applied/revoked", json!(true)),
        ("/autoHeal/state/egressGuard/applied/enginePid", json!(11)),
        (
            "/autoHeal/state/egressGuard/applied/targets",
            json!({"bez-egress-guard-ai":"bez-egress-block"}),
        ),
        (
            "/autoHeal/state/egressGuard/groups/0/observation",
            Value::Null,
        ),
        ("/connection", json!("off")),
    ] {
        let mut state = protected_input();
        state["autoHeal"]["state"]["egressGuard"]["applied"]["targets"] = Value::Null;
        *state.pointer_mut(path).unwrap() = value;
        let menu = view(state).menu;
        let label = &find(&menu, "protected-group-0").label;
        assert!(
            !label.contains("Разрешено") && !label.contains("Германия"),
            "{path} {label}"
        );
    }
}

#[test]
fn lan_discovery_is_advisory_and_expires() {
    let mut state = input();
    let before = actions(&view(state.clone()).menu);
    state["autoHeal"] =
        json!({"state":{"lanDiscovery":{"verified":true,"at":NOW,"path":"wifi","key":"home"}}});
    state["network"] = json!({"key":"home","path":"wifi"});
    let current = view(state.clone());
    assert_eq!(before, actions(&current.menu));
    assert!(find(&current.menu, "lan-smartdns")
        .label
        .contains("подтверждён"));
    state["autoHeal"]["state"]["homeGateway"] =
        json!({"groups":{"main":{"carrier":"router"},"work":{"carrier":"own"}}});
    let label = find(&view(state.clone()).menu, "lan-smartdns")
        .label
        .clone();
    assert!(label.contains("держит роутер"));
    state["network"]["key"] = json!("guest");
    assert!(find_optional(&view(state.clone()).menu, "lan-smartdns").is_none());
    state["network"]["key"] = json!("home");
    state["autoHeal"]["state"]["lanDiscovery"]["at"] = json!(NOW - 90_000);
    assert!(find_optional(&view(state).menu, "lan-smartdns").is_none());
}
