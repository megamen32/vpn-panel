//! Shared desktop contract interpretation. No platform effects occur in this module.
use serde_json::{json, Value};

fn field<'a>(value: &'a Value, path: &str) -> &'a Value {
    let mut current = value;
    for key in path.split('.') {
        current = match current.get(key) {
            Some(value) => value,
            None => return &Value::Null,
        };
    }
    current
}

fn contains(values: &Value, value: &Value) -> bool {
    values
        .as_array()
        .is_some_and(|values| values.contains(value))
}

fn known_id(values: &Value, value: &Value) -> bool {
    values.as_array().is_some_and(|values| {
        value.is_string() && values.iter().any(|item| item.get("id") == Some(value))
    })
}

// Render labels may contain subprocess diagnostics or network-provided names.
// Preserve the original diagnostic fields; expose one bounded line to native UI.
fn display_label(value: &str) -> String {
    const MAX_BYTES: usize = 2048;
    let flattened = value
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect::<String>();
    let mut label = flattened.split_whitespace().collect::<Vec<_>>().join(" ");
    if label.len() > MAX_BYTES {
        let mut end = MAX_BYTES - '…'.len_utf8();
        while !label.is_char_boundary(end) {
            end -= 1;
        }
        label.truncate(end);
        label.push('…');
    }
    label
}
/// The same finite metadata used by macOS and Windows renderers expands here.
pub(super) fn menu(contract: &Value, state: &Value) -> Value {
    fn expand(spec: &Value, contract: &Value, state: &Value) -> Vec<Value> {
        let action = spec["action"].as_str();
        let kind = spec["kind"].as_str().unwrap_or("");
        let capabilities = &state["capabilities"];
        if let Some(action) = action {
            if !contains(&capabilities["actions"], &json!(action)) {
                return Vec::new();
            }
        }
        if kind == "repeat" {
            let items = match spec["registry"].as_str() {
                Some(registry) => &contract[registry],
                None => field(state, spec["sourcePath"].as_str().unwrap_or("")),
            };
            return items
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|item| {
                    let id = item["id"].as_str()?;
                    if let Some(capability) = spec["capability"].as_str() {
                        if !contains(&capabilities[capability], &json!(id)) {
                            return None;
                        }
                    }
                    if let Some(expected) = spec["checkedConnection"].as_str() {
                        if state["connection"] != expected {
                            return None;
                        }
                    }
                    let action = action?;
                    let checked = if spec["itemChecked"] == true {
                        item["checked"] == true
                    } else {
                        field(state, spec["selectedPath"].as_str().unwrap_or("")) == &item["id"]
                    };
                    let mut payload = json!({
                        "action": action,
                        "value": spec.get("payloadValue").unwrap_or(&item["id"]),
                    });
                    if spec["transportValue"] == true {
                        payload["transport"] = json!(id);
                    }
                    if spec["toggleEnabled"] == true {
                        payload["enabled"] = json!(!checked);
                    }
                    Some(json!({
                        "id": format!("{}:{id}", spec["id"].as_str().unwrap_or("item")),
                        "kind": "action",
                        "label": display_label(item["label"].as_str().unwrap_or(id)),
                        "enabled": item["enabled"] != false
                            && (contract["actions"][action]["requiresRunning"] != true
                                || state["running"] == true),
                        "checked": checked,
                        "payload": payload,
                    }))
                })
                .collect();
        }
        let label = if let Some(path) = spec["labelPath"].as_str() {
            field(state, path).as_str().unwrap_or("")
        } else {
            spec["label"].as_str().unwrap_or("")
        };
        let label = display_label(label);
        if spec["omitEmpty"] == true && label.is_empty() {
            return Vec::new();
        }
        let mut node = json!({
            "id": spec["id"],
            "kind": kind,
            "label": display_label(&format!("{}{label}", spec["labelPrefix"].as_str().unwrap_or(""))),
            "enabled": !matches!(kind, "status" | "separator"),
            "checked": false,
        });
        if let Some(local) = spec.get("local") {
            node["local"] = local.clone();
        }
        if let Some(action) = action {
            node["payload"] = json!({"action":action});
            if let Some(path) = spec["togglePath"].as_str() {
                let checked = field(state, path) == true;
                node["checked"] = json!(checked);
                node["payload"]["value"] = json!(!checked);
            }
            if let Some(path) = spec["selectedPath"].as_str() {
                node["checked"] = json!(field(state, path) == &spec["selectedValue"]);
            }
            if contract["actions"][action]["requiresRunning"] == true {
                node["enabled"] = json!(state["running"] == true);
            }
        }
        if let Some(children) = spec["children"].as_array() {
            let children = children
                .iter()
                .flat_map(|child| expand(child, contract, state))
                .collect::<Vec<_>>();
            if children.is_empty() {
                return Vec::new();
            }
            node["children"] = json!(children);
        }
        vec![node]
    }
    json!(contract["menu"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|spec| expand(spec, contract, state))
        .collect::<Vec<_>>())
}

pub(super) fn validate_action(
    payload: &Value,
    state: &Value,
    contract: &Value,
) -> Result<(), &'static str> {
    let object = payload.as_object().ok_or("invalid_action")?;
    let known = |key: &str| match key {
        "action" | "value" | "enabled" | "transport" | "confirmation" => true,
        "group" => payload["action"] == "group-endpoint",
        _ => false,
    };
    if !object.keys().all(|key| known(key)) {
        return Err("invalid_action");
    }
    let action = payload["action"].as_str().ok_or("unknown_action")?;
    let spec = contract["actions"].get(action).ok_or("unknown_action")?;
    if let Some(confirmation) = payload.get("confirmation") {
        let rule = confirmation
            .as_str()
            .and_then(|value| contract["confirmations"].get(value))
            .ok_or("invalid_confirmation")?;
        if rule["action"] != action
            || (!rule["values"].is_null() && !contains(&rule["values"], &payload["value"]))
        {
            return Err("invalid_confirmation");
        }
    }
    if !contains(&state["capabilities"]["actions"], &json!(action)) {
        return Err("unsupported_action");
    }
    if spec["requiresRunning"] == true && state["running"] != true {
        return Err("not_running");
    }
    let value = &payload["value"];
    match spec["value"].as_str().unwrap_or("") {
        "none" if payload.get("value").is_some() => return Err("unexpected_value"),
        "boolean" if !value.is_boolean() => return Err("invalid_value"),
        "profile" | "connection" => {
            let key = if spec["value"] == "profile" {
                "profiles"
            } else {
                "connections"
            };
            if !contains(&state["capabilities"][key], value) {
                return Err("unsupported_value");
            }
        }
        "mode" if !known_id(&contract["modes"], value) => return Err("unsupported_value"),
        "group-endpoint" => {
            let row = field(state, "endpoint.groups")
                .as_array()
                .into_iter()
                .flatten()
                .find(|row| row["id"].is_string() && row["id"] == payload["group"])
                .ok_or("invalid_group")?;
            if value != "auto" && !contains(&row["allowed"], value) {
                return Err("invalid_value");
            }
        }
        "endpoint" | "hosts-target" | "hosts-group" => {
            let path = match spec["value"].as_str().unwrap_or("") {
                "endpoint" => "endpoint.candidates",
                "hosts-target" => "hosts.targets",
                _ => "hosts.groups",
            };
            if !known_id(field(state, path), value) {
                return Err("invalid_value");
            }
        }
        "active-tunnel" => {
            let name = value.as_str().ok_or("invalid_value")?;
            if !name.strip_prefix("utun").is_some_and(|suffix| {
                !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
            }) || !known_id(&state["activeTunnels"], value)
            {
                return Err("invalid_value");
            }
        }
        "hostname" => {
            let name = value.as_str().ok_or("invalid_hostname")?;
            if !valid_hostname(name) {
                return Err("invalid_hostname");
            }
        }
        _ => {}
    }
    if spec["enabled"] == true {
        if !payload["enabled"].is_boolean() {
            return Err("invalid_enabled");
        }
    } else if payload.get("enabled").is_some() {
        return Err("unexpected_enabled");
    }
    if payload.get("transport").is_some()
        && (action != "connection"
            || value != "global"
            || !contains(&state["capabilities"]["transports"], &payload["transport"]))
    {
        return Err("invalid_transport");
    }
    Ok(())
}

pub(super) fn valid_hostname(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.is_ascii()
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

pub(super) fn arguments(payload: &Value) -> Result<Vec<String>, &'static str> {
    let action = payload["action"].as_str().ok_or("unknown_action")?;
    let value = payload["value"].as_str().unwrap_or("");
    let args = match action {
        "profile" => {
            let mode = match value {
                "full" => "all",
                "except-ru" => "ru",
                "smart" | "custom" | "except-cn" | "except-ir" => value,
                _ => return Err("unsupported_value"),
            };
            let mut args = vec![mode.to_owned()];
            if payload["confirmation"] == "profile-cache" {
                args.push("--offline".into());
            }
            return Ok(args);
        }
        "connection" => vec![
            "connection",
            match value {
                "global" => payload["transport"].as_str().unwrap_or("global"),
                _ => value,
            },
        ],
        "mode" => vec!["mode", value],
        "endpoint" => vec!["endpoint", value],
        "group-endpoint" => {
            let group = payload["group"].as_str().ok_or("invalid_group")?;
            vec!["endpoint", "group", group, value]
        }
        "endpoint-auto-ping" => vec!["endpoint", "auto", "leastping"],
        "endpoint-auto-speed" => vec!["endpoint", "auto", "maxspeed"],
        "endpoint-auto-balanced" => vec!["endpoint", "auto", "balanced"],
        "auto-update" => vec![
            "auto-update",
            if payload["value"] == true {
                "on"
            } else {
                "off"
            },
        ],
        "browser-integration" => vec![
            "browser",
            if payload["value"] == true {
                "install"
            } else {
                "remove"
            },
        ],
        "browser-extension-folder" => vec!["browser", "reveal"],
        "heal" => vec![
            "heal",
            if payload["value"] == true {
                "on"
            } else {
                "off"
            },
        ],
        "hosts-target" => vec!["hosts", value],
        "hosts-group" => vec![
            "hosts-group",
            value,
            if payload["enabled"] == true {
                "on"
            } else {
                "off"
            },
        ],
        "route-check" => vec!["route-check", value],
        "stop-active-tunnel" => vec!["stop-tunnel", value],
        "stop-all-bez-tunnels" => vec!["stop-all-tunnels"],
        "update" | "upgrade" | "check" | "off" => vec![action],
        "wsl-integration" => vec![
            "wsl",
            if payload["value"] == true {
                "on"
            } else {
                "off"
            },
        ],
        _ => return Err("unsupported_action"),
    };
    Ok(args.into_iter().map(str::to_owned).collect())
}

/// Project observed settings without turning a failed read into an enabled/disabled claim.
pub(super) fn browser_recovery_state(
    platform: &str,
    registration: Option<&Value>,
    healing: Option<&Value>,
) -> Value {
    let supported = matches!(platform, "macos" | "linux" | "windows");
    json!({
        "supported": supported,
        "registrationSupported": supported,
        "registered": registration.and_then(|value| value["registered"].as_bool()),
        "managed": registration.and_then(|value| value["managed"].as_bool()),
        "folder": registration.map(|value| &value["folder"]),
        "extension": registration.map(|value| &value["extension"]),
        "enabled": if supported { healing.and_then(|value| value["enabled"].as_bool()) } else { None },
    })
}

/// Capabilities come from available native effects, independently of probe mode.
pub(super) fn capabilities(state: &mut Value, supports: impl Fn(&[String]) -> bool) {
    let supported = |payload: Value| arguments(&payload).is_ok_and(|args| supports(&args));
    let profiles = ["smart", "full", "except-ru", "except-cn", "except-ir", "custom"]
        .into_iter()
        .filter(|value| supported(json!({"action":"profile","value":value})))
        .collect::<Vec<_>>();
    let connections = ["off", "local", "global", "vpn", "smart-dns"]
        .into_iter()
        .filter(|value| supported(json!({"action":"connection","value":value})))
        .collect::<Vec<_>>();
    let transports = ["http", "socks"]
        .into_iter()
        .filter(|value| {
            supported(json!({"action":"connection","value":"global","transport":value}))
        })
        .collect::<Vec<_>>();
    let candidates = state["endpoint"]["candidates"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let endpoint_supported = candidates
        .iter()
        .any(|item| supported(json!({"action":"endpoint","value":item["id"]})));
    let target_definitions = [
        ("vpn2", "Германия"),
        ("vusa", "США"),
        ("fin", "Финляндия"),
        ("sync", "Синхронизировать hosts"),
        ("off", "Выключить hosts"),
    ];
    let existing_targets = state["hosts"]["targets"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    state["hosts"]["targets"] = json!(target_definitions
        .into_iter()
        .filter(|(id, _)| supported(json!({"action":"hosts-target","value":id})))
        .map(|(id, label)| existing_targets
            .iter()
            .find(|item| item["id"] == id)
            .cloned()
            .unwrap_or_else(|| json!({"id":id,"label":label,"checked":false})))
        .collect::<Vec<_>>());
    let mut actions = Vec::new();
    if !profiles.is_empty() {
        actions.push("profile");
    }
    if !connections.is_empty() {
        actions.push("connection");
    }
    if supported(json!({"action":"mode","value":"smart"})) {
        actions.push("mode");
    }
    if endpoint_supported {
        actions.push("endpoint");
    }
    if state["endpoint"]["groups"].as_array().is_some_and(|rows| {
        rows.iter().any(|row| {
            supported(json!({"action":"group-endpoint","group":row["id"],"value":"auto"}))
        })
    }) {
        actions.push("group-endpoint");
    }
    for action in [
        "endpoint-auto-ping",
        "endpoint-auto-speed",
        "endpoint-auto-balanced",
        "update",
        "upgrade",
        "check",
        "off",
        "stop-all-bez-tunnels",
    ] {
        if supported(json!({"action":action})) {
            actions.push(action);
        }
    }
    if state["browserRecovery"]["registrationSupported"] == true
        && supported(json!({"action":"browser-integration","value":true}))
        && supported(json!({"action":"browser-integration","value":false}))
    {
        actions.push("browser-integration");
        actions.push("browser-extension-folder");
    }
    if state["browserRecovery"]["supported"] == true
        && supported(json!({"action":"heal","value":true}))
        && supported(json!({"action":"heal","value":false}))
    {
        actions.push("heal");
    }
    if supported(json!({"action":"auto-update","value":true})) {
        actions.push("auto-update");
    }
    if supported(json!({"action":"route-check","value":"example.com"})) {
        actions.push("route-check");
    }
    if state["hosts"]["targets"]
        .as_array()
        .is_some_and(|items| !items.is_empty())
    {
        actions.push("hosts-target");
    }
    if supported(json!({"action":"wsl-integration","value":true})) {
        actions.push("wsl-integration");
    }
    if state["hosts"]["groups"].as_array().is_some_and(|items| {
        items.iter().any(|item| {
            supported(json!({"action":"hosts-group","value":item["id"],"enabled":true}))
        })
    }) {
        actions.push("hosts-group");
    }
    if state["activeTunnels"].as_array().is_some_and(|items| {
        items
            .iter()
            .any(|item| supported(json!({"action":"stop-active-tunnel","value":item["id"]})))
    }) {
        actions.push("stop-active-tunnel");
    }
    state["capabilities"] = json!({
        "actions": actions, "profiles": profiles, "connections": connections, "transports": transports,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    fn contract() -> Value {
        serde_json::from_str(include_str!("assets/contract.json")).unwrap()
    }
    fn state() -> Value {
        json!({
            "running": true, "statusLabel":"BezVPN: Local", "clientVersion":"1.3.3",
            "connection":"local","connectionStatus":"Local",
            "routing":{"mode":"smart"}, "endpoint":{"selected":"de-test","strategy":"leastping","candidates":[{"id":"de-test","label":"DE"}]},
            "hosts":{"targets":[],"groups":[]},"activeTunnels":[],"update":{"automatic":false},
        })
    }
    #[test]
    fn native_menu_and_validation_use_the_shared_contract() {
        let mut state = state();
        capabilities(&mut state, |args| {
            !matches!(args[0].as_str(), "wsl" | "hosts-group" | "stop-tunnel")
        });
        let nodes = menu(&contract(), &state);
        assert!(nodes
            .as_array()
            .unwrap()
            .iter()
            .any(|node| node["local"] == "open"));
        let routing = nodes
            .as_array()
            .unwrap()
            .iter()
            .find(|node| node["id"] == "routing")
            .unwrap();
        assert_eq!(
            routing["children"][0]["payload"],
            json!({"action":"profile","value":"smart"})
        );
        assert_eq!(routing["children"][0]["checked"], true);
        assert_eq!(
            validate_action(
                &json!({"action":"profile","value":"full"}),
                &state,
                &contract()
            ),
            Ok(())
        );
        assert_eq!(
            arguments(&json!({"action":"profile","value":"full"})).unwrap(),
            vec!["all"]
        );
        assert_eq!(
            validate_action(
                &json!({"action":"connection","value":"global","transport":"socks"}),
                &state,
                &contract()
            ),
            Ok(())
        );
        assert_eq!(
            validate_action(
                &json!({"action":"endpoint","value":"not-installed"}),
                &state,
                &contract()
            ),
            Err("invalid_value")
        );
        assert_eq!(
            validate_action(&json!({"action":"off","value":true}), &state, &contract()),
            Err("unexpected_value")
        );
        assert_eq!(
            validate_action(&json!({"action":"off","extra":true}), &state, &contract()),
            Err("invalid_action")
        );
        assert_eq!(
            validate_action(
                &json!({"action":"endpoint","value":"de-test","confirmation":"profile-cache"}),
                &state,
                &contract()
            ),
            Err("invalid_confirmation")
        );
    }
    #[test]
    fn unsupported_native_effects_never_appear_as_menu_actions() {
        let mut state = state();
        capabilities(&mut state, |args| args == ["off"]);
        assert_eq!(state["capabilities"]["actions"], json!(["off"]));
        let menu = menu(&contract(), &state);
        assert!(!menu.to_string().contains("\"action\":\"profile\""));
        assert!(menu.to_string().contains("\"action\":\"off\""));
    }
    #[test]
    fn hostnames_reject_urls_and_shell_metacharacters() {
        for name in ["chatgpt.com", "a-b.example", "LOCALHOST"] {
            assert!(valid_hostname(name));
        }
        for name in [
            "",
            "a..com",
            "-host.com",
            "host-.com",
            "https://example.com",
            "foo;id",
            "a\nb",
        ] {
            assert!(!valid_hostname(name));
        }
    }
    /// From the state through the menu of the tray to the command of the client.
    #[test]
    fn a_click_in_the_tray_is_a_command_of_the_client() {
        use bez_platform::ui::tray::{tray_view, DesktopTraySnapshot};
        let mut state = state();
        state["schema"] = json!("bez.desktop.state.v1");
        state["contractVersion"] = json!(1);
        state["connection"] = json!("vpn");
        state["running"] = json!(true);
        state["mode"] = json!("full");
        state["endpoint"]["groups"] = json!([
            {"id":"main","name":"Основное","selected":"auto","allowed":["de-test"]}]);
        state["trayStatus"] = crate::web::tray_status::project(&state, 1, &Value::Null);
        capabilities(&mut state, |_| true);
        state["menu"] = menu(&contract(), &state);
        let snapshot = DesktopTraySnapshot::from_value(state.clone()).unwrap();
        let view = tray_view(Some(&snapshot), Default::default());
        let rows = view
            .menu
            .iter()
            .flat_map(|row| [row].into_iter().chain(&row.children));
        let click = |id: &str| {
            let row = rows.clone().find(|row| row.id == id).unwrap();
            assert!(row.enabled, "{id}");
            let payload = row.payload.clone().unwrap();
            validate_action(&payload, &state, &contract()).unwrap();
            arguments(&payload).unwrap().join(" ")
        };
        assert_eq!(click("mode:smart"), "mode smart");
        assert_eq!(click("mode:proxy"), "mode proxy");
        assert_eq!(
            click("group:main:to:de-test"),
            "endpoint group main de-test"
        );
        assert_eq!(click("group:main:auto"), "endpoint group main auto");
        assert!(rows.clone().any(|row| row.id == "mode:full" && row.checked));
        for wrong in [
            json!({"action":"group-endpoint","group":"other","value":"auto"}),
            json!({"action":"group-endpoint","group":"main","value":"elsewhere"}),
            json!({"action":"mode","group":"main","value":"smart"}),
            json!({"action":"mode","value":"all"}),
        ] {
            assert!(
                validate_action(&wrong, &state, &contract()).is_err(),
                "{wrong}"
            );
        }
    }

    #[test]
    fn produced_menu_satisfies_strict_tray_dto_with_untrusted_display_text() {
        let mut state = state();
        state["schema"] = json!("bez.desktop.state.v1");
        state["contractVersion"] = json!(1);
        let diagnostic = format!("curl failed\r\n\t{}\0end", "Я🦀".repeat(900));
        state["update"]["label"] = json!(diagnostic);
        state["update"]["error"] = json!(diagnostic);
        state["network"] = json!({"label":"Wi-Fi\nname\u{7f}"});
        state["endpoint"]["candidates"][0]["label"] = json!("DE\t\0\nroute");
        capabilities(&mut state, |_| true);
        state["menu"] = menu(&contract(), &state);
        let parsed = bez_platform::ui::tray::DesktopTraySnapshot::from_value(state.clone())
            .expect("all producer labels must be renderable by the strict consumer");
        let update = parsed
            .menu
            .iter()
            .find(|node| node.id == "update-state")
            .unwrap();
        assert!(update.label.len() <= 2048);
        assert!(update.label.ends_with('…'));
        assert!(!update.label.chars().any(char::is_control));
        assert_eq!(state["update"]["error"], diagnostic);
        let endpoints = parsed
            .menu
            .iter()
            .find(|node| node.id == "endpoint")
            .unwrap();
        let route = endpoints
            .children
            .iter()
            .find(|node| node.id == "endpoint-item:de-test")
            .unwrap();
        assert_eq!(route.label, "DE route");
        assert_eq!(
            route.payload,
            Some(json!({"action":"endpoint","value":"de-test"}))
        );
    }
    #[test]
    fn unknown_running_state_still_emits_typed_disabled_actions_for_tray() {
        let mut state = state();
        state["schema"] = json!("bez.desktop.state.v1");
        state["contractVersion"] = json!(1);
        state["running"] = Value::Null;
        state["connection"] = json!("unknown");
        capabilities(&mut state, |_| true);
        state["menu"] = menu(&contract(), &state);
        let parsed = bez_platform::ui::tray::DesktopTraySnapshot::from_value(state)
            .expect("unknown OS state must not emit null booleans in the native menu");
        assert_eq!(parsed.button_title(), "BezVPN · ?");
    }
    #[test]
    fn browser_recovery_actions_are_bounded_and_platform_gated() {
        for (action, enabled, expected) in [
            ("browser-integration", true, vec!["browser", "install"]),
            ("browser-integration", false, vec!["browser", "remove"]),
            ("heal", true, vec!["heal", "on"]),
            ("heal", false, vec!["heal", "off"]),
        ] {
            let payload = json!({"action":action,"value":enabled});
            assert_eq!(arguments(&payload).unwrap(), expected);
            let mut snapshot = state();
            snapshot["browserRecovery"] = browser_recovery_state("macos", None, None);
            capabilities(&mut snapshot, |_| true);
            assert_eq!(validate_action(&payload, &snapshot, &contract()), Ok(()));
            assert_eq!(
                validate_action(
                    &json!({"action":action,"value":"true"}),
                    &snapshot,
                    &contract()
                ),
                Err("invalid_value")
            );
        }
        let mut snapshot = state();
        for (system, there) in [("linux", true), ("windows", true), ("android", false)] {
            snapshot["browserRecovery"] = browser_recovery_state(system, None, None);
            capabilities(&mut snapshot, |_| true);
            for action in ["browser-integration", "heal"] {
                let offered = contains(&snapshot["capabilities"]["actions"], &json!(action));
                assert_eq!(offered, there, "{system} {action}");
            }
        }
    }

    #[test]
    fn browser_recovery_state_preserves_actual_disabled_and_unknown_values() {
        let registration = json!({"registered":true,"managed":false});
        let heal = json!({"enabled":false,"rules":[]});
        let view = browser_recovery_state("macos", Some(&registration), Some(&heal));
        assert_eq!(view["registered"], true);
        assert_eq!(view["managed"], false);
        assert_eq!(view["enabled"], false);
        assert_eq!(view["supported"], true);
        let unavailable = browser_recovery_state("macos", None, None);
        assert!(unavailable["enabled"].is_null());
        assert!(unavailable["registered"].is_null());
        assert!(unavailable["managed"].is_null());
        let background_only = json!({"backgroundEnabled":true});
        assert!(browser_recovery_state("macos", None, Some(&background_only))["enabled"].is_null());
    }
}
