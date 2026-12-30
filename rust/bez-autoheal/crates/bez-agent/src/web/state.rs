//! What the page and the tray are told about the client.
use super::*;

pub(super) fn v1_capability_actions(state: &State) -> Vec<&'static str> {
    if state.observe_only {
        Vec::new()
    } else {
        vec!["endpoint"]
    }
}

pub(super) fn v1_menu(state: &State) -> serde_json::Value {
    let actions = v1_capability_actions(state);
    let selected = state.selector.selected.as_deref();
    let candidates = state
        .candidates
        .values()
        .filter_map(|candidate| {
            if !actions.contains(&"endpoint") {
                return None;
            }
            Some(serde_json::json!({
                "id": candidate.id,
                "kind": "action",
                "label": candidate.id,
                "enabled": candidate.eligible,
                "checked": selected == Some(candidate.id.as_str()),
                "payload": {"action": "endpoint", "value": candidate.id}
            }))
        })
        .collect::<Vec<_>>();
    serde_json::json!([
        {"id":"status","kind":"status","label":"" ,"enabled":false,"checked":false},
        {"id":"endpoint","kind":"submenu","label":"Выход","enabled":true,"checked":false,"children":candidates}
    ])
}

/// Shared HTTP contract with a concrete platform state; it must never mistake
/// an autoheal probe lease for an OS-level system VPN or Global proxy.
#[cfg(test)]
pub(super) fn v1_with_desktop_snapshot(
    mut payload: serde_json::Value,
    snapshot: &DesktopSnapshot,
) -> serde_json::Value {
    let connection = snapshot.observed_connection();
    let selected = snapshot.selected_endpoint.as_str();
    let strategy = bez_domain::auto_route::endpoint_strategy_name(selected);
    payload["running"] = serde_json::json!(snapshot.socks_listening);
    payload["connection"] = serde_json::json!(connection);
    payload["connectionStatus"] = serde_json::json!(match connection {
        "local" => "Local · proxy только для приложений",
        "off" => "BezVPN: локальный proxy не работает",
        _ => "Системный режим требует проверки состояния macOS",
    });
    payload["statusLabel"] = payload["connectionStatus"].clone();
    payload["routing"]["mode"] = serde_json::json!(snapshot.profile);
    payload["endpoint"]["selected"] = serde_json::json!(selected);
    // The Rust observer cannot yet read the independently selected
    // main/AI Xray balancers: show null rather than a bootstrap candidate.
    payload["endpoint"]["active"] = serde_json::Value::Null;
    payload["endpoint"]["statusLabel"] = serde_json::json!(format!(
        "Выход: {selected}; активный маршрут не подтверждён"
    ));
    payload["endpoint"]["strategy"] = serde_json::json!(strategy);
    payload["proxy"]["http"] = serde_json::json!(snapshot.http_port);
    payload["proxy"]["socks"] = serde_json::json!(snapshot.socks_port);
    payload["proxyManaged"] = serde_json::json!(false);
    payload["smartDns"]["configured"] = serde_json::json!(snapshot.smart_dns_configured);
    payload["smartDns"]["running"] = serde_json::json!(false);
    payload["smartDns"]["state"] = serde_json::json!(if snapshot.smart_dns_configured {
        "configured-unverified"
    } else {
        "off"
    });
    payload
}

pub(super) fn v1_state(state: &State, csrf_token: &str) -> serde_json::Value {
    let selected = state.selector.selected.clone();
    let candidates = state
        .candidates
        .values()
        .map(|candidate| {
            serde_json::json!({
                "id": candidate.id,
                "label": candidate.id,
                "eligible": candidate.eligible,
                "healthy": candidate.eligible,
                "latencyMs": serde_json::Value::Null
            })
        })
        .collect::<Vec<_>>();
    let actions = v1_capability_actions(state);
    let connection = if state.active.is_some() { "vpn" } else { "off" };
    let status_key = if state.active.is_some() {
        "ready"
    } else if state.pending_switch.is_some() {
        "degraded"
    } else {
        "off"
    };
    serde_json::json!({
        "schema": "bez.desktop.state.v1",
        "platform": std::env::consts::OS,
        "contractVersion": 1,
        "clientVersion": runtime_release_version(),
        "running": true,
        "connection": connection,
        "transport": serde_json::Value::Null,
        "connectionStatus": if connection == "vpn" { "VPN · системный туннель" } else { "Без подключения" },
        "routing": {"mode": "smart", "default": "direct"},
        "endpoint": {
            "selected": selected,
            "active": state.active.as_ref().map(|lease| lease.candidate.clone()),
            "statusLabel": endpoint_status_label(state),
            "candidates": candidates,
            "strategy": "leastping"
        },
        "capabilities": {
            "actions": actions,
            "profiles": [],
            "connections": [],
            "transports": []
        },
        "update": {"state": "idle", "current": runtime_release_version(), "automatic": false},
        "network": {"kind": format!("{:?}", state.network.kind).to_lowercase(), "interface": state.network.interface, "label": ""},
        "hosts": {"targets": [], "groups": []},
        "activeTunnels": [],
        "proxy": {"http": DEFAULT_HTTP_PROXY_PORT, "socks": DEFAULT_SOCKS_PROXY_PORT},
        "proxyManaged": false,
        "proxyDiagnostics": {"status": "unknown", "pac": "unknown", "conflict": false},
        "wsl": {"enabled": false, "status": "unsupported", "canRestore": false, "restartRequired": false},
        "support": {"telemetryEnabled": false, "supportEnabled": false, "consentUntil": serde_json::Value::Null, "lastAction": serde_json::Value::Null},
        "smartDns": {"configured": false, "running": false, "perService": false, "state": "unknown", "lastError": serde_json::Value::Null},
        "menu": v1_menu(state),
        "csrfToken": csrf_token,
        "statusLabel": match status_key { "ready" => "BezVPN: подключено", "degraded" => "BezVPN: проверьте соединение", _ => "BezVPN: выключено" }
    })
}

pub(super) static NATIVE_ACTION_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Another VPN that carries the ordinary traffic of the computer.
pub(super) fn other_vpn(payload: &serde_json::Value) -> Option<String> {
    let network = &payload["network"];
    let route = network["observedRouteInterface"].as_str()?;
    let tunnel = ["utun", "ipsec", "ppp", "tun", "wg"]
        .iter()
        .any(|name| route.starts_with(name));
    let ours = payload["connection"] == "vpn";
    (tunnel && !ours && network["interface"].as_str() != Some(route))
        .then(crate::native_cli::other_vpn_name)
}
/// Expects a state as the running system reported it, before any projection.
pub(super) fn add_main_status(payload: &mut serde_json::Value) {
    if let Some(name) = other_vpn(payload) {
        payload["network"]["otherVpn"] = serde_json::json!(name);
    }
    payload["mainStatus"] = crate::native_cli::main_status(payload);
}

pub(super) fn merge_object(target: &mut serde_json::Value, source: serde_json::Value) {
    match (target.as_object_mut(), source) {
        (Some(target), serde_json::Value::Object(source)) => {
            for (key, value) in source {
                if let Some(previous) = target.get_mut(&key) {
                    merge_object(previous, value);
                } else {
                    target.insert(key, value);
                }
            }
        }
        (_, source) => *target = source,
    }
}

pub(super) async fn desktop_state(
    state: Arc<RwLock<State>>,
    csrf_token: &str,
) -> Result<serde_json::Value, WebResponse> {
    let runtime = state.read().await.clone();
    let mut payload = v1_state(&runtime, csrf_token);
    if native_desktop_available() {
        let snapshot = tokio::task::spawn_blocking(|| {
            let mut snapshot = crate::native_cli::snapshot()?;
            operations::enrich_measurements(&mut snapshot);
            let read = |output: String| serde_json::from_str::<serde_json::Value>(&output).ok();
            let registration = crate::native_cli::browser_registration(&["status".into()]);
            let registration = registration.ok().and_then(read);
            let healing =
                crate::native_cli::execute_guarded(&["heal".into(), "status".into()], || true);
            let healing = healing.ok().and_then(read);
            snapshot["browserRecovery"] = native::browser_recovery_state(
                std::env::consts::OS,
                registration.as_ref(),
                healing.as_ref(),
            );
            if let Ok(update) = crate::runtime_cli::update_status() {
                snapshot["update"] = serde_json::json!({
                    "state": update["state"], "current": update["currentVersion"],
                    "automatic": update["autoUpdateEnabled"], "latest": update["latestVersion"],
                    "label": update["error"].as_str().unwrap_or(""),
                    "error": update["error"],
                });
            }
            Ok::<_, crate::native_cli::Error>(snapshot)
        })
        .await
        .map_err(|_| {
            native_failure(
                "native_state_unavailable",
                "Не удалось прочитать состояние клиента",
            )
        })?
        .map_err(|_| {
            native_failure(
                "native_state_unavailable",
                "Не удалось прочитать состояние клиента",
            )
        })?;
        // Probe state never substitutes for OS readback. The platform supplies
        // connection, profile, selection and live proxy ownership.
        payload["endpoint"]["active"] = serde_json::Value::Null;
        payload["endpoint"]["candidates"] = serde_json::json!([]);
        merge_object(&mut payload, snapshot);
        payload["routing"]["default"] = v1_contract()["profiles"]
            .as_array()
            .and_then(|items| {
                items
                    .iter()
                    .find(|item| item["id"] == payload["routing"]["mode"])
            })
            .and_then(|item| item.get("default"))
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        payload["support"] = support::view(payload["telemetry"]["enabled"] == true);
        if payload["transition"]["active"] == true || payload["transition"]["stage"] == "failed" {
            payload["statusLabel"] = payload["transition"]["statusLabel"].clone();
        }
        let selection_label = match payload["endpoint"]["selected"].as_str() {
            Some("auto" | "auto-leastping") => "Авто: задержка",
            Some("auto-maxspeed") => "Авто: скорость",
            Some("auto-balanced") => "Авто",
            Some("" | "unknown") | None => "Не выбран",
            Some(value) => value,
        }
        .to_owned();
        payload["endpoint"]["selectionLabel"] = serde_json::json!(selection_label);
        let endpoint = payload["endpoint"]["active"]
            .as_str()
            .unwrap_or(&selection_label);
        let display = payload["endpoint"]["candidates"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|row| row["id"].as_str() == Some(endpoint))
            .and_then(|row| row["label"].as_str())
            .unwrap_or(endpoint);
        payload["endpoint"]["statusLabel"] = serde_json::json!(format!("Выход: {display}"));
        add_main_status(&mut payload);
        if payload["transition"]["active"] != true && payload["transition"]["stage"] != "failed" {
            payload["statusLabel"] = payload["mainStatus"]["title"].clone();
            payload["connectionStatus"] = payload["mainStatus"]["detail"].clone();
        }
        payload["mode"] = serde_json::json!(bez_platform::policy::route_mode::observed(
            payload["routing"]["mode"].as_str().unwrap_or(""),
            payload["connection"].as_str().unwrap_or(""),
        )
        .map(bez_platform::policy::route_mode::RouteMode::id));
        native::capabilities(&mut payload, native_supports);
        payload["capabilities"]["unavailable"] =
            serde_json::json!(crate::native_cli::refused_modes());
        payload["autoHeal"] = scheduler::payload();
        payload["detailsUrl"] = serde_json::json!("/#advanced");
        payload["menu"] = native::menu(&v1_contract(), &payload);
    }
    let observed_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    payload["configRevision"] = serde_json::json!(operations::config_revision());
    payload["diagnosticProgress"] = operations::diagnostic_progress();
    payload["trayStatus"] = tray_status::project(
        &payload,
        observed_at,
        &crate::native_cli::traffic_snapshot(),
    );
    payload["clientVersion"] = serde_json::json!(runtime_release_version());
    payload["sourceCommit"] =
        serde_json::json!(option_env!("BEZ_SOURCE_COMMIT").unwrap_or("unknown"));
    payload["runtimeEngine"] = serde_json::json!("rust");
    Ok(payload)
}

pub(super) fn endpoint_status_label(state: &State) -> String {
    state
        .active
        .as_ref()
        .map(|lease| lease.candidate.as_str())
        .or(state.selector.selected.as_deref())
        .map(|candidate| format!("Выход: {candidate}"))
        .unwrap_or_else(|| "Выход пока не выбран".into())
}
