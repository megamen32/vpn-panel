//! Native desktop HTTP owner and the shared dashboard.
//!
//! Typed actions run through the native platform boundary. The HTTP owner keeps
//! session protection, readback, consent and bounded background work independent
//! of whether the Xray engine is currently running.
mod view;
pub(crate) use view::*;
mod state;
use state::*;
mod server;
pub(crate) use server::*;
mod protocol;
pub(crate) use protocol::*;

mod details;
#[cfg(any(target_os = "macos", test))]
mod discovery;
mod following;
mod legacy;
mod native;
mod operations;
mod paths;
mod policy;
mod quick;
mod report;
mod scheduler;
mod shared_policy;
mod sources;
mod support;
mod tailscale;
mod telegram;
mod tray_status;
mod tutorial;

use std::fmt::{self, Write as _};
use std::sync::Arc;

use bez_domain::{Command, State};
#[cfg(test)]
use bez_platform::adapters::macos_live::DesktopSnapshot;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, RwLock};

pub const DEFAULT_WEB_PORT: u16 = 28_110;
pub const DEFAULT_HTTP_PROXY_PORT: u16 = 28_109;
pub const DEFAULT_SOCKS_PROXY_PORT: u16 = 28_108;

fn runtime_release_version() -> String {
    option_env!("BEZ_RELEASE_VERSION")
        .unwrap_or(env!("CARGO_PKG_VERSION"))
        .to_owned()
}

fn v1_contract() -> serde_json::Value {
    let mut contract: serde_json::Value =
        serde_json::from_str(include_str!("web/assets/contract.json"))
            .expect("generated desktop contract must be valid JSON");
    contract["clientVersion"] = serde_json::json!(runtime_release_version());
    contract["sourceCommit"] =
        serde_json::json!(option_env!("BEZ_SOURCE_COMMIT").unwrap_or("unknown"));
    contract["runtimeEngine"] = serde_json::json!("rust");
    contract
}

/// The application icon as an address that needs no second request.
fn icon_address() -> String {
    include_str!("../../../assets/icon/app-small.svg")
        .chars()
        .fold(
            String::from("data:image/svg+xml,"),
            |mut address, letter| {
                if letter.is_ascii_alphanumeric() || "-_.~/:=,;() ".contains(letter) {
                    address.push(letter);
                } else {
                    let mut bytes = [0; 4];
                    for byte in letter.encode_utf8(&mut bytes).bytes() {
                        let _ = write!(address, "%{byte:02X}");
                    }
                }
                address
            },
        )
}

/// The single BezVPN web page. `/advanced` is kept as an alias so old bookmarks
/// and tray builds that still link there open the same page.
fn interactive_page(csrf_token: &str) -> WebResponse {
    let token = serde_json::to_string(csrf_token)
        .expect("string serializes")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");
    WebResponse::new(
        StatusCode::Ok,
        ContentType::Html,
        for_this_device(
            &paths::into_page(&telegram::into_page(&tutorial::into_page(include_str!(
                "web/assets/advanced.html"
            )))),
            cfg!(target_os = "android"),
        )
        .replace("\"__BEZ_CSRF__\"", &token)
        .replace("__BEZ_ICON__", &icon_address()),
    )
}

/// The page is one for all; only a phone does not like to be called a computer.
fn for_this_device(page: &str, phone: bool) -> String {
    let page = page.replace("__BEZ_ANDROID__", if phone { "data-android" } else { "" });
    if !phone {
        return page;
    }
    page.replace(
        "<!-- bez-android-update -->",
        r#"<p class="hint">Скачайте подписанный APK новой версии, затем выберите файл. Android проверит подпись и предложит обновить BezVPN, не удаляя приложение и настройки.</p>
        <div class="smart-actions"><a class="secondary" href="https://github.com/megamen32/vpn-panel/releases">Выпуски BezVPN</a>
        <a class="primary" href="/install-android-update">Установить обновление из APK</a></div>"#,
    )
        .replace("этом компьютере", "этом телефоне")
        .replace("же компьютере", "же телефоне")
        .replace("этот компьютер", "этот телефон")
}

#[test]
fn a_phone_is_called_a_phone() {
    let page = include_str!("web/assets/advanced.html");
    let desktop = for_this_device(page, false);
    assert!(!desktop.contains("href=\"/install-android-update\""));
    assert!(!desktop.contains("id=\"app-updates\" data-android"));
    assert!(desktop.contains("id=\"cli-update-now\""));
    let phone = for_this_device(page, true);
    assert!(phone.contains("На этом телефоне"));
    assert!(phone.contains("id=\"app-updates\" data-android"));
    assert!(phone.contains("href=\"/install-android-update\""));
    assert!(!phone.contains("компьютер"));
}

pub(crate) use operations::recent_history;

pub(crate) fn current_network_context() -> serde_json::Value {
    operations::access_network()
}

fn native_desktop_available() -> bool {
    crate::native_cli::available()
}

fn native_supports(arguments: &[String]) -> bool {
    crate::runtime_cli::supports(arguments) || crate::native_cli::supports(arguments)
}

fn native_failure(code: &str, message: &str) -> WebResponse {
    WebResponse::new(
        StatusCode::ServiceUnavailable,
        ContentType::Json,
        serde_json::json!({"ok":false,"error":message,"code":code}).to_string(),
    )
}

async fn native_command(arguments: Vec<String>) -> Result<String, WebResponse> {
    native_command_guarded(arguments, None).await
}

async fn native_command_guarded(
    arguments: Vec<String>,
    consent_key: Option<String>,
) -> Result<String, WebResponse> {
    if consent_key
        .as_ref()
        .is_some_and(|key| !support::still_active(key))
    {
        return Err(WebResponse::new(StatusCode::Forbidden,ContentType::Json,
            "{\"ok\":false,\"code\":\"support_consent_expired\",\"error\":\"Согласие на помощь истекло или отозвано\"}"));
    }
    if !native_supports(&arguments) {
        return Err(unsupported_action_response());
    }
    tokio::task::spawn_blocking(move || {
        if consent_key.as_ref().is_some_and(|key| !support::still_active(key)) {
            return Err("support_consent_expired".into());
        }
        if crate::runtime_cli::supports(&arguments) {
            if consent_key.is_some() { return Err("support_action_unavailable".into()); }
            crate::runtime_cli::execute(&arguments)
        } else {
            crate::native_cli::execute_guarded(&arguments, || consent_key.as_ref().is_none_or(|key| support::still_active(key)))
        }
    })
    .await
    .map_err(|_| {
        native_failure(
            "native_command_failed",
            "Операция клиента завершилась с ошибкой",
        )
    })?
    .map_err(|error| {
        let message = error.to_string();
        if message == "support_consent_expired" {
            return WebResponse::new(StatusCode::Forbidden,ContentType::Json,
                "{\"ok\":false,\"code\":\"support_consent_expired\",\"error\":\"Согласие на помощь истекло или отозвано\"}");
        }
        for confirmation in ["profile-cache", "hosts-unverified"] {
            if message == format!("confirmation_required:{confirmation}") {
                return WebResponse::new(
                    StatusCode::Conflict,
                    ContentType::Json,
                    serde_json::json!({
                        "ok":false,"code":"confirmation_required","confirmation":confirmation,
                        "error":v1_contract()["confirmations"][confirmation]["message"],
                        "message":v1_contract()["confirmations"][confirmation]["message"],
                    })
                    .to_string(),
                );
            }
        }
        if message == "policy_conflict" {
            return WebResponse::new(StatusCode::Conflict, ContentType::Json,
                "{\"error\":\"Правила изменились; обновите список и повторите изменение\",\"code\":\"policy_conflict\"}");
        }
        native_failure("native_command_failed", &message)
    })
}

fn json_output(output: &str) -> serde_json::Value {
    serde_json::from_str(output).unwrap_or_else(|_| serde_json::json!({"detail":output.trim()}))
}

async fn perform_desktop_action(
    payload: serde_json::Value,
    state: Arc<RwLock<State>>,
    csrf_token: &str,
) -> WebResponse {
    perform_desktop_action_guarded(payload, state, csrf_token, None).await
}

/// A check of the exits changes nothing and has a turn of its own, so the
/// person can switch BezVPN off or choose another exit while it runs.
async fn check_exits(
    payload: serde_json::Value,
    state: Arc<RwLock<State>>,
    csrf_token: &str,
    consent_key: Option<String>,
) -> WebResponse {
    let before = match desktop_state(Arc::clone(&state), csrf_token).await {
        Ok(snapshot) => snapshot,
        Err(response) => return response,
    };
    if let Err(code) = native::validate_action(&payload, &before, &v1_contract()) {
        return action_error_response(code);
    }
    if consent_key
        .as_ref()
        .is_some_and(|key| !support::still_active(key))
    {
        return WebResponse::new(
            StatusCode::Forbidden,
            ContentType::Json,
            "{\"code\":\"support_consent_expired\",\"error\":\"Согласие на помощь отозвано\"}",
        );
    }
    let response = operations::run_diagnostics(
        "/api/diagnostics/run",
        &serde_json::json!({}),
        state,
        csrf_token,
    )
    .await;
    if response.status != StatusCode::Ok {
        return response;
    }
    let mut result = json_output(&response.body);
    result["operation"] =
        json_output(&legacy::diagnostics("/api/diagnostics?network=current").body);
    WebResponse::new(StatusCode::Ok, ContentType::Json, result.to_string())
}

async fn perform_desktop_action_guarded(
    payload: serde_json::Value,
    state: Arc<RwLock<State>>,
    csrf_token: &str,
    consent_key: Option<String>,
) -> WebResponse {
    if payload["action"] == "check" {
        return check_exits(payload, state, csrf_token, consent_key).await;
    }
    let _guard = match NATIVE_ACTION_LOCK.try_lock() {
        Ok(guard) => guard,
        Err(_) => return WebResponse::new(StatusCode::Conflict, ContentType::Json,
            "{\"ok\":false,\"code\":\"operation_busy\",\"error\":\"Другая операция BezVPN ещё выполняется\"}"),
    };
    let before = match desktop_state(Arc::clone(&state), csrf_token).await {
        Ok(snapshot) => snapshot,
        Err(response) => return response,
    };
    if let Err(code) = native::validate_action(&payload, &before, &v1_contract()) {
        return action_error_response(code);
    }
    let mut arguments = match native::arguments(&payload) {
        Ok(arguments) => arguments,
        Err(code) => return action_error_response(code),
    };
    if payload["confirmation"] == "hosts-unverified" {
        arguments.push("--accept-unverified".into());
    }
    let queued_upgrade = payload["action"] == "upgrade";
    if queued_upgrade {
        arguments = vec!["auto-update".into(), "now".into()];
    }
    let configuration_update = payload["action"] == "update";
    if configuration_update {
        operations::update_state("running", None);
    }
    let output = match native_command_guarded(arguments, consent_key).await {
        Ok(output) => {
            if configuration_update {
                operations::update_state("done", None);
            }
            output
        }
        Err(response) => {
            if configuration_update {
                operations::update_state("error", json_output(&response.body)["error"].as_str());
            }
            return response;
        }
    };
    let after = match desktop_state(state, csrf_token).await {
        Ok(snapshot) => snapshot,
        Err(response) => return response,
    };
    let result = json_output(&output);
    if queued_upgrade {
        return WebResponse::new(
            StatusCode::Accepted,
            ContentType::Json,
            serde_json::json!({
                "accepted":true,"operation":"upgrade","message":output.trim(),"state":after
            })
            .to_string(),
        );
    }
    WebResponse::new(StatusCode::Ok, ContentType::Json, serde_json::json!({
        "ok":result["ok"].as_bool().unwrap_or(true), "message":result["message"].as_str().or(result["detail"].as_str()).unwrap_or("Операция выполнена"),
        "result":result, "state":after, "checks":result.get("checks"),
        "operation":if configuration_update{json_output(&operations::read_state_json("update-state.json").body)}else{serde_json::Value::Null},
    }).to_string())
}

async fn legacy_status(
    state: Arc<RwLock<State>>,
    csrf_token: &str,
) -> Result<serde_json::Value, WebResponse> {
    let state = desktop_state(state, csrf_token).await?;
    tokio::task::spawn_blocking(move || legacy::status(state))
        .await
        .map_err(|_| {
            native_failure(
                "state_unavailable",
                "Не удалось прочитать подробное состояние",
            )
        })
}

async fn native_json_read(arguments: &[&str]) -> WebResponse {
    match native_command(arguments.iter().map(|value| (*value).to_owned()).collect()).await {
        Ok(output) => WebResponse::new(
            StatusCode::Ok,
            ContentType::Json,
            json_output(&output).to_string(),
        ),
        Err(response) => response,
    }
}

async fn handle_native_legacy(
    request: &RawHttpRequest,
    state: Arc<RwLock<State>>,
    csrf_token: &str,
) -> Option<WebResponse> {
    let path = request_path(&request.target);
    if !native_desktop_available() {
        return None;
    }
    if !v1_host_allowed(&request.host, request.local_port)
        || !v1_origin_allowed(request.origin.as_deref(), request.local_port)
    {
        return Some(render_error(&WebError::InvalidHost));
    }
    if request.method == HttpMethod::Post
        && request
            .bez_csrf
            .as_deref()
            .or(request.csrf_token.as_deref())
            != Some(csrf_token)
    {
        return Some(WebResponse::new(
            StatusCode::Forbidden,
            ContentType::Json,
            "{\"error\":\"Сессия BezVPN обновилась\",\"code\":\"csrf_mismatch\"}",
        ));
    }
    if request.method == HttpMethod::Get {
        let response = match path {
            "/api/status" => match legacy_status(state, csrf_token).await {
                Ok(snapshot) => {
                    WebResponse::new(StatusCode::Ok, ContentType::Json, snapshot.to_string())
                }
                Err(response) => response,
            },
            "/api/network-services" => native_json_read(&["network-services"]).await,
            "/api/smart-dns-health" => native_json_read(&["smart-dns-health", "get"]).await,
            "/api/cli-update" => native_json_read(&["auto-update", "status"]).await,
            "/api/vpn" => match legacy_status(state, csrf_token).await {
                Ok(value) => {
                    WebResponse::new(StatusCode::Ok, ContentType::Json, value["vpn"].to_string())
                }
                Err(response) => response,
            },
            "/api/xray-policy" => details::xray_policy(),
            "/api/server-policy" => {
                details::server_policy(
                    request
                        .target
                        .split_once('?')
                        .is_some_and(|(_, q)| q.split('&').any(|p| p == "refresh=1")),
                )
                .await
            }
            "/api/hosts-preview" => operations::hosts_preview(),
            "/api/diagnostics" => legacy::diagnostics(&request.target),
            "/api/route-history/trend" => legacy::trend(&request.target),
            "/api/policy" => operations::read_state_json("custom-policy.json"),
            "/api/site-rules" | "/api/site-groups" => policy::read().await,
            "/api/shared-policy" => shared_policy::read().await,
            "/api/following" => following::read().await,
            "/api/sources" => sources::read().await,
            "/api/tailscale-smart" => tailscale::read().await,
            "/api/tutorial" => tutorial::read(),
            "/api/egress" => tailscale::egress().await,
            "/api/auto-heal" => WebResponse::new(
                StatusCode::Ok,
                ContentType::Json,
                scheduler::payload().to_string(),
            ),
            "/api/update" => operations::read_state_json("update-state.json"),
            "/api/report" => match desktop_state(state, csrf_token).await {
                Ok(snapshot) => report::read(snapshot).await,
                Err(response) => response,
            },
            "/api/support-settings" => match desktop_state(state, csrf_token).await {
                Ok(snapshot) => WebResponse::new(
                    StatusCode::Ok,
                    ContentType::Json,
                    serde_json::json!({"support":snapshot["support"]}).to_string(),
                ),
                Err(response) => response,
            },
            "/proxy.pac" => operations::pac(),
            _ => return None,
        };
        return Some(response);
    }
    if request.method != HttpMethod::Post {
        return None;
    }
    let payload: serde_json::Value = match serde_json::from_slice(&request.body) {
        Ok(value) => value,
        Err(_) => return Some(render_error(&WebError::InvalidJson)),
    };
    let action = match path {
        "/api/profile" => Some(
            serde_json::json!({"action":"profile","value":match payload["profile"].as_str() {
                Some("all")=>"full",Some("ru")=>"except-ru",Some(value)=>value,None=>"",
            }}),
        ),
        "/api/connection" => {
            Some(serde_json::json!({"action":"connection","value":payload["mode"]}))
        }
        "/api/off" => Some(serde_json::json!({"action":"off"})),
        "/api/endpoint" => Some(if payload["endpoint"] == "auto" {
            serde_json::json!({"action":match payload["strategy"].as_str(){Some("maxspeed")=>"endpoint-auto-speed",Some("balanced")=>"endpoint-auto-balanced",_=>"endpoint-auto-ping"}})
        } else {
            serde_json::json!({"action":"endpoint","value":payload["endpoint"]})
        }),
        "/api/update" => Some(serde_json::json!({"action":"update"})),
        "/api/hosts" => {
            if payload["target"] == "refresh" {
                Some(serde_json::json!({"action":"hosts-target","value":"sync"}))
            } else {
                Some(serde_json::json!({"action":"hosts-target","value":payload["target"]}))
            }
        }
        "/api/cli-update" => Some(match payload["action"].as_str() {
            Some("enable") => serde_json::json!({"action":"auto-update","value":true}),
            Some("disable") => serde_json::json!({"action":"auto-update","value":false}),
            Some("install") => serde_json::json!({"action":"upgrade"}),
            _ => return Some(native_json_read(&["auto-update", "check"]).await),
        }),
        _ => None,
    };
    if let Some(mut action) = action {
        if let Some(confirmation) = payload.get("confirmation") {
            action["confirmation"] = confirmation.clone();
        }
        return Some(perform_desktop_action(action, state, csrf_token).await);
    }
    if path == "/api/shared-policy" {
        return Some(shared_policy::apply(&payload).await);
    }
    if path == "/api/following" {
        return Some(following::apply(&payload).await);
    }
    if path == "/api/sources" {
        return Some(sources::apply(&payload).await);
    }
    if path == "/api/tutorial" {
        return Some(tutorial::apply(&payload));
    }
    if path == "/api/tailscale-smart" {
        return Some(tailscale::apply(&payload).await);
    }
    if path == "/api/site-diagnosis" {
        let site = payload["address"].as_str().unwrap_or_default();
        return Some(match bez_platform::policy::site_rules::site_host(site) {
            Ok(host) => native_json_read(&["why", host.as_str(), "--json"]).await,
            Err(_) => action_error_response("invalid_hostname"),
        });
    }
    if path == "/api/connection-compare" {
        if !payload.as_object().is_some_and(|object| object.is_empty()) {
            return Some(action_error_response("invalid_value"));
        }
        return Some(details::connection_compare().await);
    }
    if matches!(
        path,
        "/api/quick-setup" | "/api/diagnostics/run" | "/api/auto-heal/run"
    ) {
        return Some(operations::run_diagnostics(path, &payload, state, csrf_token).await);
    }
    if matches!(path, "/api/site-rule" | "/api/site-groups" | "/api/policy") {
        let response = policy::apply(path, &payload).await;
        if path == "/api/policy" && response.status == StatusCode::Ok {
            let mut result = json_output(&response.body);
            match legacy_status(state, csrf_token).await {
                Ok(value) => result["status"] = value,
                Err(response) => return Some(response),
            }
            return Some(WebResponse::new(
                StatusCode::Ok,
                ContentType::Json,
                result.to_string(),
            ));
        }
        return Some(response);
    }
    if path == "/api/auto-heal" {
        return Some(scheduler::configure(&payload));
    }
    if path == "/api/support-settings" && payload.get("supportEnabled").is_some() {
        return Some(support::configure(&payload).await);
    }
    let arguments = match path {
        "/api/support-settings" => {
            let object = match payload.as_object() {
                Some(value) => value,
                None => return Some(render_error(&WebError::InvalidJson)),
            };
            if object.len() != 1 || !payload["telemetryEnabled"].is_boolean() {
                return Some(unsupported_action_response());
            }
            vec![
                "telemetry".to_owned(),
                if payload["telemetryEnabled"] == true {
                    "on"
                } else {
                    "off"
                }
                .to_owned(),
            ]
        }
        "/api/smart-dns-health" => {
            vec!["smart-dns-health".into(), "set".into(), payload.to_string()]
        }
        "/api/network-services" => {
            if payload["action"] == "authorize" {
                if payload.as_object().is_none_or(|object| object.len() != 1) {
                    return Some(action_error_response("invalid_value"));
                }
                vec!["setup-privileges".into()]
            } else {
                vec!["network-services".into(), payload.to_string()]
            }
        }
        "/api/proxy-mode" => vec![
            "proxy-mode".into(),
            payload["mode"].as_str().unwrap_or("").into(),
        ],
        // Only where the system asks for the confirmation in its own window.
        "/api/vpn" if payload["setup"] == true => {
            if !crate::native_cli::vpn_offer().setup_here {
                return Some(action_error_response("invalid_value"));
            }
            vec!["vpn".into(), "setup".into()]
        }
        "/api/vpn" if payload["killSwitch"].is_boolean() => {
            let value = if payload["killSwitch"] == true {
                "on"
            } else {
                "off"
            };
            vec!["vpn".into(), "kill-switch".into(), value.into()]
        }
        "/api/vpn" => {
            if !payload["enabled"].is_boolean() {
                return Some(action_error_response("invalid_value"));
            }
            if payload["enabled"] == true {
                let backend = payload["backend"].as_str().unwrap_or("auto");
                if !matches!(backend, "auto" | "xray" | "sing-box") {
                    return Some(action_error_response("invalid_value"));
                }
                vec!["vpn".into(), "on".into(), backend.into()]
            } else {
                vec!["vpn".into(), "off".into()]
            }
        }
        "/api/exit-country" => vec![
            "exit-country".into(),
            payload["profile"].as_str().unwrap_or("").into(),
            payload["main"].as_str().unwrap_or("").into(),
            payload["ai"].to_string(),
        ],
        _ => return None,
    };
    let _guard = match NATIVE_ACTION_LOCK.try_lock() {
        Ok(guard) => guard,
        Err(_) => return Some(WebResponse::new(
            StatusCode::Conflict,
            ContentType::Json,
            "{\"error\":\"Другая операция BezVPN ещё выполняется\",\"code\":\"operation_busy\"}",
        )),
    };
    let output = match native_command(arguments).await {
        Ok(output) => output,
        Err(response) => return Some(response),
    };
    if path == "/api/network-services" && payload["action"] == "authorize" {
        return Some(native_json_read(&["network-services"]).await);
    }
    if matches!(path, "/api/network-services" | "/api/smart-dns-health") {
        return Some(WebResponse::new(
            StatusCode::Ok,
            ContentType::Json,
            json_output(&output).to_string(),
        ));
    }
    if path == "/api/support-settings" {
        support::settings_changed();
    }
    let snapshot = match desktop_state(state, csrf_token).await {
        Ok(snapshot) => snapshot,
        Err(response) => return Some(response),
    };
    let status = legacy::status(snapshot.clone());
    if path == "/api/exit-country" {
        return Some(WebResponse::new(
            StatusCode::Ok,
            ContentType::Json,
            status["exitCountry"].to_string(),
        ));
    }
    Some(WebResponse::new(
        StatusCode::Ok,
        ContentType::Json,
        serde_json::json!({
            "ok":true,"message":output.trim(),"support":snapshot["support"],"state":snapshot,"status":status,
        })
        .to_string(),
    ))
}

async fn handle_v1_request(
    request: RawHttpRequest,
    state: Arc<RwLock<State>>,
    commands: mpsc::Sender<Command>,
    csrf_token: &str,
) -> WebResponse {
    if request.method == HttpMethod::Unsupported {
        return render_error(&WebError::MethodNotAllowed);
    }
    if !v1_host_allowed(&request.host, request.local_port) {
        return render_error(&WebError::InvalidHost);
    }
    if !v1_origin_allowed(request.origin.as_deref(), request.local_port) {
        return WebResponse::new(
            StatusCode::Forbidden,
            ContentType::Json,
            "{\"error\":\"Недопустимый Origin\",\"code\":\"invalid_origin\"}",
        );
    }
    if request.method == HttpMethod::Post && request.bez_csrf.as_deref() != Some(csrf_token) {
        return WebResponse::new(
            StatusCode::Forbidden,
            ContentType::Json,
            "{\"error\":\"Сессия BezVPN обновилась\",\"code\":\"csrf_mismatch\"}",
        );
    }
    let path = request_path(&request.target);
    match (request.method, path) {
        (HttpMethod::Get, "/api/v1/contract") => {
            WebResponse::new(StatusCode::Ok, ContentType::Json, v1_contract().to_string())
        }
        (HttpMethod::Get, "/api/v1/state") => match desktop_state(Arc::clone(&state), csrf_token)
            .await
        {
            Ok(payload) => WebResponse::new(StatusCode::Ok, ContentType::Json, payload.to_string()),
            Err(response) => response,
        },
        (HttpMethod::Get, "/api/v1/session") => WebResponse::new(
            StatusCode::Ok,
            ContentType::Json,
            serde_json::json!({"csrfToken": csrf_token}).to_string(),
        ),
        (HttpMethod::Post, "/api/v1/actions") => {
            let payload: serde_json::Value = match serde_json::from_slice(&request.body) {
                Ok(value) => value,
                Err(_) => return render_error(&WebError::InvalidJson),
            };
            if native_desktop_available() {
                return perform_desktop_action(payload, state, csrf_token).await;
            }
            let snapshot = state.read().await;
            let candidate = match validate_v1_action(&payload, &snapshot) {
                Ok(candidate) => candidate,
                Err(code) => return action_error_response(code),
            };
            if !snapshot
                .candidates
                .get(&candidate)
                .map(|candidate| candidate.eligible)
                .unwrap_or(false)
            {
                return render_error(&WebError::InvalidInput("endpoint is not eligible"));
            }
            drop(snapshot);
            match commands.send(Command::ManualSwitch { candidate }).await {
                Ok(()) => WebResponse::new(
                    StatusCode::Accepted,
                    ContentType::Json,
                    "{\"accepted\":true,\"operation\":\"endpoint\"}",
                ),
                Err(_) => WebResponse::new(
                    StatusCode::ServiceUnavailable,
                    ContentType::Json,
                    "{\"error\":\"command channel unavailable\"}",
                ),
            }
        }
        _ => render_error(&WebError::MethodNotAllowed),
    }
}

fn validate_v1_action(payload: &serde_json::Value, state: &State) -> Result<String, &'static str> {
    let object = payload.as_object().ok_or("invalid_action")?;
    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "action" | "value" | "enabled" | "transport" | "confirmation"
        )
    }) {
        return Err("invalid_action");
    }
    let action = object
        .get("action")
        .and_then(serde_json::Value::as_str)
        .ok_or("unknown_action")?;
    let known = [
        "profile",
        "connection",
        "endpoint",
        "endpoint-auto-ping",
        "endpoint-auto-speed",
        "endpoint-auto-balanced",
        "update",
        "upgrade",
        "auto-update",
        "check",
        "route-check",
        "hosts-target",
        "wsl-integration",
        "hosts-group",
        "stop-active-tunnel",
        "stop-all-bez-tunnels",
        "off",
    ];
    if !known.contains(&action) {
        return Err("unknown_action");
    }
    if !v1_capability_actions(state).contains(&action) {
        return Err("unsupported_action");
    }
    if state.observe_only {
        return Err("unsupported_action");
    }
    if object
        .keys()
        .any(|key| matches!(key.as_str(), "enabled" | "transport" | "confirmation"))
    {
        return Err("invalid_action");
    }
    let candidate = object
        .get("value")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or("invalid_value")?;
    Ok(candidate.to_owned())
}

fn action_error_response(code: &str) -> WebResponse {
    if code == "unsupported_action" {
        return unsupported_action_response();
    }
    let message = match code {
        "unknown_action" => "Действие неизвестно",
        "invalid_value" => "Значение действия некорректно",
        _ => "Некорректное действие",
    };
    WebResponse::new(
        StatusCode::BadRequest,
        ContentType::Json,
        format!("{{\"error\":\"{}\",\"code\":\"{}\"}}", message, code),
    )
}

fn unsupported_action_response() -> WebResponse {
    WebResponse::new(
        StatusCode::BadRequest,
        ContentType::Json,
        "{\"error\":\"Действие не поддерживается\",\"code\":\"unsupported_action\"}",
    )
}

async fn handle_http_request(
    request: RawHttpRequest,
    state: Arc<RwLock<State>>,
    commands: mpsc::Sender<Command>,
    csrf_token: &str,
) -> WebResponse {
    if request.method == HttpMethod::Unsupported {
        return render_error(&WebError::MethodNotAllowed);
    }
    if is_v1_path(&request.target) {
        return handle_v1_request(request, state, commands, csrf_token).await;
    }
    if request.method == HttpMethod::Get
        && matches!(request_path(&request.target), "/" | "/advanced")
    {
        if !v1_host_allowed(&request.host, request.local_port)
            || !v1_origin_allowed(request.origin.as_deref(), request.local_port)
        {
            return render_error(&WebError::InvalidHost);
        }
        return interactive_page(csrf_token);
    }
    if let Some(response) = handle_native_legacy(&request, Arc::clone(&state), csrf_token).await {
        return response;
    }
    let web_request = WebRequest {
        method: request.method,
        host: request.host,
        target: request.target,
        csrf_token: request.csrf_token,
    };
    let routed = match route_request(&web_request, csrf_token) {
        Ok(routed) => routed,
        Err(error) => return render_error(&error),
    };
    match routed {
        RoutedRequest::Get {
            route: GetRoute::Status,
            ..
        } => {
            let snapshot = state.read().await.clone();
            match serde_json::to_string(&snapshot) {
                Ok(body) => WebResponse::new(StatusCode::Ok, ContentType::Json, body),
                Err(_) => WebResponse::new(
                    StatusCode::ServiceUnavailable,
                    ContentType::Json,
                    "{\"error\":\"state unavailable\"}",
                ),
            }
        }
        RoutedRequest::Post { route, .. } => match parse_action(route, &request.body) {
            Ok(command) => match commands.send(command).await {
                Ok(()) => WebResponse::new(
                    StatusCode::Accepted,
                    ContentType::Json,
                    "{\"accepted\":true}",
                ),
                Err(_) => WebResponse::new(
                    StatusCode::ServiceUnavailable,
                    ContentType::Json,
                    "{\"error\":\"command channel unavailable\"}",
                ),
            },
            Err(error) => render_error(&error),
        },
        RoutedRequest::Get { route, .. } => {
            let view = DashboardViewModel {
                version: env!("CARGO_PKG_VERSION").into(),
                connection: "runtime".into(),
                profile: "shared".into(),
                endpoint: "unknown".into(),
                endpoints: Vec::new(),
                notice: None,
            };
            let pac = PacViewModel {
                direct_domains: Vec::new(),
                proxy_domains: Vec::new(),
                blocked_domains: Vec::new(),
                http_port: DEFAULT_HTTP_PROXY_PORT,
                socks_port: DEFAULT_SOCKS_PROXY_PORT,
            };
            render_get(route, &view, None, &pac)
        }
    }
}

fn parse_action(route: PostRoute, body: &[u8]) -> Result<Command, WebError> {
    if route != PostRoute::Endpoint {
        return Err(WebError::UnsupportedAction);
    }
    let value: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| WebError::InvalidJson)?;
    let candidate = value
        .get("endpoint")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or(WebError::InvalidInput("endpoint is required"))?;
    Ok(Command::ManualSwitch {
        candidate: candidate.to_owned(),
    })
}

#[cfg(test)]
mod tests;
