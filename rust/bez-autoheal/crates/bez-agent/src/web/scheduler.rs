//! The desktop's bounded diagnostic scheduler. Selection is owned by a scoped adapter.
use super::{operations, ContentType, StatusCode, WebResponse};
use bez_domain::State;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

fn runtime() -> &'static Mutex<Value> {
    static STATE: OnceLock<Mutex<Value>> = OnceLock::new();
    STATE.get_or_init(||Mutex::new(json!({"status":"idle","running":false,"schedulerRunning":false,"lastCheck":null,"error":null})))
}
fn update(mutator: impl FnOnce(&mut Value)) {
    if let Ok(mut state) = runtime().lock() {
        mutator(&mut state);
    }
}
fn settings() -> Value {
    let mut defaults = json!({"enabled":true,"intervalSeconds":300,"speedLimitMiBPerHour":0});
    if let Ok(root) = crate::native_cli::state_dir() {
        if let Ok(saved) = operations::read_json(&root.join("auto-heal.json")) {
            if let Some(enabled) = saved["backgroundEnabled"].as_bool() {
                defaults["enabled"] = json!(enabled);
            }
            if let Some(interval) = saved["intervalSeconds"]
                .as_u64()
                .filter(|v| (10..=3600).contains(v))
            {
                defaults["intervalSeconds"] = json!(interval);
            }
            if let Some(limit) = saved["speedLimitMiBPerHour"]
                .as_u64()
                .filter(|v| *v <= 9_007_199_254_740_991)
            {
                defaults["speedLimitMiBPerHour"] = json!(limit);
            }
        }
    }
    defaults
}
pub(super) fn payload() -> Value {
    let settings = settings();
    let state = runtime()
        .lock()
        .map(|state| state.clone())
        .unwrap_or_else(|_| json!({"status":"unknown"}));
    let saved_budget = crate::native_cli::state_dir()
        .ok()
        .and_then(|root| operations::read_json(&root.join("auto-speed-budget.json")).ok())
        .unwrap_or_else(|| json!([]));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();
    let used = saved_budget
        .as_array()
        .into_iter()
        .flatten()
        .filter(|value| {
            value
                .as_f64()
                .is_some_and(|at| at <= now && now - at < 3600.0)
        })
        .count();
    let next = state["speedBudget"]["nextSlotAtUnixMs"]
        .as_f64()
        .filter(|value| value.is_finite() && *value > 0.0)
        .map(|value| operations::format_utc((value / 1000.0) as u64));
    let budget = json!({"accountedMiB":used,"nextSlotAt":next});
    json!({"settings":settings,"state":state,"enabled":settings["enabled"],
        "running":state["running"],"schedulerRunning":state["schedulerRunning"],
        "intervalSeconds":settings["intervalSeconds"],"speedLimitMiBPerHour":settings["speedLimitMiBPerHour"],
        "lastCheck":state["lastCheck"],"error":state["error"],"mode":"native-autoheal","speedBudget":budget})
}
pub(super) fn record(mut receipt: Value) {
    if !receipt.is_object() {
        return;
    }
    if let Some(checks) = receipt["checks"]
        .as_array()
        .filter(|checks| !checks.is_empty())
    {
        let millis = receipt["finishedAtUnixMs"].as_u64().unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64
        });
        let stamp = operations::format_utc(millis / 1000);
        let checks = checks
            .iter()
            .map(|value| {
                let mut row = value.clone();
                row["checkedAt"] = json!(operations::format_utc(
                    row["checkedAtUnixMs"].as_u64().unwrap_or(millis) / 1000
                ));
                if row["speedMbps"].is_number() {
                    row["speedCheckedAt"] = row["checkedAt"].clone();
                }
                row
            })
            .collect::<Vec<_>>();
        let source = if checks.iter().any(|row| row["strategy"] == "maxspeed") {
            "maxspeed"
        } else {
            "leastping"
        };
        let run = json!({"id":format!("rust-auto-{millis}"),"source":source,"startedAt":stamp,"finishedAt":stamp,"finishedAtUnixMs":millis,
            "network":receipt["network"],"configRevision":receipt["configRevision"],"results":checks,"autoResult":receipt,
            "error":if matches!(receipt["status"].as_str(),Some("superseded"|"error")){receipt["detail"].clone()}else{Value::Null}});
        if let Err(error) = operations::append_history_run(run) {
            receipt["historyError"] = json!(error);
        }
    }
    super::support::report_measurements(&receipt);
    receipt["running"] = json!(false);
    receipt["healing"] = json!(false);
    receipt["lastCheck"] = json!(operations::utc_stamp());
    update(|value| {
        receipt["schedulerRunning"] = value["schedulerRunning"].clone();
        *value = receipt.clone();
    });
    if let Ok(root) = crate::native_cli::state_dir() {
        let _ = operations::write_json(&root.join("auto-heal-state.json"), &receipt);
    }
}

pub(super) fn configure(payload: &Value) -> WebResponse {
    let object = match payload.as_object() {
        Some(value) if !value.is_empty() => value,
        _ => return super::action_error_response("invalid_value"),
    };
    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "enabled" | "intervalSeconds" | "speedLimitMiBPerHour"
        )
    }) {
        return super::action_error_response("invalid_value");
    }
    let mut next = settings();
    for (key, value) in object {
        match key.as_str() {
            "enabled" if value.is_boolean() => {}
            "intervalSeconds" if value.as_u64().is_some_and(|v| (10..=3600).contains(&v)) => {}
            "speedLimitMiBPerHour"
                if value.as_u64().is_some_and(|v| v <= 9_007_199_254_740_991) => {}
            _ => return super::action_error_response("invalid_value"),
        }
        next[key] = value.clone();
    }
    let root = match crate::native_cli::state_dir() {
        Ok(root) => root,
        Err(error) => return super::native_failure("settings_unavailable", &error.to_string()),
    };
    let saved = json!({"backgroundEnabled":next["enabled"],"intervalSeconds":next["intervalSeconds"],
        "speedLimitMiBPerHour":next["speedLimitMiBPerHour"]});
    match operations::write_json(&root.join("auto-heal.json"),&saved){
        Ok(())=>WebResponse::new(StatusCode::Ok,ContentType::Json,json!({"ok":true,"autoHeal":self::payload(),"message":"Настройки фоновых проверок сохранены"}).to_string()),
        Err(error)=>super::native_failure("settings_write_failed",&error),
    }
}
fn stop_latched() -> bool {
    std::env::var_os("HOME").is_some_and(|home| {
        std::path::PathBuf::from(home)
            .join("Library/Application Support/BezCanary/STOP.json")
            .symlink_metadata()
            .is_ok()
    })
}
pub(super) async fn run(state: Arc<RwLock<State>>, csrf_token: String) {
    if !super::native_desktop_available() {
        return;
    }
    update(|value| value["schedulerRunning"] = json!(true));
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_attempt: Option<Instant> = None;
    // Startup never selects a mode, restarts an engine or changes DNS/proxy.
    loop {
        ticker.tick().await;
        // Egress admission expires independently of the optional quality scheduler.
        if !stop_latched() {
            let admission = tokio::task::spawn_blocking(crate::native_cli::egress_guard_tick).await;
            update(|value| {
                value["egressGuard"] = match admission {
                    Ok(Ok(receipt)) => receipt,
                    Ok(Err(error)) => json!({"state":"unknown","error":error.to_string()}),
                    Err(error) => json!({"state":"unknown","error":error.to_string()}),
                }
            });
        }
        let settings = settings();
        if settings["enabled"] != true || stop_latched() {
            update(|value| {
                value["status"] = json!(if stop_latched() { "paused" } else { "off" });
                value["running"] = json!(false);
            });
            continue;
        }
        let interval = Duration::from_secs(settings["intervalSeconds"].as_u64().unwrap_or(300));
        if last_attempt.is_some_and(|last| last.elapsed() < interval) {
            continue;
        }
        let root = match crate::native_cli::state_dir() {
            Ok(root) => root,
            Err(_) => continue,
        };
        if !root.join("config.json").is_file() {
            continue;
        }
        let running = bez_platform::adapters::macos_live::DesktopSnapshot::read(&root)
            .ok()
            .is_some_and(|value| value.socks_listening);
        if !running {
            update(|value| value["status"] = json!("off"));
            continue;
        }
        last_attempt = Some(Instant::now());
        update(|value| {
            value["running"] = json!(true);
            value["healing"] = json!(true);
            value["status"] = json!("checking");
            value["error"] = Value::Null;
        });
        let response = operations::run_diagnostics(
            "/internal/auto-heal",
            &json!({}),
            Arc::clone(&state),
            &csrf_token,
        )
        .await;
        let result = serde_json::from_str::<Value>(&response.body).unwrap_or(Value::Null);
        let receipt = if response.status == StatusCode::Ok {
            let round = result["run"].clone();
            match tokio::task::spawn_blocking(move || crate::native_cli::autoheal_step(&round))
                .await
            {
                Ok(Ok(receipt)) => receipt,
                Ok(Err(error)) => {
                    json!({"status":"error","error":error.to_string(),"managedBy":"rust"})
                }
                Err(_) => {
                    json!({"status":"error","error":"Фоновая проверка не завершена","managedBy":"rust"})
                }
            }
        } else {
            json!({"status":"error","error":result["error"],"managedBy":"rust"})
        };
        record(receipt);
    }
}
