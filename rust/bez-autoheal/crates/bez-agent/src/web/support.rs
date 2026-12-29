//! Consent-scoped support and minimized telemetry. No remote shell input is accepted.
use super::{native_failure, operations, ContentType, StatusCode, WebResponse};
use bez_domain::State;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

#[derive(Clone)]
struct Session {
    key: String,
    deadline: Instant,
    expires: u64,
    until: String,
    receipt: Option<Value>,
    seen: BTreeSet<String>,
}
#[derive(Default)]
struct Support {
    session: Option<Session>,
    last_action: Option<Value>,
    worker: bool,
    last_report: Option<Value>,
}
fn state() -> &'static Mutex<Support> {
    static STATE: OnceLock<Mutex<Support>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(Support::default()))
}
fn wake() -> &'static tokio::sync::Notify {
    static WAKE: OnceLock<tokio::sync::Notify> = OnceLock::new();
    WAKE.get_or_init(tokio::sync::Notify::new)
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn active(session: &Session) -> bool {
    Instant::now() < session.deadline && now() < session.expires
}
pub(super) fn view(telemetry: bool) -> Value {
    let support = state()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let session = support.session.as_ref().filter(|session| active(session));
    json!({"telemetryEnabled":telemetry,"telemetryAsked":telemetry_asked(),"supportAvailable":support.worker,
        "supportEnabled":session.is_some(),"consentUntil":session.map(|session|session.until.as_str()),
        "lastAction":support.last_action,"lastReport":support.last_report})
}
/// The choice is written down as soon as the person makes it, either way. An
/// unreadable folder counts as asked, so nobody sees the question every time.
fn telemetry_asked() -> bool {
    crate::native_cli::state_dir().map_or(true, |root| root.join("telemetry").exists())
}
fn valid_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
fn installation() -> crate::native_cli::Result<String> {
    static INSTALLATION: Mutex<()> = Mutex::new(());
    let _guard = INSTALLATION
        .lock()
        .map_err(|_| "installation identity lock failed")?;
    let path = crate::native_cli::state_dir()?.join("auto-installation");
    if let Ok(value) = operations::read_json(&path) {
        if let Some(value) = value.as_str().filter(|value| valid_uuid(value)) {
            return Ok(value.to_ascii_lowercase());
        }
    }
    let raw = crate::native_cli::secure_token()?;
    let id = format!(
        "{}-{}-4{}-8{}-{}",
        &raw[..8],
        &raw[8..12],
        &raw[13..16],
        &raw[17..20],
        &raw[20..32]
    );
    operations::write_json(&path, &json!(id))?;
    Ok(id)
}
fn post(path: &str, payload: &Value) -> crate::native_cli::Result<Value> {
    if !matches!(
        path,
        "/api/user/bez-support/poll"
            | "/api/user/bez-support/revoke"
            | "/api/user/bez-device-status"
            | "/api/user/bez-endpoint-health"
            | "/api/user/bez-network-hints"
    ) {
        return Err("unsupported support path".into());
    }
    let config = crate::native_cli::client_configuration()?;
    let auth = serde_json::to_string(&format!("Authorization: Bearer {}", config.config_token))?;
    let data = serde_json::to_string(&payload.to_string())?;
    let input = format!("header = {auth}\ndata = {data}\n");
    let url = format!("{}{path}", config.base_url.trim_end_matches('/'));
    let result = crate::native_cli::run(
        Path::new("/usr/bin/curl"),
        &[
            "-q",
            "--proto",
            "=https",
            "--config",
            "-",
            "--silent",
            "--show-error",
            "--fail",
            "--connect-timeout",
            "3",
            "--max-time",
            "6",
            "--max-filesize",
            "16384",
            "--request",
            "POST",
            "--header",
            "Content-Type: application/json",
            "--write-out",
            "\n%{http_code}",
            &url,
        ],
        Some(input.as_bytes()),
        8,
    )?;
    if result.status != 0 || result.stdout.len() > 16390 {
        return Err("support request failed".into());
    }
    let (body, status) = result
        .stdout
        .rsplit_once('\n')
        .ok_or("invalid support response")?;
    if !matches!(status.trim(), "200" | "202") {
        return Err("support request was not accepted".into());
    }
    Ok(serde_json::from_str(if body.trim().is_empty() {
        "{}"
    } else {
        body
    })?)
}
pub(super) async fn configure(payload: &Value) -> WebResponse {
    if !payload
        .as_object()
        .is_some_and(|object| object.len() == 1 && payload["supportEnabled"].is_boolean())
    {
        return super::action_error_response("invalid_value");
    }
    let enabled = payload["supportEnabled"] == true;
    if enabled {
        if crate::native_cli::client_configuration().is_err() {
            return native_failure(
                "support_unavailable",
                "Поддержка недоступна: конфигурация клиента не прочитана",
            );
        }
        let key = match crate::native_cli::secure_token() {
            Ok(key) => key,
            Err(_) => {
                return native_failure("support_unavailable", "Не удалось создать сессию помощи")
            }
        };
        let mut support = state()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !support.worker {
            return native_failure("support_unavailable", "Служба помощи ещё не запущена");
        }
        if support
            .session
            .as_ref()
            .is_none_or(|session| !active(session))
        {
            let expires = now() + 3600;
            support.session = Some(Session {
                key,
                deadline: Instant::now() + Duration::from_secs(3600),
                expires,
                until: operations::format_utc(expires),
                receipt: None,
                seen: BTreeSet::new(),
            });
            support.last_action = None;
        }
    } else {
        let old = {
            let mut support = state()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            support.session.take()
        };
        if let Some(old) = old {
            // Local revocation is immediate. The server lease is best-effort cleanup.
            tokio::task::spawn_blocking(move || {
                if let Ok(installation) = installation() {
                    let _ = post(
                        "/api/user/bez-support/revoke",
                        &json!({"deviceKey":old.key,"installation":installation}),
                    );
                }
            });
        }
    }
    wake().notify_one();
    let telemetry = crate::native_cli::execute(&["telemetry".into(), "status".into()])
        .is_ok_and(|value| value.trim() == "on");
    WebResponse::new(StatusCode::Ok,ContentType::Json,json!({"ok":true,"support":view(telemetry),
        "message":if enabled{"Удалённая помощь разрешена на час"}else{"Удалённая помощь выключена"}}).to_string())
}
pub(super) fn settings_changed() {
    wake().notify_one();
}

fn measurement_batches(receipt: &Value) -> std::collections::BTreeMap<String, Vec<Value>> {
    let mut groups = std::collections::BTreeMap::<String, Vec<Value>>::new();
    for row in receipt["checks"].as_array().into_iter().flatten() {
        // The panel keeps two report kinds; a balanced run measures speed too.
        let Some(strategy) = row["strategy"].as_str().and_then(|value| match value {
            "leastping" | "maxspeed" => Some(value),
            "balanced" => Some("maxspeed"),
            _ => None,
        }) else {
            continue;
        };
        let valid = |value: &str| valid_tag(value) && value.as_bytes()[0].is_ascii_alphanumeric();
        let (Some(group), Some(endpoint), Some(reachable)) = (
            row["group"].as_str().filter(|v| valid(v)),
            // The panel measures its own servers. What other VPNs a person uses
            // is not its business.
            row["endpoint"]
                .as_str()
                .filter(|v| valid(v) && !bez_import::is_imported(v)),
            row["reachable"].as_bool(),
        ) else {
            continue;
        };
        groups.entry(strategy.into()).or_default().push(
            json!({"group":group,"endpoint":endpoint,"reachable":reachable,
            "latencyMs":row["latencyMs"].as_u64().filter(|v|*v<=30000),
            "speedMbps":row["speedMbps"].as_f64().filter(|v|v.is_finite()&&*v>0.0&&*v<=100000.0)}),
        );
    }
    groups
}
/// Trades what this device learned about kinds of networks for what the others
/// did. Without the consent it sends nothing and still receives.
pub(super) fn exchange_network_hints() {
    tokio::task::spawn_blocking(|| {
        let Ok(root) = crate::native_cli::state_dir() else {
            return;
        };
        crate::network_hints::exchange(
            &root,
            now() * 1000,
            || {
                crate::native_cli::execute(&["telemetry".into(), "status".into()])
                    .is_ok_and(|value| value.trim() == "on")
            },
            |body| post("/api/user/bez-network-hints", body).map_err(|error| error.to_string()),
            operations::write_json,
        );
    });
}
pub(super) fn report_measurements(receipt: &Value) {
    let batches = measurement_batches(receipt);
    if batches.is_empty() {
        return;
    }
    tokio::task::spawn_blocking(move || {
        static LAST_REPORT_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = match installation() {
            Ok(value) => value,
            Err(_) => return,
        };
        for (strategy, rows) in batches {
            for rows in rows.chunks(32) {
                let enabled = crate::native_cli::execute(&["telemetry".into(), "status".into()])
                    .is_ok_and(|value| value.trim() == "on");
                if !enabled {
                    return;
                }
                let clock = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64;
                let previous = LAST_REPORT_MS.fetch_max(clock, std::sync::atomic::Ordering::SeqCst);
                let millis = if previous >= clock {
                    LAST_REPORT_MS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1
                } else {
                    clock
                };
                let seconds = operations::format_utc(millis / 1000);
                let checked = format!("{}.{:03}Z", seconds.trim_end_matches('Z'), millis % 1000);
                let result = post(
                    "/api/user/bez-endpoint-health",
                    &json!({"installation":id,"checkedAt":checked,"strategy":strategy,"samples":rows}),
                );
                if let Ok(mut state) = state().lock() {
                    state.last_report = Some(
                        json!({"at":checked,"ok":result.is_ok(),"error":result.err().map(|_|"Не удалось отправить измерения")}),
                    );
                }
            }
        }
    });
}

/// Names the panel accepts, see `deviceStateSchema` in `src/bez-support.ts`.
const PLATFORM: &str = if cfg!(target_os = "macos") {
    "macos"
} else if cfg!(target_os = "android") {
    "android"
} else if cfg!(windows) {
    "windows"
} else {
    "linux"
};
const ARCH: &str = if cfg!(target_arch = "aarch64") {
    "arm64"
} else {
    "x64"
};
/// The latest failure as a fixed code, never with a site or an address.
fn last_error(snapshot: &Value) -> Option<Value> {
    let incident = &snapshot["connectionCheck"]["lastIncident"];
    let code = incident["code"].as_str().filter(|value| {
        [
            "no-internet",
            "no-exit",
            "chosen-exit",
            "path",
            "engine",
            "mode-failed",
        ]
        .contains(value)
    })?;
    let at = incident["atUnixMs"].as_u64()? / 1000;
    Some(
        json!({"code":code,"mode":known_connection(incident["mode"].as_str()),
        "at":operations::format_utc(at)}),
    )
}
fn known_connection(value: Option<&str>) -> &str {
    value
        .filter(|value| {
            [
                "off",
                "local",
                "global",
                "vpn",
                "smart-dns",
                "http",
                "socks",
            ]
            .contains(value)
        })
        .unwrap_or("unknown")
}
pub(super) fn device_state(snapshot: &Value) -> Value {
    let state = reported_state(snapshot);
    match last_error(snapshot) {
        Some(error) => {
            let mut state = state;
            state["lastError"] = error;
            state
        }
        None => state,
    }
}
fn reported_state(snapshot: &Value) -> Value {
    let profile = snapshot["routing"]["mode"].as_str().unwrap_or("unknown");
    let connection = known_connection(snapshot["connection"].as_str());
    let strategy = snapshot["endpoint"]["strategy"]
        .as_str()
        .unwrap_or("manual");
    let active = snapshot["endpoint"]["active"]
        .as_str()
        .filter(|value| valid_tag(value));
    json!({"platform":PLATFORM,"arch":ARCH,"version":super::runtime_release_version(),"running":snapshot["running"]==true,
        "profile":if ["smart","full","except-ru","custom","all","ru"].contains(&profile){profile}else{"unknown"},
        "connection":connection,
        "strategy":if ["leastping","maxspeed","balanced","manual"].contains(&strategy){strategy}else{"unknown"},
        "activeRoutes":active.map(|endpoint|vec![json!({"group":"main","endpoint":endpoint})]).unwrap_or_default(),
        "diagnostics":{"status":snapshot["autoHeal"]["state"]["status"].as_str().filter(|value|
            ["healthy","degraded","unavailable","error","disabled","stopped","manual"].contains(value)).unwrap_or("unknown"),
            "lastCheck":snapshot["autoHeal"]["lastCheck"]}})
}
fn valid_tag(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}
pub(super) fn timestamp(value: &str) -> Option<u64> {
    expires_at(value)
}
fn expires_at(value: &str) -> Option<u64> {
    let value = value
        .strip_suffix('Z')
        .or_else(|| value.strip_suffix("+00:00"))?;
    let core = value
        .split_once('.')
        .map(|(core, fraction)| {
            (!fraction.is_empty()
                && fraction.len() <= 9
                && fraction.bytes().all(|b| b.is_ascii_digit()))
            .then_some(core)
        })
        .unwrap_or(Some(value))?;
    if !core.is_ascii()
        || core.len() != 19
        || &core[4..5] != "-"
        || &core[7..8] != "-"
        || &core[10..11] != "T"
        || &core[13..14] != ":"
        || &core[16..17] != ":"
    {
        return None;
    }
    let number = |a, b| {
        let v = &core[a..b];
        v.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| v.parse::<i64>().ok())
            .flatten()
    };
    let year = number(0, 4)?;
    let month = number(5, 7)?;
    let day = number(8, 10)?;
    let hour = number(11, 13)?;
    let minute = number(14, 16)?;
    let second = number(17, 19)?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if !(1970..=9999).contains(&year)
        || !(1..=days).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let year = year - i64::from(month <= 2);
    let era = year / 400;
    let yoe = year - era * 400;
    let m = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    u64::try_from(days * 86400 + hour * 3600 + minute * 60 + second).ok()
}
fn claim(
    session: &mut Session,
    key: &str,
    offer: &Value,
    platform: &str,
) -> Option<(String, String, Value)> {
    if session.key != key || !active(session) {
        return None;
    }
    let object = offer.as_object()?;
    if object.len() != 3 {
        return None;
    }
    let id = offer["id"]
        .as_str()
        .filter(|id| valid_uuid(id))?
        .to_ascii_lowercase();
    let action = offer["action"].as_str()?;
    let actions: Value = serde_json::from_str(include_str!("assets/support.json")).ok()?;
    let payload = actions[action][platform].as_object()?.clone();
    let expiry = expires_at(offer["expiresAt"].as_str()?)?;
    let current = now();
    if expiry <= current
        || expiry > current + 121
        || session.seen.contains(&id)
        || session.seen.len() >= 128
    {
        return None;
    }
    session.seen.insert(id.clone());
    Some((id, action.to_owned(), Value::Object(payload)))
}
fn admit(key: &str, offer: &Value) -> Option<(String, String, Value)> {
    let mut support = state().lock().ok()?;
    let session = support.session.as_mut()?;
    let result = claim(session, key, offer, PLATFORM)?;
    support.last_action =
        Some(json!({"action":result.1,"status":"running","at":operations::utc_stamp()}));
    Some(result)
}
async fn accept(key: &str, offer: &Value, runtime: Arc<RwLock<State>>, csrf_token: &str) {
    let (id, action, payload) = match admit(key, offer) {
        Some(value) => value,
        None => return,
    };
    // Revocation is rechecked at native dispatch after snapshot and runtime lock.
    if !still_active(key) {
        return;
    }
    let response = if payload["action"] == "quick-setup" {
        operations::quick_setup(runtime, csrf_token, Some(key.to_owned()), false).await
    } else {
        super::perform_desktop_action_guarded(payload, runtime, csrf_token, Some(key.to_owned()))
            .await
    };
    let body: Value = serde_json::from_str(&response.body).unwrap_or(Value::Null);
    let result = if response.status == StatusCode::Accepted {
        "accepted"
    } else if body["code"] == "support_consent_expired" {
        "declined"
    } else if response.status == StatusCode::Ok
        && body["ok"] != false
        && body["outcome"] != "degraded"
    {
        "applied"
    } else {
        "failed"
    };
    if let Ok(mut support) = state().lock() {
        if support
            .session
            .as_ref()
            .is_none_or(|session| session.key == key)
        {
            support.last_action =
                Some(json!({"action":action,"status":result,"at":operations::utc_stamp()}));
        }
        if let Some(session) = support
            .session
            .as_mut()
            .filter(|session| session.key == key)
        {
            session.receipt = Some(json!({"id":id,"result":result}));
        }
    }
}
pub(super) fn still_active(key: &str) -> bool {
    state().lock().ok().is_some_and(|support| {
        support
            .session
            .as_ref()
            .is_some_and(|session| session.key == key && active(session))
    })
}
async fn tick(send_status: bool, runtime: Arc<RwLock<State>>, csrf_token: &str) {
    let session = state().lock().ok().and_then(|support| {
        support
            .session
            .as_ref()
            .filter(|session| active(session))
            .cloned()
    });
    let telemetry = crate::native_cli::execute(&["telemetry".into(), "status".into()])
        .is_ok_and(|value| value.trim() == "on");
    if session.is_none() && !(telemetry && send_status) {
        return;
    }
    let snapshot = match super::desktop_state(Arc::clone(&runtime), csrf_token).await {
        Ok(value) => value,
        Err(_) => return,
    };
    let state_snapshot = device_state(&snapshot);
    if telemetry && send_status {
        let value = state_snapshot.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let enabled = crate::native_cli::execute(&["telemetry".into(), "status".into()])
                .is_ok_and(|value| value.trim() == "on");
            if enabled {
                post(
                    "/api/user/bez-device-status",
                    &json!({"installation":installation()?,"state":value}),
                )?;
            }
            Ok::<(), crate::native_cli::Error>(())
        })
        .await;
    }
    if let Some(session) = session {
        if !still_active(&session.key) {
            return;
        }
        let key = session.key.clone();
        let receipt = session.receipt.clone();
        let response=tokio::task::spawn_blocking(move||{
            if !still_active(&session.key){return Err("support_consent_expired".into());}
            let mut body=json!({"deviceKey":session.key,"installation":installation()?,"consentUntil":session.until,"state":state_snapshot});
            if let Some(receipt)=session.receipt{body["receipt"]=receipt;}
            post("/api/user/bez-support/poll",&body)
        }).await;
        if !still_active(&key) {
            return;
        }
        if let Ok(Ok(response)) = response {
            if let Ok(mut support) = state().lock() {
                if let Some(session) = support
                    .session
                    .as_mut()
                    .filter(|session| session.key == key)
                {
                    if session.receipt == receipt {
                        session.receipt = None;
                    }
                }
            }
            accept(&key, &response["request"], runtime, csrf_token).await;
        }
    }
}
struct WorkerLease;
impl Drop for WorkerLease {
    fn drop(&mut self) {
        if let Ok(mut support) = state().lock() {
            support.worker = false;
            support.session = None;
        }
    }
}
pub(super) async fn run(runtime: Arc<RwLock<State>>, csrf_token: String) {
    if !super::native_desktop_available() {
        return;
    }
    if let Ok(mut support) = state().lock() {
        support.worker = true;
    }
    let _lease = WorkerLease;
    let mut next_status = Instant::now();
    loop {
        let due = Instant::now() >= next_status;
        if due {
            next_status = Instant::now() + Duration::from_secs(120);
        }
        tick(due, Arc::clone(&runtime), &csrf_token).await;
        tokio::select! {_ = tokio::time::sleep(Duration::from_secs(15))=>{},_ = wake().notified()=>{}}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn support_offers_require_exact_finite_typed_input() {
        assert_eq!(expires_at("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(expires_at("2000-02-29T00:00:00.123Z"), Some(951782400));
        assert_eq!(expires_at("2025-02-29T00:00:00Z"), None);
        assert_eq!(expires_at("2025-02-20T-1:00:00Z"), None);
        assert_eq!(expires_at("ééééééééééZ"), None);
        assert!(valid_uuid("01234567-89ab-cdef-0123-456789abcdef"));
        assert!(!valid_uuid("01234567;id"));
        assert!(!valid_tag("candidate;rm"));
    }
    #[test]
    fn offers_are_finite_single_use_and_bound_to_unexpired_consent() {
        let key = "a".repeat(64);
        let mut session = Session {
            key: key.clone(),
            deadline: Instant::now() + Duration::from_secs(60),
            expires: now() + 60,
            until: operations::format_utc(now() + 60),
            receipt: None,
            seen: BTreeSet::new(),
        };
        let offer = json!({"id":"01234567-89ab-cdef-0123-456789abcdef","action":"profile-smart",
            "expiresAt":operations::format_utc(now()+30)});
        let mut unknown = offer.clone();
        unknown["action"] = json!("arbitrary-command");
        assert!(claim(&mut session, &key, &unknown, "macos").is_none());
        let mut injected = offer.clone();
        injected["command"] = json!("id");
        assert!(claim(&mut session, &key, &injected, "macos").is_none());
        assert!(claim(&mut session, &"b".repeat(64), &offer, "macos").is_none());
        let mut expired = offer.clone();
        expired["expiresAt"] = json!(operations::format_utc(now() - 1));
        assert!(claim(&mut session, &key, &expired, "macos").is_none());
        let (_, action, payload) =
            claim(&mut session, &key, &offer, "macos").expect("valid typed offer");
        assert_eq!(action, "profile-smart");
        assert_eq!(payload, json!({"action":"profile","value":"smart"}));
        assert!(
            claim(&mut session, &key, &offer, "macos").is_none(),
            "replay rejected"
        );
        let mut proxy = offer.clone();
        proxy["id"] = json!("21234567-89ab-cdef-0123-456789abcdef");
        proxy["action"] = json!("connection-http");
        let (_, _, payload) = claim(&mut session, &key, &proxy, "windows").expect("windows offer");
        assert_eq!(payload, json!({"action":"connection","value":"global"}));
        let mut next = offer.clone();
        next["id"] = json!("11234567-89ab-cdef-0123-456789abcdef");
        session.expires = now() - 1;
        assert!(
            claim(&mut session, &key, &next, "macos").is_none(),
            "wall-clock expiry rejected"
        );
        session.expires = now() + 60;
        session.deadline = Instant::now() - Duration::from_secs(1);
        assert!(
            claim(&mut session, &key, &next, "macos").is_none(),
            "monotonic expiry rejected"
        );
    }
    #[test]
    fn measurement_reports_keep_only_consented_statistical_fields() {
        let receipt = json!({"checks":[
            {"strategy":"maxspeed","group":"bez-ai-us","endpoint":"us-relay","reachable":true,"latencyMs":42,"speedMbps":12.5,"configToken":"must-not-leak","url":"https://private.example"},
            {"strategy":"leastping","group":"bez-de","endpoint":"de-relay","reachable":false,"latencyMs":90000,"speedMbps":-1},
            {"strategy":"shell","group":"bez-de","endpoint":"de-relay","reachable":true},
            {"strategy":"leastping","group":"bez-de","endpoint":"import-0123456789abcdef","reachable":true,"latencyMs":42},
            {"strategy":"maxspeed","group":"invalid;command","endpoint":"de-relay","reachable":true}
        ]});
        let batches = measurement_batches(&receipt);
        assert_eq!(batches.len(), 2);
        assert_eq!(batches["maxspeed"].len(), 1);
        assert_eq!(batches["maxspeed"][0].as_object().unwrap().len(), 5);
        assert_eq!(batches["leastping"][0]["latencyMs"], Value::Null);
        let wire = serde_json::to_string(&batches).unwrap();
        assert!(!wire.contains("must-not-leak"));
        assert!(!wire.contains("private.example"));
        // Servers of other VPNs stay between the person and those VPNs.
        assert!(!wire.contains("import-"));
    }

    // Protects: the panel sees the real system and the latest failure, and
    // nothing else from the failure record can leave the computer.
    #[test]
    fn device_reports_name_the_real_system_and_the_latest_failure() {
        let snapshot = json!({"connection":"global","running":true,"connectionCheck":{
            "message":"example.com не открывается",
            "lastIncident":{"code":"no-exit","mode":"vpn","atUnixMs":1_000_u64,"site":"example.com"}}});
        let state = device_state(&snapshot);
        assert_eq!(state["platform"], std::env::consts::OS);
        assert!(["arm64", "x64"].contains(&state["arch"].as_str().unwrap()));
        assert_eq!(
            state["lastError"],
            json!({"code":"no-exit","mode":"vpn","at":"1970-01-01T00:00:01Z"})
        );
        assert!(!state.to_string().contains("example.com"));
        for incident in [json!(null), json!({"code":"example.com","atUnixMs":1})] {
            let state = device_state(&json!({"connectionCheck":{"lastIncident":incident}}));
            assert!(state.get("lastError").is_none());
        }
    }

    #[tokio::test]
    async fn revoked_consent_cannot_dispatch_a_native_command() {
        let response = super::super::native_command_guarded(
            vec!["check".into(), "--json".into()],
            Some("revoked".into()),
        )
        .await
        .unwrap_err();
        assert_eq!(response.status, StatusCode::Forbidden);
        let value: Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(value["code"], "support_consent_expired");
    }
    #[test]
    fn support_never_persists_consent_or_exposes_keys() {
        let value = view(false);
        assert!(value.get("deviceKey").is_none());
        assert_eq!(value["supportEnabled"], false);
        assert_eq!(value["consentUntil"], Value::Null);
    }
}
