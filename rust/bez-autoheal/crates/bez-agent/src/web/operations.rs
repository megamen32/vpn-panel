//! Native desktop observations and diagnostic runs. No connection is changed by a GET.
use super::{desktop_state, native_failure, ContentType, StatusCode, WebResponse};
use bez_domain::State;
use bez_platform::ui::dashboard::{
    endpoint_measurements, DiagnosticsMeasurementView, DiagnosticsMeasurementsRequest,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

#[path = "access_network.rs"]
mod access;
#[path = "history_store.rs"]
mod history_store;

const FILE_LIMIT: u64 = 8 * 1024 * 1024;
static DIAGNOSTIC_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn root() -> Result<PathBuf, String> {
    crate::native_cli::state_dir().map_err(|error| error.to_string())
}
fn read_json_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let metadata = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > FILE_LIMIT {
        return Err("invalid or oversized state file".into());
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|error| error.to_string())?
        .take(FILE_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 > FILE_LIMIT {
        return Err("state file is oversized".into());
    }
    Ok(bytes)
}
pub(super) fn read_json(path: &Path) -> Result<Value, String> {
    serde_json::from_slice(&read_json_bytes(path)?).map_err(|_| "invalid state JSON".into())
}
pub(super) fn write_json(path: &Path, value: &Value) -> Result<(), String> {
    if fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return Err("state file cannot be a symlink".into());
    }
    let parent = path.parent().ok_or("missing state directory")?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_nanos();
    let temporary = parent.join(format!(".bez-diagnostics-{}-{nonce}", std::process::id()));
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| -> Result<(), String> {
        let mut file = options.open(&temporary).map_err(|e| e.to_string())?;
        let bytes = serde_json::to_vec(value).map_err(|e| e.to_string())?;
        file.write_all(&bytes)
            .and_then(|_| file.write_all(b"\n"))
            .and_then(|_| file.sync_all())
            .map_err(|e| e.to_string())?;
        fs::rename(&temporary, path).map_err(|e| e.to_string())?;
        File::open(parent)
            .and_then(|f| f.sync_all())
            .map_err(|e| e.to_string())?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}
fn reply(value: Value) -> WebResponse {
    WebResponse::new(StatusCode::Ok, ContentType::Json, value.to_string())
}
pub(super) fn update_state(state: &str, detail: Option<&str>) {
    if let Ok(root) = root() {
        let stamp = utc_stamp();
        let value = json!({"state":state,"detail":detail,
        "startedAt":if state=="running"{Some(stamp.as_str())}else{None},"finishedAt":if state!="running"{Some(stamp.as_str())}else{None}});
        let _ = write_json(&root.join("update-state.json"), &value);
    }
}
pub(super) fn read_state_json(name: &str) -> WebResponse {
    let path = match root() {
        Ok(root) => root.join(name),
        Err(error) => return native_failure("state_unavailable", &error),
    };
    if !path.exists() {
        return reply(match name {
            "custom-policy.json" => json!({"block":[],"direct":[],"proxy":[]}),
            "auto-heal.json" => json!({"enabled":false,"status":"off","managedBy":"rust"}),
            "update-state.json" => json!({"state":"idle"}),
            _ => json!({"available":false,"items":[]}),
        });
    }
    match read_json(&path) {
        Ok(value) => reply(value),
        Err(error) => native_failure("state_unavailable", &error),
    }
}
pub(super) fn recent_history() -> Result<Value, String> {
    history_store::recent(&root()?)
}
pub(super) fn diagnostic_history(requested: &str, network_key: &str) -> Result<Value, String> {
    history_store::diagnostics(&root()?, requested, network_key)
}
pub(super) fn history_since(from: u64) -> Result<Value, String> {
    history_store::since(&root()?, from)
}
pub(super) fn append_history_run(run: Value) -> Result<(), String> {
    append_history_at(&root()?, run)
}
fn append_history_at(root: &Path, run: Value) -> Result<(), String> {
    history_store::append(root, run)
}

fn rollup_history_run(days: &mut Value, run: &Value) -> Result<(), String> {
    let Some(day) = run["finishedAt"]
        .as_str()
        .and_then(|date| date.get(..10))
        .map(str::to_owned)
    else {
        return Ok(());
    };
    let key = run["network"]["key"]
        .as_str()
        .unwrap_or("unknown")
        .to_owned();
    if !days[&day].is_object() {
        days[&day] = json!({"runs":0,"failedRuns":0,"routes":{},"networks":{}});
    }
    let failed =
        !run["error"].is_null() || run["contextChanged"] == true || run["networkChanged"] == true;
    let summary = &mut days[&day];
    summary["runs"] = json!(summary["runs"]
        .as_u64()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or("history counter overflow")?);
    summary["failedRuns"] = json!(summary["failedRuns"]
        .as_u64()
        .unwrap_or(0)
        .checked_add(u64::from(failed))
        .ok_or("history counter overflow")?);
    if !summary["networks"].is_object() {
        summary["networks"] = json!({});
    }
    if !summary["networks"][&key].is_object() {
        summary["networks"][&key] =
            json!({"runs":0,"failedRuns":0,"routes":{},"network":run["network"]});
    }
    let scoped = &mut summary["networks"][&key];
    scoped["runs"] = json!(scoped["runs"]
        .as_u64()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or("history counter overflow")?);
    scoped["failedRuns"] = json!(scoped["failedRuns"]
        .as_u64()
        .unwrap_or(0)
        .checked_add(u64::from(failed))
        .ok_or("history counter overflow")?);
    if failed {
        return Ok(());
    }
    for sample in run["results"].as_array().into_iter().flatten() {
        let Some(tag) = sample["endpoint"].as_str() else {
            continue;
        };
        let group = sample["group"].as_str().unwrap_or("other");
        if !scoped["routes"][group].is_object() {
            scoped["routes"][group] = json!({});
        }
        if !scoped["routes"][group][tag].is_object() {
            scoped["routes"][group][tag] =
                json!({"samples":0,"succeeded":0,"latencyMs":[0.0,0],"speedMbps":[0.0,0]});
        }
        let row = &mut scoped["routes"][group][tag];
        row["samples"] = json!(row["samples"]
            .as_u64()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or("history counter overflow")?);
        let ok = sample["reachable"].as_bool().or(sample["ok"].as_bool()) == Some(true);
        row["succeeded"] = json!(row["succeeded"]
            .as_u64()
            .unwrap_or(0)
            .checked_add(u64::from(ok))
            .ok_or("history counter overflow")?);
        if ok {
            for metric in ["latencyMs", "speedMbps"] {
                if let Some(value) = sample[metric]
                    .as_f64()
                    .filter(|v| v.is_finite() && *v >= 0.0)
                {
                    let total = row[metric][0].as_f64().unwrap_or(0.0) + value;
                    if !total.is_finite() {
                        return Err("history metric overflow".into());
                    }
                    row[metric] = json!([
                        total,
                        row[metric][1]
                            .as_u64()
                            .unwrap_or(0)
                            .checked_add(1)
                            .ok_or("history counter overflow")?
                    ]);
                }
            }
        }
    }
    Ok(())
}

pub(super) fn diagnostics_running() -> bool {
    DIAGNOSTIC_LOCK.try_lock().is_err()
}
fn sc_field(value: &str, key: &str) -> String {
    value
        .lines()
        .find_map(|line| {
            let (name, value) = line.trim().split_once(':')?;
            (name.trim() == key).then(|| value.trim().to_owned())
        })
        .unwrap_or_default()
}
fn run(program: &str, args: &[&str], input: Option<&str>) -> String {
    crate::native_cli::run(Path::new(program), args, input.map(str::as_bytes), 2)
        .ok()
        .filter(|result| result.status == 0)
        .map(|result| result.stdout)
        .unwrap_or_default()
}
pub(super) fn access_network() -> Value {
    #[cfg(windows)]
    return crate::native_cli::windows_network_context();
    if !cfg!(target_os = "macos") {
        return json!({"key":"unknown","kind":"unknown","label":"Сеть не определена","evidence":"unknown","path":"unknown"});
    }
    access::observe()
}
pub(super) fn config_revision() -> Option<String> {
    root()
        .ok()
        .and_then(|root| fs::read(root.join("config.json")).ok())
        .map(|bytes| bez_platform::runtime_update::hash_bytes(&bytes))
}
#[derive(serde::Deserialize)]
struct StatusHistory {
    runs: Vec<Value>,
    #[serde(rename = "historyImport")]
    history_import: Option<Value>,
}
#[cfg(test)]
fn status_history_runs(path: &Path) -> Result<Vec<Value>, String> {
    status_history_data(path).map(|history| history.runs)
}
fn status_history_data(path: &Path) -> Result<StatusHistory, String> {
    let bytes = if path.file_name().and_then(|name| name.to_str())
        == Some("endpoint-diagnostics-history.json")
    {
        match history_store::recent_bytes(path.parent().ok_or("missing history directory")?)? {
            Some(bytes) => bytes,
            None => {
                return Ok(StatusHistory {
                    runs: Vec::new(),
                    history_import: None,
                })
            }
        }
    } else {
        read_json_bytes(path)?
    };
    // The archive can occupy nearly all of the bounded history file. Let serde
    // validate and skip it without allocating a Value tree on every UI poll.
    // Avoid untagged/flatten: both would buffer fields that status never uses.
    let runs = if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'[') {
        serde_json::from_slice::<Vec<Value>>(&bytes).map(|runs| StatusHistory {
            runs,
            history_import: None,
        })
    } else {
        serde_json::from_slice::<StatusHistory>(&bytes)
    };
    runs.map_err(|_| "invalid diagnostic history".into())
}

fn status_history_measurements(
    mut runs: Vec<Value>,
    revision: &str,
    network_key: &str,
) -> Result<BTreeMap<String, DiagnosticsMeasurementView>, String> {
    runs.retain(|run| {
        run["configRevision"] == revision
            && run["contextChanged"] != true
            && run["networkChanged"] != true
    });
    let request: DiagnosticsMeasurementsRequest =
        serde_json::from_value(json!({"runs": runs})).map_err(|_| "invalid status history")?;
    Ok(endpoint_measurements(&request, Some(network_key)))
}

pub(super) fn enrich_measurements(payload: &mut Value) {
    let network = super::current_network_context();
    if let Some(object) = payload["network"].as_object_mut() {
        if let Some(identity) = network.as_object() {
            object.extend(identity.clone());
        }
    } else {
        payload["network"] = network;
    }
    let current_key = payload["network"]["key"]
        .as_str()
        .unwrap_or("unknown")
        .to_owned();
    let history = match root()
        .and_then(|root| status_history_data(&root.join("endpoint-diagnostics-history.json")))
    {
        Ok(value) => value,
        Err(error) => {
            payload["historyError"] = json!(error);
            return;
        }
    };
    if let Some(receipt) = history.history_import {
        payload["historyImport"] = receipt;
    }
    let Some(revision) = config_revision() else {
        return;
    };
    let values = match status_history_measurements(history.runs, &revision, &current_key) {
        Ok(value) => value,
        Err(error) => {
            payload["historyError"] = json!(error);
            return;
        }
    };
    if let Some(candidates) = payload["endpoint"]["candidates"].as_array_mut() {
        for candidate in candidates {
            let measurement = candidate["id"].as_str().and_then(|id| values.get(id));
            if let Some(measurement) = measurement {
                if let (Some(row), Ok(Value::Object(fields))) =
                    (candidate.as_object_mut(), serde_json::to_value(measurement))
                {
                    row.extend(fields);
                }
            }
        }
    }
}
pub(super) fn hosts_preview() -> WebResponse {
    let root = match root() {
        Ok(root) => root,
        Err(error) => return native_failure("state_unavailable", &error),
    };
    let mut metadata: Value =
        serde_json::from_str(include_str!("assets/hosts.json")).expect("generated hosts metadata");
    let infrastructure = match bez_platform::adapters::infrastructure::load_infrastructure() {
        Ok(config) => config,
        Err(error) => return native_failure("configuration_unavailable", &error.to_string()),
    };
    metadata["targets"] = json!(infrastructure
        .vps_registry
        .iter()
        .filter_map(|entry| {
            let id = match entry.id.as_str() {
                "vpn2" => "vpn2",
                "vusa" => "vusa",
                "finland" => "fin",
                _ => return None,
            };
            Some(json!({"id":id,"label":entry.metadata.label,"ip":entry.metadata.public_ip}))
        })
        .collect::<Vec<_>>());

    let begin = metadata["begin"].as_str().unwrap_or("");
    let end = metadata["end"].as_str().unwrap_or("");
    let (text, source, fetched, warning) = match fs::metadata("/etc/hosts").and_then(|meta| {
        if meta.len() > 524_288 {
            return Err(std::io::Error::other("hosts file too large"));
        }
        fs::read_to_string("/etc/hosts")
    }) {
        Ok(text) => {
            let fetched = utc_stamp();
            let _ = write_json(
                &root.join("hosts-cache.json"),
                &json!({"fullText":text,"fetchedAt":fetched}),
            );
            (text, "live", json!(fetched), Value::Null)
        }
        Err(error) => match read_json(&root.join("hosts-cache.json")) {
            Ok(value) => match value["fullText"].as_str() {
                Some(text) => (
                    text.to_owned(),
                    "cache",
                    value["fetchedAt"].clone(),
                    json!(format!("Не удалось перечитать /etc/hosts: {error}")),
                ),
                None => return native_failure("hosts_unavailable", "Кэш hosts повреждён"),
            },
            Err(_) => return native_failure("hosts_unavailable", &error.to_string()),
        },
    };
    fn records(text: &str, begin: &str, end: &str) -> Vec<Value> {
        let mut inside = false;
        let mut edge: Option<String> = None;
        let mut rows = Vec::new();
        for line in text.lines().map(str::trim) {
            if line == begin {
                inside = true;
                edge = None;
                continue;
            }
            if line == end {
                inside = false;
                edge = None;
                continue;
            }
            if let Some(value) = line.strip_prefix("# OpenAI/Claude via ") {
                edge = value.split_whitespace().next().map(str::to_owned);
                continue;
            }
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(ip) = parts
                .next()
                .and_then(|v| v.parse::<std::net::IpAddr>().ok())
            else {
                continue;
            };
            for host in parts.take_while(|v| !v.starts_with('#')) {
                rows.push(json!({"ip":ip.to_string(),"domain":host,"edge":edge,"managed":inside,"active":inside}));
            }
        }
        rows
    }
    let mut plans = serde_json::Map::new();
    let mut result = json!({"fullText":text,"source":source,"fetchedAt":fetched,"warning":warning,
        "syncEnabled":!root.join("hosts-disabled").exists(),"records":records(&text,begin,end)});
    let mut inside = false;
    let mut current = Vec::new();
    for line in text.lines() {
        if line == begin {
            inside = true;
        }
        if inside {
            current.push(line);
        }
        if line == end {
            inside = false;
        }
    }
    result["current"] = json!(current.join("\n"));
    for target in metadata["targets"].as_array().into_iter().flatten() {
        let (Some(id), Some(ip)) = (target["id"].as_str(), target["ip"].as_str()) else {
            continue;
        };
        let mut lines = vec![
            begin.to_owned(),
            format!("# OpenAI/Claude via {id} Xray SNI edge"),
        ];
        for host in metadata["domains"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            lines.push(format!("{ip}\t{host}"));
        }
        lines.push(end.into());
        let plan = lines.join("\n");
        plans.insert(id.into(), json!(records(&plan, begin, end)));
        result[id] = json!(plan);
    }
    result["plans"] = Value::Object(plans);
    reply(result)
}

pub(super) fn pac() -> WebResponse {
    let root = match root() {
        Ok(root) => root,
        Err(error) => return native_failure("state_unavailable", &error),
    };
    let snapshot = match bez_platform::adapters::macos_live::DesktopSnapshot::read(&root) {
        Ok(value) => value,
        Err(error) => return native_failure("state_unavailable", &error.to_string()),
    };
    // Xray owns policy decisions. PAC directs public destinations to the local
    // HTTP/SOCKS listener so geo/domain policy remains exactly the same.
    let script=format!(
        "function FindProxyForURL(url,host){{host=host.toLowerCase();if(isPlainHostName(host)||host==='localhost'||shExpMatch(host,'127.*')||shExpMatch(host,'10.*')||shExpMatch(host,'192.168.*'))return 'DIRECT';return 'PROXY 127.0.0.1:{}; SOCKS5 127.0.0.1:{}';}}\n",
        snapshot.http_port,snapshot.socks_port);
    WebResponse::new(StatusCode::Ok, ContentType::Pac, script)
}

pub(super) fn utc_stamp() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format_utc(seconds)
}
pub(super) fn format_utc(seconds: u64) -> String {
    let z = (seconds / 86400) as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    let time = seconds % 86400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        time / 3600,
        time / 60 % 60,
        time % 60
    )
}

pub(super) async fn recover(
    round: Value,
    consent_key: Option<String>,
) -> Result<Value, WebResponse> {
    let result = tokio::task::spawn_blocking(move || {
        if let Some(key) = consent_key {
            crate::native_cli::autoheal_step_manual_guarded(&round, || {
                super::support::still_active(&key)
            })
        } else {
            crate::native_cli::autoheal_step_manual(&round)
        }
    })
    .await;
    match result {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(native_failure("autoheal_failed", &error.to_string())),
        Err(_) => Err(native_failure(
            "autoheal_failed",
            "Проверка маршрутов не завершена",
        )),
    }
}
pub(super) async fn quick_setup(
    state: Arc<RwLock<State>>,
    csrf_token: &str,
    consent_key: Option<String>,
) -> WebResponse {
    super::quick::run(state, csrf_token, consent_key).await
}
pub(super) async fn run_diagnostics(
    path: &str,
    payload: &Value,
    state: Arc<RwLock<State>>,
    csrf_token: &str,
) -> WebResponse {
    if path == "/api/quick-setup" {
        return quick_setup(state, csrf_token, None).await;
    }
    let response = diagnostic_round(path, payload, Arc::clone(&state), csrf_token).await;
    if path != "/api/auto-heal/run" || response.status != StatusCode::Ok {
        return response;
    }
    let mut result: Value = match serde_json::from_str(&response.body) {
        Ok(value) => value,
        Err(_) => return response,
    };
    match recover(result["run"].clone(), None).await {
        Ok(receipt) => {
            super::scheduler::record(receipt.clone());
            result["autoHeal"] = receipt;
            result["state"] = desktop_state(state, csrf_token)
                .await
                .unwrap_or(Value::Null);
            reply(result)
        }
        Err(response) => response,
    }
}

fn merge_precise_speed(row: &mut Value, measurement: &Value, revision: &str, network: &Value) {
    let same_context = measurement["endpoint"] == row["endpoint"]
        && measurement["configRevision"] == revision
        && measurement["network"]["key"] == network["key"]
        && measurement["network"]["path"] == network["path"];
    let reported = measurement["speedProbeStatus"]
        .as_str()
        .or(measurement["status"].as_str())
        .unwrap_or("failed");
    let complete = reported == "measured"
        && measurement["speedProbeBytes"].as_u64() == Some(4 * 1024 * 1024)
        && measurement["speedMbps"]
            .as_f64()
            .is_some_and(|speed| speed.is_finite() && speed > 0.0);
    let status = if !same_context || reported == "superseded" {
        "superseded"
    } else if reported == "measured" && !complete {
        "failed"
    } else {
        reported
    };
    row["speedProbeStatus"] = json!(status);
    row["speedMbps"] = if status == "measured" {
        measurement["speedMbps"].clone()
    } else {
        Value::Null
    };
    row["speedProbeBytes"] = if status == "measured" {
        measurement["speedProbeBytes"].clone()
    } else {
        Value::Null
    };
    row["speedCheckedAt"] = measurement["checkedAtUnixMs"]
        .as_u64()
        .map(|at| json!(format_utc(at / 1000)))
        .unwrap_or(Value::Null);
    row["speedFinishedAtUnixMs"] = measurement["finishedAtUnixMs"].clone();
    row["speedHttpCode"] = measurement["httpCode"].clone();
    row["speedCurlStatus"] = measurement["curlStatus"].clone();
    for field in ["downloadedBytes", "speedFirstByteMs", "speedTotalMs"] {
        row[field] = measurement[field].clone();
    }
    if status == "measured" {
        row["reachable"] = json!(true);
    }
    if status == "superseded" {
        row["contextChanged"] = json!(true);
    }
}

fn diagnostic_runtime() -> &'static std::sync::Mutex<Value> {
    static PROGRESS: std::sync::OnceLock<std::sync::Mutex<Value>> = std::sync::OnceLock::new();
    PROGRESS.get_or_init(|| {
        std::sync::Mutex::new(
            json!({"running":false,"source":null,"phase":null,"done":0,"total":0}),
        )
    })
}
pub(super) fn diagnostic_progress() -> Value {
    diagnostic_runtime()
        .lock()
        .map(|value| value.clone())
        .unwrap_or_else(|_| json!({"running":false}))
}
fn set_diagnostic_progress(value: Value) {
    if let Ok(mut current) = diagnostic_runtime().lock() {
        *current = value;
    }
}
struct DiagnosticProgress;
impl Drop for DiagnosticProgress {
    fn drop(&mut self) {
        if let Ok(mut current) = diagnostic_runtime().lock() {
            current["running"] = json!(false);
            current["phase"] = Value::Null;
        }
    }
}
pub(super) async fn diagnostic_round(
    path: &str,
    payload: &Value,
    state: Arc<RwLock<State>>,
    csrf_token: &str,
) -> WebResponse {
    let _guard = match DIAGNOSTIC_LOCK.try_lock() {
        Ok(guard) => guard,
        Err(_) => {
            return WebResponse::new(
                StatusCode::Conflict,
                ContentType::Json,
                "{\"error\":\"Проверка уже выполняется\",\"code\":\"diagnostics_busy\"}",
            )
        }
    };
    let root = match root() {
        Ok(root) => root,
        Err(error) => return native_failure("state_unavailable", &error),
    };
    let config_revision = match fs::read(root.join("config.json")) {
        Ok(bytes) => bez_platform::runtime_update::hash_bytes(&bytes),
        Err(error) => return native_failure("probes_unavailable", &error.to_string()),
    };
    let executor = match bez_probes::SocksProbeExecutor::from_xray_config(root.join("config.json"))
    {
        Ok(executor) => executor,
        Err(error) => return native_failure("probes_unavailable", &error.to_string()),
    };
    let filter = payload.get("endpoint").and_then(Value::as_str);
    let candidates = executor
        .candidate_ids()
        .into_iter()
        .filter(|candidate| filter.is_none_or(|filter| filter == candidate))
        .take(128)
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        return super::action_error_response("invalid_value");
    }
    let network = match tokio::task::spawn_blocking(super::current_network_context).await {
        Ok(network) => network,
        Err(_) => {
            return native_failure("network_unavailable", "Не удалось определить текущую сеть")
        }
    };
    let started = utc_stamp();
    let total = candidates.len();
    let source = if filter.is_some() {
        "precise"
    } else if path == "/internal/auto-heal" {
        "background"
    } else {
        "manual"
    };
    let _progress = DiagnosticProgress;
    set_diagnostic_progress(
        json!({"running":true,"source":source,"phase":"latency","done":0,"total":total}),
    );
    let mut tasks = tokio::task::JoinSet::new();
    let limit = Arc::new(tokio::sync::Semaphore::new(4));
    for candidate in candidates {
        let executor = executor.clone();
        let limit = Arc::clone(&limit);
        tasks.spawn(async move{
            let _permit=limit.acquire_owned().await.expect("diagnostic semaphore");
            let result=executor.probe_http(&candidate,"https://www.google.com/generate_204",8_000).await;
            match result{
                Ok((status,latency))=>json!({"endpoint":candidate,"id":candidate,"path":"xray","httpCode":status,
                    "reachable":status==204,"ok":status==204,"latencyMs":latency,"checkedAt":utc_stamp(),
                    "classification":if status==204{"expected"}else if status==403{"forbidden"}else{"unexpected_http_response"}}),
                Err(error)=>json!({"endpoint":candidate,"id":candidate,"path":"xray","httpCode":null,
                    "reachable":false,"ok":false,"latencyMs":null,"checkedAt":utc_stamp(),"classification":"no_http_response","error":error.to_string()}),
            }
        });
    }
    let mut results = Vec::new();
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok(value) => {
                results.push(value);
                set_diagnostic_progress(
                    json!({"running":true,"source":source,"phase":"latency","done":results.len(),"total":total}),
                );
            }
            Err(error) => return native_failure("diagnostic_failed", &error.to_string()),
        }
    }
    if let Some(endpoint) = filter {
        set_diagnostic_progress(
            json!({"running":true,"source":source,"phase":"throughput","done":0,"total":1}),
        );
        let endpoint = endpoint.to_owned();
        let measured =
            tokio::task::spawn_blocking(move || crate::native_cli::diagnostic_speed(&endpoint))
                .await;
        let value = match measured {
            Ok(Ok(value)) => value,
            Ok(Err(error)) => {
                json!({"endpoint":filter,"status":"failed","network":network,"configRevision":config_revision,"error":error.to_string()})
            }
            Err(_) => {
                json!({"endpoint":filter,"status":"failed","network":network,"configRevision":config_revision,"error":"Замер скорости не завершён"})
            }
        };
        for row in &mut results {
            merge_precise_speed(row, &value, &config_revision, &network);
            if let Some(error) = value.get("error") {
                row["speedError"] = error.clone();
            }
        }
        set_diagnostic_progress(
            json!({"running":true,"source":source,"phase":"throughput","done":1,"total":1}),
        );
    }
    results.sort_by(|a, b| a["endpoint"].as_str().cmp(&b["endpoint"].as_str()));
    let after = tokio::task::spawn_blocking(super::current_network_context)
        .await
        .unwrap_or_else(|_| json!({"key":"unknown"}));
    let finished = utc_stamp();
    let finished_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let context_changed = fs::read(root.join("config.json"))
        .map(|bytes| bez_platform::runtime_update::hash_bytes(&bytes) != config_revision)
        .unwrap_or(true)
        || results.iter().any(|row| row["contextChanged"] == true);
    let run = json!({"id":format!("rust-{}",SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis()),
        "source":source,
        "startedAt":started,"finishedAt":finished,"finishedAtUnixMs":finished_ms,
        "configRevision":config_revision,"contextChanged":context_changed,"network":network,
        "networkChanged":after["key"]!=network["key"]||after["path"]!=network["path"],
        "results":results,"error":null});
    let save = tokio::task::spawn_blocking(move || {
        append_history_run(run.clone())?;
        Ok::<Value, String>(run)
    })
    .await;
    match save {
        Ok(Ok(run)) => reply(
            json!({"ok":true,"run":run,"checks":run["results"],"state":desktop_state(state,csrf_token).await.ok()}),
        ),
        Ok(Err(error)) => native_failure("diagnostic_storage_failed", &error),
        Err(error) => native_failure("diagnostic_storage_failed", &error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct HistoryFixture(PathBuf);
    impl HistoryFixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "bez-status-history-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&path).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            }
            Self(path)
        }
        fn path(&self) -> PathBuf {
            self.0.join("history.json")
        }
        fn write(&self, bytes: &[u8]) {
            fs::write(self.path(), bytes).unwrap();
        }
    }
    impl Drop for HistoryFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn projected_history(path: &Path) -> BTreeMap<String, DiagnosticsMeasurementView> {
        status_history_measurements(status_history_runs(path).unwrap(), "revision-a", "net-a")
            .unwrap()
    }
    #[test]
    fn status_history_preserves_revision_network_and_measurement_order() {
        let fixture = HistoryFixture::new();
        let runs = json!([
            {"configRevision":"old", "error":{}, "network":false, "results":"invalid stale run"},
            {"configRevision":"revision-a", "contextChanged":true, "results":false},
            {"configRevision":"revision-a", "networkChanged":true, "results":false},
            null,
            {"configRevision":"revision-a", "network":{"key":"net-b"}, "results":[
                {"endpoint":"route-a", "reachable":true, "speedMbps":999,
                 "checkedAt":"2026-12-08T11:00:00Z"}]},
            {"configRevision":"revision-a", "network":{"key":"net-a"}, "results":[
                {"endpoint":"route-a", "reachable":false, "error":"current failure",
                 "latencyMs":40, "checkedAt":"2026-12-08T10:00:00Z"}]},
            {"configRevision":"revision-a", "network":{"key":"net-a"}, "results":[
                {"endpoint":"route-a", "reachable":true, "speedMbps":12,
                 "checkedAt":"2026-12-08T09:00:00Z",
                 "speedCheckedAt":"2026-12-08T10:01:00Z"}]},
            {"configRevision":"revision-a", "network":{"key":"net-a"}, "results":[
                {"endpoint":"route-a", "reachable":true, "speedMbps":24,
                 "checkedAt":"2026-12-08T08:00:00Z",
                 "speedCheckedAt":"2026-12-08T10:02:00Z"}]},
            {"network":{"key":"net-a"}, "results":[{"endpoint":"unversioned","reachable":true}]}
        ]);
        fixture.write(
            &serde_json::to_vec(&json!({"runs":runs,"daily":{"unrelated":{"results":"archive"}}}))
                .unwrap(),
        );
        let actual = projected_history(&fixture.path());
        assert_eq!(actual.len(), 1);
        let measurement = &actual["route-a"];
        assert_eq!(measurement.reachable, Some(false));
        assert_eq!(measurement.error.as_deref(), Some("current failure"));
        assert_eq!(
            measurement.checked_at.as_deref(),
            Some("2026-12-08T10:00:00Z")
        );
        assert_eq!(measurement.latency_ms, Some(40));
        assert_eq!(measurement.speed_mbps, Some(24.0));
        assert_eq!(
            measurement.speed_checked_at.as_deref(),
            Some("2026-12-08T10:02:00Z")
        );
        fixture.write(&serde_json::to_vec(&runs).unwrap());
        assert_eq!(projected_history(&fixture.path()), actual);
        assert!(status_history_measurements(
            status_history_runs(&fixture.path()).unwrap(),
            "revision-a",
            "unknown"
        )
        .unwrap()
        .is_empty());
        fixture.write(
            br#"{"runs":[{"configRevision":"revision-a","results":"invalid current run"}]}"#,
        );
        assert!(status_history_measurements(
            status_history_runs(&fixture.path()).unwrap(),
            "revision-a",
            "net-a"
        )
        .is_err());
    }
    #[test]
    fn status_history_rejects_bad_json_and_unsafe_files() {
        let fixture = HistoryFixture::new();
        for bytes in [
            b"{}".as_slice(),
            b"null",
            b"{\"runs\":null}",
            b"{\"runs\":[]} false",
            b"{\"runs\":[],\"daily\":{\"broken\":[}}",
        ] {
            fixture.write(bytes);
            assert!(status_history_runs(&fixture.path()).is_err());
        }
        fixture.write(&vec![b' '; FILE_LIMIT as usize + 1]);
        assert!(status_history_runs(&fixture.path()).is_err());
        #[cfg(unix)]
        {
            let link = fixture.0.join("link.json");
            std::os::unix::fs::symlink(fixture.path(), &link).unwrap();
            assert!(status_history_runs(&link).is_err());
        }
        assert!(status_history_runs(&fixture.0).is_err());
    }
    #[test]
    fn status_history_ignores_large_unused_archive() {
        let fixture = HistoryFixture::new();
        let run = json!({"configRevision":"revision-a","network":{"key":"net-a"},
            "results":[{"endpoint":"route-a","reachable":true,"latencyMs":12,
            "checkedAt":"2026-12-08T10:00:00Z","speedMbps":30}]});
        let row = r#"{"samples":100,"succeeded":98,"latencyMs":[1040,100],"speedMbps":[2000,20],"unrelated":["archive",true,null]}"#;
        let archive = std::iter::repeat_n(row, 65_000)
            .collect::<Vec<_>>()
            .join(",");
        let bytes = format!("{{\"daily\":{{\"old\":[{archive}]}},\"runs\":[{run}]}}").into_bytes();
        assert!(bytes.len() > 7_000_000 && bytes.len() < FILE_LIMIT as usize);
        fixture.write(&bytes);
        let legacy = || {
            let mut value = read_json(&fixture.path()).unwrap();
            let runs = value["runs"].as_array_mut().unwrap();
            status_history_measurements(std::mem::take(runs), "revision-a", "net-a").unwrap()
        };
        let expected = legacy();
        assert_eq!(projected_history(&fixture.path()), expected);
        if std::env::var_os("BEZ_STATUS_HISTORY_BENCH").is_some() {
            let repetitions = 8;
            let start = std::time::Instant::now();
            for _ in 0..repetitions {
                assert_eq!(legacy(), expected);
            }
            let legacy_time = start.elapsed();
            let start = std::time::Instant::now();
            for _ in 0..repetitions {
                assert_eq!(projected_history(&fixture.path()), expected);
            }
            let projected_time = start.elapsed();
            println!(
                "{}",
                json!({"benchmark":"actual-status-history-loader","bytes":bytes.len(),
                "repetitions":repetitions,"legacyMs":legacy_time.as_secs_f64()*1000.0,
                "projectedMs":projected_time.as_secs_f64()*1000.0,
                "ratio":projected_time.as_secs_f64()/legacy_time.as_secs_f64()})
            );
            assert!(
                projected_time < legacy_time / 2,
                "status polling still materializes the unused archive"
            );
        }
    }
    #[test]
    fn utc_dates_match_history_wire_format() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc(951782400), "2000-02-29T00:00:00Z");
    }
    #[test]
    fn precise_speed_requires_complete_fresh_measurement_and_keeps_failures_explicit() {
        let mut row = json!({"endpoint":"node-a","reachable":true,"latencyMs":12});
        let network = json!({"key":"network-a","path":"en0"});
        let fresh = json!({"endpoint":"node-a","status":"measured","speedProbeStatus":"measured","speedMbps":40.0,
            "speedProbeBytes":4*1024*1024,"downloadedBytes":4*1024*1024,"checkedAtUnixMs":1000,
            "network":network,"configRevision":"revision-a"});
        merge_precise_speed(&mut row, &fresh, "revision-a", &network);
        assert_eq!(row["speedMbps"], 40.0);
        assert_eq!(row["speedProbeBytes"], 4 * 1024 * 1024);
        assert_eq!(row["latencyMs"], 12);
        let mut stale = fresh.clone();
        stale["configRevision"] = json!("revision-b");
        merge_precise_speed(&mut row, &stale, "revision-a", &network);
        assert!(row["speedMbps"].is_null());
        assert_eq!(row["speedProbeStatus"], "superseded");
        assert_eq!(row["contextChanged"], true);
        let mut limited = json!({"endpoint":"node-a","status":"budget-limited","network":network,
            "configRevision":"revision-a","speedMbps":null});
        row = json!({"endpoint":"node-a","reachable":false});
        merge_precise_speed(&mut row, &limited, "revision-a", &network);
        assert_eq!(row["speedProbeStatus"], "budget-limited");
        assert!(row["speedMbps"].is_null());
        limited["status"] = json!("measured");
        limited["speedMbps"] = json!(30);
        limited["speedProbeBytes"] = json!(1024);
        merge_precise_speed(&mut row, &limited, "revision-a", &network);
        assert_eq!(row["speedProbeStatus"], "failed");
        assert!(row["speedMbps"].is_null());
    }
    #[test]
    fn history_recovers_actual_eight_mib_overflow_without_losing_daily_data() {
        let fixture = HistoryFixture::new();
        let path = fixture.0.join("endpoint-diagnostics-history.json");
        let value = json!({"runs":[{"id":"previous","finishedAt":"2026-12-08T10:00:00Z"}],
            "daily":{"2026-11-30":{"runs":112,"failedRuns":2,"networks":{},
                "preserved": "x".repeat(FILE_LIMIT as usize)}}});
        write_json(&path, &value).unwrap();
        assert!(fs::metadata(&path).unwrap().len() > FILE_LIMIT);
        append_history_at(
            &fixture.0,
            json!({"id":"next","finishedAt":"2026-12-09T10:00:00Z"}),
        )
        .unwrap();
        assert!(fs::metadata(&path).unwrap().len() <= 4 * 1024 * 1024);
    }

    #[test]
    fn history_rollup_preserves_networks_and_rejects_context_changed_metrics() {
        let mut days = json!({});
        for id in 0..2 {
            let changed = id == 0;
            rollup_history_run(&mut days, &json!({"id":format!("r-{id}"),"finishedAt":"2026-12-08T10:00:00Z",
                "network":{"key":if id%2==0{"net-a"}else{"net-b"},"label":"saved"},
                "contextChanged":changed,"results":[{"group":"main","endpoint":"route","reachable":true,"latencyMs":10.0}]})).unwrap();
        }
        let day = &days["2026-12-08"];
        assert_eq!(day["runs"], 2);
        assert_eq!(day["failedRuns"], 1);
        assert!(day["networks"]["net-a"]["routes"]
            .as_object()
            .unwrap()
            .is_empty());
        assert_eq!(
            day["networks"]["net-b"]["routes"]["main"]["route"]["latencyMs"],
            json!([10.0, 1])
        );
    }
}
