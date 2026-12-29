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
        bez_platform::runtime_update::sync_directory(parent)?;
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
    history_store::append(root, run.clone())?;
    let _ = crate::network_memory::learn(root, &run, write_json);
    Ok(())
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
pub(super) fn run(program: &str, args: &[&str], input: Option<&str>) -> String {
    crate::native_cli::run(Path::new(program), args, input.map(str::as_bytes), 2)
        .ok()
        .filter(|result| result.status == 0)
        .map(|result| result.stdout)
        .unwrap_or_default()
}
pub(super) fn access_network() -> Value {
    crate::native_cli::network_context().unwrap_or_else(access::observe)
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
    improve: bool,
) -> WebResponse {
    super::quick::run(state, csrf_token, consent_key, improve).await
}
pub(super) async fn run_diagnostics(
    path: &str,
    payload: &Value,
    state: Arc<RwLock<State>>,
    csrf_token: &str,
) -> WebResponse {
    if path == "/api/quick-setup" {
        return quick_setup(state, csrf_token, None, payload["improve"] == true).await;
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
fn speed_plan(rows: &[Value], source: &str, selected: &str, turn: usize) -> Vec<String> {
    let background = source == "background";
    if background && (selected.is_empty() || bez_domain::auto_route::is_auto_endpoint(selected)) {
        return vec![];
    }
    let mut eligible = rows
        .iter()
        .filter(|r| r["reachable"] == true)
        .filter_map(|r| r["endpoint"].as_str())
        .filter(|id| *id != "bez-system" && !bez_domain::reserve::is_reserve(id))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    eligible.sort();
    if background && !eligible.is_empty() {
        let offset = turn.wrapping_mul(2) % eligible.len();
        eligible.rotate_left(offset);
        eligible.truncate(2);
    }
    eligible
}

const MANUAL_HOST: &str = "www.google.com";

fn manual_failures(error: &bez_probes::ProbeError) -> Value {
    match error.error_class() {
        bez_domain::ErrorClass::Timeout => json!([{"host":MANUAL_HOST,"reason":"timeout"}]),
        _ => json!([]),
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
    if path == "/internal/auto-heal" {
        super::scheduler::begin_round();
    }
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
    let selected = fs::read_to_string(root.join("endpoint")).unwrap_or_default();
    let check_switch = !bez_domain::auto_route::is_auto_endpoint(&selected) && filter.is_none();
    let _progress = DiagnosticProgress;
    set_diagnostic_progress(
        json!({"running":true,"source":source,"startedAt":started,"phase":"latency","done":0,"total":total}),
    );
    let mut tasks = tokio::task::JoinSet::new();
    let limit = Arc::new(tokio::sync::Semaphore::new(4));
    for candidate in candidates {
        let executor = executor.clone();
        let limit = Arc::clone(&limit);
        tasks.spawn(async move{
            let _permit=limit.acquire_owned().await.expect("diagnostic semaphore");
            let result=executor.probe_http(&candidate,&format!("https://{MANUAL_HOST}/generate_204"),8_000).await;
            let mut row=match result{
                Ok((status,latency))=>json!({"endpoint":candidate,"id":candidate,"path":"xray","httpCode":status,
                    "reachable":status==204,"ok":status==204,"latencyMs":latency,"checkedAt":utc_stamp(),
                    "classification":if status==204{"expected"}else if status==403{"forbidden"}else{"unexpected_http_response"}}),
                Err(error)=>json!({"endpoint":candidate,"id":candidate,"path":"xray","httpCode":null,
                    "reachable":false,"ok":false,"latencyMs":null,"checkedAt":utc_stamp(),"classification":"no_http_response","probeFailures":manual_failures(&error),"error":error.to_string()}),
            };
            if check_switch && row["reachable"]==true {
                let witness=executor.probe_http(&candidate,"https://t.me/",4_000).await;
                row["telegramOk"]=json!(matches!(witness,Ok((200..=399,_))));
            }
            row
        });
    }
    let mut results = Vec::new();
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok(value) => {
                results.push(value);
                set_diagnostic_progress(
                    json!({"running":true,"source":source,"startedAt":started,"phase":"latency","done":results.len(),"total":total}),
                );
            }
            Err(error) => return native_failure("diagnostic_failed", &error.to_string()),
        }
    }
    let probes = match filter {
        Some(id) => vec![id.to_owned()],
        None if path == "/api/diagnostics/run" || source == "background" => {
            let turn = recent_history()
                .ok()
                .and_then(|h| {
                    h["runs"]
                        .as_array()
                        .map(|runs| runs.iter().filter(|r| r["source"] == "background").count())
                })
                .unwrap_or_default();
            speed_plan(&results, source, selected.trim(), turn)
        }
        None => vec![],
    };
    for (index, id) in probes.iter().enumerate() {
        if source == "background"
            && fs::read_to_string(root.join("endpoint")).ok().as_ref() != Some(&selected)
        {
            break;
        }
        if index > 0 && results.iter().any(|r| r["contextChanged"] == true) {
            break;
        }
        let endpoint = id.as_str();
        set_diagnostic_progress(
            json!({"running":true,"source":source,"startedAt":started,"phase":"throughput","done":index,"total":probes.len()}),
        );
        let endpoint = endpoint.to_owned();
        let measured =
            tokio::task::spawn_blocking(move || crate::native_cli::diagnostic_speed(&endpoint))
                .await;
        let value = match measured {
            Ok(Ok(value)) => value,
            Ok(Err(error)) => {
                json!({"endpoint":id,"status":"failed","network":network,"configRevision":config_revision,"error":error.to_string()})
            }
            Err(_) => {
                json!({"endpoint":id,"status":"failed","network":network,"configRevision":config_revision,"error":"Замер скорости не завершён"})
            }
        };
        for row in results.iter_mut().filter(|r| r["endpoint"] == id.as_str()) {
            merge_precise_speed(row, &value, &config_revision, &network);
            if let Some(error) = value.get("error") {
                row["speedError"] = error.clone();
            }
        }
        set_diagnostic_progress(
            json!({"running":true,"source":source,"startedAt":started,"phase":"throughput","done":index+1,"total":probes.len()}),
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
mod tests;
