use super::*;
use axum::{
    extract::Query,
    response::sse::{Event, Sse},
};
use serde_json::{json, Value};
use std::{convert::Infallible, process::Stdio};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    sync::{watch, Mutex},
};

pub(super) type Registry = Arc<Mutex<Option<watch::Receiver<Snapshot>>>>;
pub(super) struct Snapshot {
    pid: u32,
    started: String,
    count: usize,
    lines: std::collections::VecDeque<String>,
    exit: Option<i32>,
}
#[derive(serde::Deserialize)]
pub(super) struct Params {
    node: Option<String>,
    engine: Option<String>,
    limit: Option<usize>,
}
fn args(p: &Params) -> Result<[String; 2], StatusCode> {
    let node = p.node.as_deref().unwrap_or("server-100");
    let engine = p.engine.as_deref().unwrap_or("xray");
    if !matches!(
        node,
        "server-100" | "mac" | "server-44" | "server-88" | "auto"
    ) || !matches!(engine, "xray" | "singbox" | "both")
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok([format!("--node={node}"), format!("--engine={engine}")])
}
fn running(s: &Snapshot) -> Option<Value> {
    s.exit.is_none().then(
        || json!({"status":"running","pid":s.pid,"started_at":s.started,"log_count":s.lines.len()}),
    )
}
pub(super) async fn status(State(s): State<Store>) -> Json<Value> {
    Json(
        s.probe
            .lock()
            .await
            .as_ref()
            .and_then(|r| running(&r.borrow()))
            .unwrap_or_else(|| json!({"status":"idle"})),
    )
}
fn clean(line: &str) -> String {
    line.split("\x1b[")
        .enumerate()
        .map(|(i, x)| {
            if i == 0 {
                x
            } else {
                x.split_once('m').map_or(x, |(_, text)| text)
            }
        })
        .collect()
}
fn record(tx: &watch::Sender<Snapshot>, line: String, exit: Option<i32>) {
    tx.send_modify(|s| {
        if s.lines.len() == 500 {
            s.lines.pop_front();
        }
        s.lines.push_back(line);
        s.count += 1;
        s.exit = exit;
    });
}
async fn capture(
    reader: impl tokio::io::AsyncRead + Unpin,
    prefix: &str,
    tx: &watch::Sender<Snapshot>,
) {
    let mut lines = BufReader::new(reader).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if !line.trim().is_empty() {
            record(tx, format!("{prefix}{}", clean(&line)), None)
        }
    }
}
pub(super) async fn run(
    State(s): State<Store>,
    Query(p): Query<Params>,
) -> Result<Response, StatusCode> {
    let flags = args(&p)?;
    let mut current = s.probe.lock().await;
    if let Some(active) = current.as_ref().and_then(|r| running(&r.borrow())) {
        return Ok((
            StatusCode::CONFLICT,
            Json(json!({"error":"Probe already running","pid":active["pid"]})),
        )
            .into_response());
    }
    let script = std::env::var_os("VPN_PANEL_PROBE_SCRIPT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| s.results.join("vpn-testing/probe.sh"));
    let token=sqlx::query_scalar::<_,String>("SELECT t.token FROM subscription_tokens t JOIN vpn_clients c ON c.id=t.client_id JOIN accounts a ON a.id=c.account_id WHERE t.enabled AND c.enabled AND a.enabled ORDER BY t.created_at DESC,t.id DESC LIMIT 1").fetch_optional(&s.db).await.map_err(|_|UNAVAILABLE)?;
    let mut child = tokio::process::Command::new("/bin/bash")
        .arg(script)
        .args(flags)
        .current_dir(s.results.as_ref())
        .env_clear()
        .envs(std::env::vars_os().filter(|(k, _)| {
            matches!(
                k.to_str(),
                Some("PATH" | "USER" | "HOME" | "LANG" | "SSH_AUTH_SOCK")
            )
        }))
        .env("BEZ_PROBE_STDIN", "1")
        .env("BEZ_PROBE_RESULTS", s.results.join("vpn-testing/results"))
        .env("BEZ_PROBE_CONFIGS", s.results.join("vpn-testing/configs"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| UNAVAILABLE)?;
    let pid = child.id().ok_or(UNAVAILABLE)?;
    let stdout = child.stdout.take().ok_or(UNAVAILABLE)?;
    let stderr = child.stderr.take().ok_or(UNAVAILABLE)?;
    let mut stdin = child.stdin.take().ok_or(UNAVAILABLE)?;
    let started = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now()).to_rfc3339();
    let (tx, rx) = watch::channel(Snapshot {
        pid,
        started,
        count: 0,
        lines: Default::default(),
        exit: None,
    });
    *current = Some(rx);
    tokio::spawn(async move {
        if let Some(token) = token {
            let _ = stdin.write_all(format!("{token}\n").as_bytes()).await;
        }
        drop(stdin);
        let (_, _, result) = tokio::join!(
            capture(stdout, "[OUT] ", &tx),
            capture(stderr, "", &tx),
            child.wait()
        );
        let code = result.ok().and_then(|r| r.code()).unwrap_or(-1);
        record(
            &tx,
            format!("[DONE] Probe process exited with code {code}"),
            Some(code),
        );
    });
    Ok(Json(json!({"status":"running","pid":pid})).into_response())
}
fn event(data: Value) -> Result<Event, Infallible> {
    Ok(Event::default().data(data.to_string()))
}
pub(super) async fn logs(State(s): State<Store>) -> Response {
    let initial = s.probe.lock().await.clone();
    let stream =
        futures_util::stream::unfold((initial, 0usize, true), |(rx, seen, first)| async move {
            let Some(mut rx) = rx else {
                return first.then(|| (event(json!({"type":"done"})), (None, 0, false)));
            };
            loop {
                let (count, exit, batch) = {
                    let x = rx.borrow_and_update();
                    let new = x
                        .lines
                        .iter()
                        .skip(x.lines.len().saturating_sub(x.count - seen))
                        .cloned()
                        .collect::<Vec<_>>();
                    (x.count, x.exit, new)
                };
                if !batch.is_empty() {
                    return Some((
                        event(json!({"type":if first{"init"}else{"logs"},"logs":batch})),
                        (Some(rx), count, false),
                    ));
                }
                if let Some(code) = exit {
                    return Some((
                        event(json!({"type":"done","status":code})),
                        (None, count, false),
                    ));
                }
                rx.changed().await.ok()?;
            }
        });
    (
        [("x-accel-buffering", "no")],
        Sse::new(stream).keep_alive(Default::default()),
    )
        .into_response()
}
fn result(name: &str, bytes: &[u8]) -> Option<(i64, Value)> {
    let mut data: Value = serde_json::from_slice(bytes).ok()?;
    let ts = data["timestamp"]
        .as_str()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map_or(0, |t| t.timestamp_millis());
    data.as_object_mut()?.remove("_sortTime");
    data["_filename"] = json!(name);
    Some((ts, data))
}
pub(super) async fn results(
    State(s): State<Store>,
    Query(p): Query<Params>,
) -> Result<Json<Value>, StatusCode> {
    let dir = s.results.join("vpn-testing/results");
    let filter = p.node.filter(|n| !n.is_empty()).map(|n| format!("-{n}-"));
    tokio::task::spawn_blocking(move || {
        let files = match std::fs::read_dir(dir) {
            Ok(files) => files,
            Err(e) => return Json(json!({"results":[],"total":0,"error":e.to_string()})),
        };
        let mut items = files
            .flatten()
            .filter_map(|file| {
                let name = file.file_name().into_string().ok()?;
                if !name.ends_with(".json")
                    || filter.as_ref().is_some_and(|f| !name.contains(f))
                    || !file.file_type().ok()?.is_file()
                {
                    return None;
                }
                result(&name, &std::fs::read(file.path()).ok()?)
            })
            .collect::<Vec<_>>();
        items.sort_by_key(|(ts, _)| std::cmp::Reverse(*ts));
        let total = items.len();
        let results = items
            .into_iter()
            .take(p.limit.unwrap_or(50))
            .map(|(_, v)| v)
            .collect::<Vec<_>>();
        Json(json!({"results":results,"total":total}))
    })
    .await
    .map_err(|_| UNAVAILABLE)
}
