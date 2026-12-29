use super::*;
use axum::extract::{Path, RawQuery};
use serde_json::{json, Value};
use std::{io, path::PathBuf};
use tokio::{fs, process::Command};

const TARGETS: [&str; 8] = [
    "vpn2",
    "vusa",
    "server-44",
    "server-88",
    "smartdns",
    "router-dns",
    "router",
    "all",
];

pub(super) fn root() -> io::Result<PathBuf> {
    let Some(root) = std::env::var_os("VPN_PANEL_DEPLOY_ROOT").map(PathBuf::from) else {
        return std::env::current_dir();
    };
    if !root.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "VPN_PANEL_DEPLOY_ROOT must be an absolute path",
        ));
    }
    Ok(root)
}

pub(super) fn routes(root: PathBuf) -> Router<Store> {
    let logs = root.join("logs/deploy");
    Router::new()
        .route(
            "/api/admin/deploy/:target",
            post(move |Path(target): Path<String>, RawQuery(query)| deploy(root, target, query)),
        )
        // Axum prioritizes the literal path for both methods.
        .route(
            "/api/admin/deploy/status",
            get(move || status(logs)).post(|| async { unknown("status") }),
        )
}

fn reply(code: StatusCode, body: Value) -> Response {
    (
        code,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        Json(body),
    )
        .into_response()
}

fn unknown(target: &str) -> Response {
    reply(
        StatusCode::BAD_REQUEST,
        json!({
            "error": format!("Unknown target: {target}. Use one of: {}", TARGETS.join(", "))
        }),
    )
}

fn dry_run(query: &str) -> bool {
    let mut values =
        url::form_urlencoded::parse(query.as_bytes()).filter(|(key, _)| key == "dry_run");
    matches!(
        values.next().as_ref().map(|(_, v)| v.as_ref()),
        Some("true" | "1")
    ) && values.next().is_none()
}

async fn deploy(root: PathBuf, target: String, query: Option<String>) -> Response {
    if !TARGETS.contains(&target.as_str()) {
        return unknown(&target);
    }
    let mut command = Command::new("bash");
    command
        .current_dir(&root)
        .arg(root.join("scripts/deploy-all.sh"));
    if dry_run(query.as_deref().unwrap_or_default()) {
        command.arg("--dry-run");
    }
    if std::env::var_os("PATH").is_none_or(|path| path.is_empty()) {
        command.env("PATH", "/usr/bin:/bin");
    }
    // Keep draining both pipes even if the HTTP caller disconnects.
    let job = tokio::spawn(async move { command.arg(target).output().await });
    let result = match job.await {
        Ok(Ok(out)) => {
            let ok = out.status.success();
            let mut body = json!({"ok":ok, "output":String::from_utf8_lossy(&out.stdout)});
            if !ok {
                body["error"] = json!(String::from_utf8_lossy(&out.stderr));
            }
            body
        }
        Ok(Err(err)) => {
            json!({"ok":false,"output":"","error":format!("Error: spawn bash {}", errno(&err))})
        }
        Err(err) => {
            return reply(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"ok":false,"error":err.to_string()}),
            )
        }
    };
    reply(StatusCode::OK, result)
}

// Linux directory error kinds are unstable on Rust 1.82.
fn errno(err: &io::Error) -> &str {
    match err.kind() {
        io::ErrorKind::NotFound => "ENOENT",
        io::ErrorKind::PermissionDenied => "EACCES",
        _ if err.raw_os_error() == Some(20) => "ENOTDIR",
        _ if err.raw_os_error() == Some(21) => "EISDIR",
        _ => "EIO",
    }
}

fn log_error(err: io::Error, op: &str, path: &std::path::Path) -> Response {
    let message = err.to_string();
    let reason = message
        .split(" (os error")
        .next()
        .unwrap_or_default()
        .to_lowercase();
    let error = if errno(&err) == "EISDIR" {
        "Error: EISDIR: illegal operation on a directory, read".to_owned()
    } else {
        format!(
            "Error: {}: {reason}, {op} '{}'",
            errno(&err),
            path.display()
        )
    };
    reply(StatusCode::INTERNAL_SERVER_ERROR, json!({"error":error}))
}

async fn status(dir: PathBuf) -> Response {
    let mut entries = match fs::read_dir(&dir).await {
        Ok(entries) => entries,
        Err(err) => return log_error(err, "scandir", &dir),
    };
    loop {
        match entries.next_entry().await {
            Ok(Some(entry)) if entry.file_name() == "deploy.log" => {
                let bytes = match fs::read(entry.path()).await {
                    Ok(bytes) => bytes,
                    Err(err) => return log_error(err, "open", &entry.path()),
                };
                let content = String::from_utf8_lossy(&bytes);
                let start = content
                    .rmatch_indices('\n')
                    .nth(99)
                    .map_or(0, |(i, _)| i + 1);
                return reply(
                    StatusCode::OK,
                    json!({"file":"deploy.log","output":&content[start..]}),
                );
            }
            Ok(Some(_)) => continue,
            Ok(None) => return reply(StatusCode::OK, json!({"output":"(no deploy log yet)"})),
            Err(err) => return log_error(err, "scandir", &dir),
        }
    }
}
