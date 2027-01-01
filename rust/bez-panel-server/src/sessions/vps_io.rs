use serde_json::{json, Value};
use std::{
    io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{io::AsyncWriteExt, process::Command};

#[cfg(test)]
#[path = "vps_io_tests.rs"]
mod tests;

pub(super) fn config_path() -> PathBuf {
    ["VPN_PANEL_SECURE_CONFIG", "VPN_PANEL_CONFIG"]
        .into_iter()
        .filter_map(std::env::var_os)
        .find(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| "/etc/vpn-panel/secure.json".into())
}
pub(super) fn host_id(host: &str) -> String {
    host.encode_utf16()
        .map(|unit| match u8::try_from(unit) {
            Ok(b) if b.is_ascii_alphanumeric() => char::from(b.to_ascii_lowercase()),
            _ => '-',
        })
        .collect()
}

pub(super) async fn read_config(path: &Path) -> io::Result<Value> {
    let mut cfg: Value = serde_json::from_slice(&tokio::fs::read(path).await?)?;
    let invalid = || io::Error::other("invalid VPS config");
    let obj = cfg.as_object_mut().ok_or_else(invalid)?;
    let legacy = obj.get("vps").cloned().unwrap_or(Value::Null);
    let list = obj
        .entry("vps_list")
        .or_insert(json!([]))
        .as_array_mut()
        .ok_or_else(invalid)?;
    if list.is_empty() {
        if let Some(host) = legacy["host"].as_str().filter(|s| !s.is_empty()) {
            let id = host_id(host);
            let field = |key: &str| legacy[key].as_str().unwrap_or_default();
            list.push(json!({"host":host,"id":id,"port":legacy.get("port").cloned().unwrap_or(json!(22)),
                "username":legacy["username"].as_str().unwrap_or("root"),"label":legacy["label"].as_str().filter(|s|!s.is_empty()).unwrap_or("VPS"),
                "password":field("password"),"private_key":field("private_key"),"passphrase":field("passphrase")}));
        }
    }
    Ok(cfg)
}

// Keep credentials private and deliberately omit Debug and Serialize.
#[derive(Clone)]
pub(super) struct Target {
    pub id: String,
    pub label: String,
    pub host: String,
    pub username: String,
    pub port: u16,
    password: String,
    private_key: String,
    passphrase: String,
}
pub(super) fn select(config: &Value, id: Option<&str>) -> Option<Target> {
    let entry = match config["vps_list"].as_array().filter(|v| !v.is_empty()) {
        Some(list) => match id.filter(|s| !s.is_empty()) {
            Some(key) => list.iter().find(|e| e["id"] == key)?,
            None => list.first()?,
        },
        None => &config["vps"],
    };
    let field = |key: &str, default: &str| entry[key].as_str().unwrap_or(default).to_owned();
    Some(Target {
        id: field("id", ""),
        label: field("label", "VPS"),
        host: entry["host"].as_str().filter(|s| !s.is_empty())?.into(),
        username: field("username", "root"),
        port: match entry.get("port") {
            None => 22,
            Some(Value::String(s)) => s.trim().parse().ok()?,
            Some(n) => n.as_u64()?.try_into().ok()?,
        },
        password: field("password", ""),
        private_key: field("private_key", ""),
        passphrase: field("passphrase", ""),
    })
}

pub(super) fn is_command_error(message: &str) -> bool {
    message.starts_with("Error: SSH command failed:")
        || message.starts_with("Error: SSH command timed out")
}

pub(super) async fn ssh_exec(
    target: &Target,
    command: &str,
    timeout_ms: u64,
) -> Result<String, String> {
    ssh_exec_stdin(target, command, timeout_ms, &[]).await
}

fn prepare(target: &Target, dir: &Path, known_hosts: Option<&Path>) -> io::Result<Command> {
    let mut ssh = Command::new("ssh");
    ssh.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .args([
            "-F",
            "/dev/null",
            "-T",
            "-oConnectTimeout=10",
            "-oLogLevel=ERROR",
            "-oGlobalKnownHostsFile=/dev/null",
            "-oIdentityAgent=none",
            "-oIdentitiesOnly=yes",
            "-oNumberOfPasswordPrompts=1",
            "-oKbdInteractiveAuthentication=no",
            "-oPreferredAuthentications=publickey,password",
        ]);
    if let Some(known_hosts) = known_hosts {
        if !known_hosts.is_absolute() {
            return Err(io::Error::other("expected an absolute known hosts path"));
        }
        let mut option = std::ffi::OsString::from("-oUserKnownHostsFile=");
        option.push(known_hosts);
        ssh.arg("-oStrictHostKeyChecking=yes").arg(option);
    } else {
        ssh.args([
            "-oStrictHostKeyChecking=no",
            "-oUserKnownHostsFile=/dev/null",
        ]);
    }
    if target.private_key.is_empty() {
        ssh.arg("-oPubkeyAuthentication=no");
    } else {
        let key = dir.join("identity");
        let mut file = std::fs::File::options()
            .write(true)
            .create_new(true)
            .open(&key)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        io::Write::write_all(&mut file, target.private_key.as_bytes())?;
        ssh.arg("-i").arg(key);
    }
    if target.password.is_empty() {
        ssh.arg("-oPasswordAuthentication=no");
    }
    if target.password.is_empty() && target.passphrase.is_empty() {
        ssh.arg("-oBatchMode=yes");
    } else {
        let helper = dir.join("askpass");
        std::fs::write(
            &helper,
            r#"#!/bin/sh
case "$1" in
  *passphrase*) printf '%s\n' "$KEY_PHRASE" ;;
  *) printf '%s\n' "$LOGIN_PASSWORD" ;;
esac
"#,
        )?;
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700))?;
        ssh.env("SSH_ASKPASS", helper)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("KEY_PHRASE", &target.passphrase)
            .env("LOGIN_PASSWORD", &target.password);
    }
    ssh.arg("-p")
        .arg(target.port.to_string())
        .args(["-l", &target.username, "--", &target.host]);
    Ok(ssh)
}

// Pass sensitive payloads through stdin. Never include the command in diagnostics.
pub(super) async fn ssh_exec_stdin(
    target: &Target,
    command: &str,
    timeout_ms: u64,
    input: &[u8],
) -> Result<String, String> {
    run_ssh(target, command, timeout_ms, input, None).await
}

pub(super) async fn ssh_exec_verified(
    target: &Target,
    command: &str,
    timeout_ms: u64,
    known_hosts: &Path,
) -> Result<String, String> {
    run_ssh(target, command, timeout_ms, &[], Some(known_hosts)).await
}

async fn run_ssh(
    target: &Target,
    command: &str,
    timeout_ms: u64,
    input: &[u8],
    known_hosts: Option<&Path>,
) -> Result<String, String> {
    let failed = |_: io::Error| "Error: SSH transport unavailable".to_string();
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .map_err(failed)?;
    let mut child = prepare(target, dir.path(), known_hosts)
        .map_err(failed)?
        .arg(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(failed)?;
    let mut stdin = child.stdin.take().unwrap();
    let send = async move { stdin.write_all(input).await };
    let (sent, output) = tokio::time::timeout(Duration::from_millis(timeout_ms), async {
        tokio::join!(send, child.wait_with_output())
    })
    .await
    .map_err(|_| "Error: SSH command timed out")?;
    let out = output.map_err(failed)?;
    if out.status.success() {
        sent.map_err(failed)?;
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    if out.status.code() == Some(255) {
        return Err(
            if String::from_utf8_lossy(&out.stderr).contains("Permission denied") {
                "Error: All configured authentication methods failed"
            } else {
                "Error: SSH connection failed"
            }
            .into(),
        );
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let detail = if stderr.trim().is_empty() || !input.is_empty() {
        format!("exit code {}", out.status.code().unwrap_or(-1))
    } else {
        [&target.password, &target.passphrase, &target.private_key]
            .into_iter()
            .filter(|s| !s.is_empty())
            .fold(stderr.trim().to_owned(), |s, key| {
                s.replace(key, "[redacted]")
            })
    };
    Err(format!("Error: SSH command failed: {detail}"))
}

// One connection. NUL separates fields even when a command emits no lines.
const STATS: &str = r#"set -e
(hostname -s 2>/dev/null || hostname)
printf '\000'
cat /etc/os-release | grep PRETTY_NAME | cut -d'"' -f2
printf '\000'
cat /proc/uptime | awk '{print int($1)}'
printf '\000'
lscpu | grep 'Model name' | head -1 | sed 's/Model name:\s*//'
printf '\000'
cat /proc/loadavg | awk '{print $1,$2,$3}'
printf '\000'
free -m | awk '/Mem:/{print $2,$3,$7}'
printf '\000'
df -h / | awk 'NR==2{print $2,$3,$4,$5}'
printf '\000'
nproc"#;

pub(super) async fn system_stats(target: &Target) -> Result<Value, String> {
    parse_stats(&ssh_exec(target, STATS, 15000).await?)
}

fn parse_stats(output: &str) -> Result<Value, String> {
    let fields = output.split('\0').map(str::trim).collect::<Vec<_>>();
    let [hostname, os, uptime, model, load, mem, disk, count] = fields.as_slice() else {
        return Err("Error: Invalid SSH system statistics".into());
    };
    // Match parseFloat on df -h, including its historical lack of unit conversion.
    let number = |line: &str, index: usize| {
        line.split_whitespace()
            .nth(index)
            .unwrap_or_default()
            .trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '%')
            .parse::<f64>()
            .unwrap_or_default()
    };
    let integer = |line: &str| {
        line.trim_end_matches('%')
            .parse::<i64>()
            .unwrap_or_default()
    };
    Ok(json!({
        "hostname":hostname,"os":if os.is_empty(){"Linux"}else{*os},
        "uptime_seconds":integer(uptime),"cpu_model":model,
        "cpu_count":match integer(count){0=>1,n=>n},
        "cpu_load_1m":number(load,0),"cpu_load_5m":number(load,1),"cpu_load_15m":number(load,2),
        "mem_total_mb":number(mem,0),"mem_used_mb":number(mem,1),"mem_available_mb":number(mem,2),
        "disk_total_gb":number(disk,0),"disk_used_gb":number(disk,1),"disk_available_gb":number(disk,2),
        "disk_use_percent":integer(disk.split_whitespace().nth(3).unwrap_or_default())
    }))
}

use axum::{
    extract::Query,
    http::{header, StatusCode},
    routing::get,
    Json, Router,
};

#[derive(serde::Deserialize)]
struct Params {
    vps: Option<String>,
}

pub(super) fn routes() -> Router<super::Store> {
    Router::new()
        .route("/api/admin/vps/system", get(|Query(p)| serve(p, None)))
        .route(
            "/api/admin/vps/processes",
            get(|Query(p)| serve(p, Some("ps aux --sort=-%mem | head -20"))),
        )
        .route(
            "/api/admin/vps/connections",
            get(|Query(p)| {
                serve(
                    p,
                    Some("ss -tnp | grep xray | awk '{print $4,$5,$6}' | head -30"),
                )
            }),
        )
}

async fn serve(params: Params, command: Option<&str>) -> impl axum::response::IntoResponse {
    let headers = [(header::CONTENT_TYPE, "application/json; charset=utf-8")];
    let cfg = match read_config(&config_path()).await {
        Ok(cfg) => cfg,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                headers,
                Json(json!({"error":"VPS configuration unavailable"})),
            )
        }
    };
    let Some(target) = select(&cfg, params.vps.as_deref()) else {
        return (
            StatusCode::BAD_REQUEST,
            headers,
            Json(json!({"error":"VPS not configured"})),
        );
    };
    let result = match command {
        Some(cmd) => ssh_exec(&target, cmd, 15000)
            .await
            .map(|output| json!({"output":output})),
        None => system_stats(&target)
            .await
            .map_err(|e| e.trim_start_matches("Error: ").to_owned()),
    };
    match result {
        Ok(body) => (StatusCode::OK, headers, Json(body)),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            headers,
            Json(json!({"error":error})),
        ),
    }
}
