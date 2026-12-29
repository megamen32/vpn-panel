#[cfg(test)]
#[path = "engine_read/tests.rs"]
mod tests;
use serde::Serialize;
use serde_json::{json, Value};

#[derive(Serialize)]
pub(super) struct Status {
    pub running: bool,
    pub pid: Option<u32>,
    pub memory_mb: Option<i64>,
    pub cpu_time: String,
    pub uptime: String,
}
#[derive(Serialize)]
pub(super) struct UserTraffic {
    pub email: String,
    pub uplink_bytes: i64,
    pub downlink_bytes: i64,
    pub online: bool,
}
#[derive(Serialize)]
pub(super) struct InboundTraffic {
    pub tag: String,
    pub uplink_bytes: i64,
    pub downlink_bytes: i64,
}
#[derive(Serialize)]
struct Log<'a> {
    timestamp: &'a str,
    message: &'a str,
}

// JS parseInt accepts a signed prefix, including hexadecimal.
fn integer(input: &str) -> Option<i64> {
    let s = input.trim_start();
    let unsigned = s.strip_prefix(['+', '-']).unwrap_or(s);
    let (digits, radix) = match unsigned
        .strip_prefix("0x")
        .or_else(|| unsigned.strip_prefix("0X"))
    {
        Some(hex) => (hex, 16),
        None => (unsigned, 10),
    };
    let end = digits
        .bytes()
        .take_while(|b| (*b as char).is_digit(radix))
        .count();
    if end == 0 {
        return None;
    }
    let n = i64::from_str_radix(&digits[..end], radix).unwrap_or(i64::MAX);
    Some(if s.starts_with('-') { -n } else { n })
}
fn count(s: &str) -> String {
    integer(if s.is_empty() { "50" } else { s })
        .map_or_else(|| "NaN".into(), |n| n.clamp(1, 500).to_string())
}

fn logs(output: &str) -> Vec<Log<'_>> {
    output
        .trim()
        .split('\n')
        .filter(|s| !s.is_empty())
        .map(|line| {
            let parsed = || {
                let (timestamp, rest) = line.split_once(char::is_whitespace)?;
                let (_, rest) = rest.trim_start().split_once(char::is_whitespace)?;
                let (unit, rest) = rest.trim_start().split_once(char::is_whitespace)?;
                let message = rest.trim_start();
                (!timestamp.is_empty()
                    && unit.len() > 1
                    && unit.ends_with(':')
                    && !message.is_empty()
                    && !message.contains('\r'))
                .then_some(Log { timestamp, message })
            };
            parsed().unwrap_or(Log {
                timestamp: "",
                message: line,
            })
        })
        .collect()
}
fn process_id(output: &str) -> Option<u32> {
    if !output.contains("ActiveState=active") {
        return None;
    }
    output.match_indices("MainPID=").find_map(|(i, key)| {
        let s = &output[i + key.len()..];
        s[..s.bytes().take_while(u8::is_ascii_digit).count()]
            .parse()
            .ok()
    })
}
fn parse_status(running: bool, pid: Option<u32>, ps: &str) -> Status {
    let mut fields = ps.split_whitespace();
    let (memory_mb, cpu_time, uptime) = match (fields.next(), fields.next(), fields.next()) {
        (Some(rss), Some(cpu), Some(elapsed)) => (
            integer(rss).map(|n| (n as f64 / 1024.).round() as i64),
            cpu,
            elapsed,
        ),
        _ => (Some(0), "", ""),
    };
    Status {
        running,
        pid,
        memory_mb,
        cpu_time: cpu_time.into(),
        uptime: uptime.into(),
    }
}

fn traffic(output: &str, prefix: &str) -> Result<Vec<(String, [i64; 2])>, String> {
    let data: Value = serde_json::from_str(output).unwrap_or_default();
    let Some(stats) = data["stat"].as_array() else {
        return Ok(vec![]);
    };
    if stats.iter().any(Value::is_null) {
        return Ok(vec![]);
    }
    let mut positions = std::collections::HashMap::new();
    let mut rows: Vec<(String, [i64; 2])> = vec![];
    for stat in stats {
        let name = stat["name"]
            .as_str()
            .ok_or_else(|| match stat.get("name") {
                None => "Cannot read properties of undefined (reading 'match')",
                Some(Value::Null) => "Cannot read properties of null (reading 'match')",
                _ => "stat.name.match is not a function",
            })?;
        let Some((id, direction)) = name
            .strip_prefix(prefix)
            .and_then(|s| s.rsplit_once(">>>traffic>>>"))
        else {
            continue;
        };
        if id.is_empty() || id.contains(['\n', '\r', '\u{2028}', '\u{2029}']) {
            continue;
        }
        let column = match direction {
            "uplink" => 0,
            "downlink" => 1,
            _ => continue,
        };
        let index = *positions.entry(id).or_insert_with(|| {
            rows.push((id.into(), [0, 0]));
            rows.len() - 1
        });
        let value = &stat["value"];
        rows[index].1[column] = value
            .as_i64()
            .or_else(|| integer(value.as_str()?))
            .unwrap_or(0);
    }
    Ok(rows)
}
fn users(output: &str) -> Result<Vec<UserTraffic>, String> {
    Ok(traffic(output, "user>>>")?
        .into_iter()
        .map(|(email, [uplink_bytes, downlink_bytes])| UserTraffic {
            email,
            uplink_bytes,
            downlink_bytes,
            online: false,
        })
        .collect())
}
fn inbounds(output: &str) -> Result<Vec<InboundTraffic>, String> {
    Ok(traffic(output, "inbound>>>")?
        .into_iter()
        .map(|(tag, [uplink_bytes, downlink_bytes])| InboundTraffic {
            tag,
            uplink_bytes,
            downlink_bytes,
        })
        .collect())
}

use super::{
    get, header,
    vps_io::{self, ssh_exec, Target},
    IntoResponse, Json, Response, Router, StatusCode, Store, UNAVAILABLE,
};
use axum::http::Uri;

#[derive(Clone, Copy)]
pub(super) enum Engine {
    Xray,
    SingBox,
}
impl Engine {
    fn unit(self) -> &'static str {
        match self {
            Self::Xray => "xray",
            Self::SingBox => "sing-box",
        }
    }
}
const TIMEOUT_MS: u64 = 15_000;
pub(super) fn binary_command(engine: Engine) -> String {
    let name = engine.unit();
    format!(
        r#"for binary in "/usr/local/bin/{name}" "/usr/bin/{name}"; do if test -x "$binary"; then printf '%s' "$binary"; exit 0; fi; done; exit 1"#
    )
}
pub(super) async fn version(target: &Target, engine: Engine) -> Result<String, String> {
    let cmd = format!(
        r#"binary=$({}) && "$binary" version 2>&1"#,
        binary_command(engine)
    );
    let output = ssh_exec(target, &cmd, TIMEOUT_MS).await?;
    Ok(output.lines().next().unwrap_or_default().trim().into())
}
pub(super) async fn status(target: &Target, engine: Engine) -> Result<Status, String> {
    let unit = engine.unit();
    let output = ssh_exec(
        target,
        &format!("systemctl show {unit} --property=ActiveState,MainPID --no-pager 2>/dev/null"),
        TIMEOUT_MS,
    )
    .await?;
    if !output.contains("ActiveState=active") {
        return Ok(parse_status(false, None, ""));
    }
    let pid = process_id(&output);
    let selector = pid
        .filter(|p| *p != 0)
        .map_or_else(|| format!("$(pgrep {unit} | head -1)"), |p| p.to_string());
    let ps = ssh_exec(
        target,
        &format!(r#"ps -p {selector} -o rss=,cputime=,etime= --no-headers 2>/dev/null || echo """#),
        TIMEOUT_MS,
    )
    .await?;
    Ok(parse_status(true, pid, &ps))
}
async fn stats(target: &Target) -> Result<String, String> {
    match ssh_exec(
        target,
        "/usr/local/bin/xray api statsquery --server=127.0.0.1:10085 2>/dev/null",
        10_000,
    )
    .await
    {
        Err(e) if vps_io::is_command_error(&e) => Ok(String::new()),
        result => result,
    }
}
pub(super) async fn user_traffic(target: &Target) -> Result<Vec<UserTraffic>, String> {
    users(&stats(target).await?)
}
pub(super) async fn inbound_traffic(target: &Target) -> Result<Vec<InboundTraffic>, String> {
    inbounds(&stats(target).await?)
}

#[derive(Clone, Copy)]
enum Read {
    Status(Engine),
    Users,
    Inbounds,
    Config,
    Logs(Engine),
}

pub(super) fn routes() -> Router<Store> {
    use Engine::*;
    use Read::*;
    [
        ("/api/admin/vps/xray/status", Status(Xray)),
        ("/api/admin/vps/xray/traffic/users", Users),
        ("/api/admin/vps/xray/traffic/inbounds", Inbounds),
        ("/api/admin/vps/xray/config", Config),
        ("/api/admin/vps/xray/logs", Logs(Xray)),
        ("/api/admin/vps/sing-box/status", Status(SingBox)),
        ("/api/admin/vps/sing-box/logs", Logs(SingBox)),
    ]
    .into_iter()
    .fold(Router::new(), |router, (path, read)| {
        router.route(path, get(move |uri: Uri| handle(read, uri)))
    })
}
async fn handle(read: Read, uri: Uri) -> Response {
    let mut response = dispatch(read, uri).await;
    if response.headers().contains_key(header::CONTENT_TYPE) {
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/json; charset=utf-8"),
        );
    }
    response
}

async fn dispatch(read: Read, uri: Uri) -> Response {
    let query = |key: &str| {
        url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.into_owned())
    };
    let Ok(config) = vps_io::read_config(&vps_io::config_path()).await else {
        return UNAVAILABLE.into_response();
    };
    let Some(target) = vps_io::select(&config, query("vps").as_deref()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"VPS not configured"})),
        )
            .into_response();
    };
    respond(read, &target, &query("lines").unwrap_or_default())
        .await
        .unwrap_or_else(|e| {
            let message = e.strip_prefix("Error: ").unwrap_or(&e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"statusCode":500,"error":"Internal Server Error","message":message})),
            )
                .into_response()
        })
}
async fn respond(read: Read, target: &Target, lines: &str) -> Result<Response, String> {
    let value = match read {
        Read::Status(engine) => {
            let (state, version) =
                tokio::try_join!(status(target, engine), version(target, engine))?;
            #[derive(Serialize)]
            struct WithVersion {
                #[serde(flatten)]
                state: Status,
                version: String,
            }
            return Ok(Json(WithVersion { state, version }).into_response());
        }
        Read::Users => json!({"users":user_traffic(target).await?}),
        Read::Inbounds => json!({"inbounds":inbound_traffic(target).await?}),
        Read::Config => {
            let raw = ssh_exec(target, "cat /usr/local/etc/xray/config.json", TIMEOUT_MS).await?;
            return Ok((
                [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
                raw,
            )
                .into_response());
        }
        Read::Logs(engine) => {
            let unit = engine.unit();
            let n = count(lines);
            let cmd=format!("journalctl -u {unit} --no-pager -n {n} --output=short-iso 2>/dev/null || tail -n {n} /var/log/{unit}/access.log 2>/dev/null");
            json!({"logs":logs(&ssh_exec(target,&cmd,TIMEOUT_MS).await?)})
        }
    };
    Ok(Json(value).into_response())
}
