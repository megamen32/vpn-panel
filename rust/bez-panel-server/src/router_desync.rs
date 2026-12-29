use super::*;
use axum::{http::Uri, Extension};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};
use tokio::{fs, io::AsyncWriteExt};

#[path = "router_desync/live.rs"]
mod live;
#[path = "router_desync/refresh.rs"]
mod refresh;
pub(crate) use refresh::scheduled;
pub(super) fn policy_path() -> Arc<PathBuf> {
    Arc::new(path(
        "VPN_PANEL_SMART_DNS_POLICY",
        "/etc/vpn-panel/smart-dns-policy.json",
    ))
}
#[cfg(test)]
#[path = "router_desync/tests.rs"]
mod tests;
#[path = "router_desync/view.rs"]
mod view;
const PAGE: &str = "/admin/router/desync";
pub(super) fn routes() -> Router<Store> {
    Router::new()
        .route(PAGE, get(page))
        .route(
            "/api/admin/router/desync/status",
            get(|| async {
                (
                    JSON_HEADER,
                    Json(json!({"ok":true,"status":live::status().await})),
                )
            }),
        )
        .route("/api/admin/router/desync/action", post(write))
        .route("/api/admin/router/desync/scope", post(write))
}
fn timestamp(t: SystemTime) -> String {
    chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}
fn now() -> String {
    timestamp(SystemTime::now())
}
fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}
fn items(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}
fn strings(v: &Value) -> Vec<String> {
    items(v)
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}
fn unique(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    values
        .into_iter()
        .filter(|s| !s.is_empty() && seen.insert(s.clone()))
        .collect()
}
fn normalize(raw: &str) -> Vec<String> {
    let mut out: Vec<_> = raw
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';'))
        .map(|v| {
            let host = v
                .split_once("://")
                .filter(|(s, _)| !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphabetic()))
                .map_or(v, |(_, h)| h);
            host.split('/').next().unwrap_or_default().to_lowercase()
        })
        .filter(|s| {
            s.contains('.')
                && s.split('.').all(|l| {
                    !l.is_empty()
                        && !l.starts_with('-')
                        && !l.ends_with('-')
                        && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        })
        .collect();
    out.sort();
    out.dedup();
    out
}
fn path(key: &str, default: &str) -> PathBuf {
    std::env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| default.into())
}
fn file(key: &str) -> PathBuf {
    let default = match key {
        "STATUS_CACHE" => "data/router-desync-status.json",
        "AUDIT_LOG" => "logs/router-desync/actions.log",
        "SCOPE" => "data/router-desync-scope.json",
        "STATE" => "data/router-desync-state.json",
        "JOB" => "data/router-desync-job.json",
        _ => unreachable!(),
    };
    path(&format!("VPN_PANEL_DESYNC_{key}"), default)
}
async fn load(p: PathBuf) -> std::io::Result<Value> {
    Ok(serde_json::from_slice(&fs::read(p).await?)?)
}
async fn save(key: &str, v: &Value) -> std::io::Result<()> {
    let p = file(key);
    fs::create_dir_all(p.parent().unwrap()).await?;
    fs::write(p, format!("{v:#}\n")).await
}
async fn scope() -> std::io::Result<Value> {
    let v = match load(file("SCOPE")).await {
        Ok(v) => v,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            json!({"source":"measured (default)","domains":["discord.com","discordapp.com","discord.gg","discord-attachments-uploads-prd.storage.googleapis.com"]})
        }
        Err(e) => return Err(e),
    };
    Ok(
        json!({"source":v["source"].as_str().unwrap_or("measured"),"updatedAt":v["updatedAt"].as_str().unwrap_or(&now()),"domains":normalize(&v["domains"].as_str().map(str::to_owned).unwrap_or_else(||strings(&v["domains"]).join("\n")))}),
    )
}
const JSON_HEADER: [(axum::http::HeaderName, &str); 1] =
    [(header::CONTENT_TYPE, "application/json; charset=utf-8")];
fn error(code: StatusCode, msg: impl ToString) -> Response {
    (code, JSON_HEADER, Json(json!({"error":msg.to_string()}))).into_response()
}
fn fields(raw: &[u8]) -> Value {
    let mut v = json!({});
    for (k, s) in url::form_urlencoded::parse(raw) {
        v[k.as_ref()] = if v.get(k.as_ref()).is_some() {
            json!([])
        } else {
            json!(s)
        };
    }
    v
}
fn invalid(key: &str, v: &Value) -> Response {
    let kind = match v.get(key) {
        None => "undefined",
        Some(Value::Array(_)) => "array",
        Some(Value::Bool(_)) => "boolean",
        Some(Value::Number(_)) => "number",
        Some(Value::Null) => "null",
        _ => "object",
    };
    let issue = if key == "action" {
        json!({"code":"invalid_value","values":["start","stop","reload","refresh"],"path":[key],"message":"Invalid option: expected one of \"start\"|\"stop\"|\"reload\"|\"refresh\""})
    } else {
        json!({"expected":"string","code":"invalid_type","path":[key],"message":format!("Invalid input: expected string, received {kind}")})
    };
    error(StatusCode::BAD_REQUEST, format!("{:#}", json!([issue])))
}
async fn page(uri: Uri) -> Response {
    let q = fields(uri.query().unwrap_or_default().as_bytes());
    if q.get("message").is_some_and(|s| !s.is_string()) {
        return invalid("message", &q);
    }
    Html(view::render(&live::status().await, text(&q["message"]))).into_response()
}
async fn write(
    State(store): State<Store>,
    Extension(user): Extension<SessionPrincipal>,
    req: Request,
) -> Response {
    let editing = req.uri().path().ends_with("/scope");
    let media = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), 1048576).await else {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Request body is too large",
        );
    };
    let body = if media == "application/json" {
        match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, e),
        }
    } else if media == "application/x-www-form-urlencoded" {
        fields(&bytes)
    } else if media == "text/plain" || bytes.is_empty() {
        Value::String(String::new())
    } else {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Unsupported Media Type: {media}"),
        );
    };
    if !body.is_object() {
        let kind = match body {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "number",
            Value::Array(_) => "array",
            _ if media.is_empty() => "undefined",
            _ => "string",
        };
        return error(
            StatusCode::BAD_REQUEST,
            format!(
                "{:#}",
                json!([{"expected":"object","code":"invalid_type","path":[],"message":format!("Invalid input: expected object, received {kind}")}])
            ),
        );
    }
    let action = text(&body["action"]);
    if !editing && !matches!(action, "start" | "stop" | "reload" | "refresh") {
        return invalid("action", &body);
    }
    let k = if editing { "domains" } else { "return_to" };
    if body.get(k).is_some_and(|v| !v.is_string()) {
        return invalid(k, &body);
    }
    let Ok(login) =
        sqlx::query_scalar::<_, String>("SELECT login FROM accounts WHERE id=$1::text::bigint")
            .bind(user.account_id)
            .fetch_one(&store.db)
            .await
    else {
        return UNAVAILABLE.into_response();
    };
    let actor = format!("admin:{login}");
    let back = body["return_to"]
        .as_str()
        .filter(|p| !editing && p.starts_with('/') && !p.starts_with("//"))
        .unwrap_or(PAGE);
    let message = if editing || action == "refresh" {
        let domains = normalize(text(&body["domains"]));
        if editing {
            if let Err(e) = save(
                "SCOPE",
                &json!({"domains":domains,"updatedAt":now(),"source":actor}),
            )
            .await
            {
                return error(StatusCode::INTERNAL_SERVER_ERROR, e);
            }
        }
        let running = load(file("JOB")).await.unwrap_or_default()["running"] == true;
        let msg = if running {
            "a refresh is already running"
        } else {
            tokio::spawn(async move {
                if let Err(e) = refresh::run(actor, store.policy).await {
                    eprintln!("router-desync refresh: {e}")
                }
            });
            "refresh started — the router resolver needs a few minutes, reload the page to follow it"
        };
        match (editing, running) {
            (false, _) => msg.into(),
            (true, true) => format!(
                "scope saved: {} domains, but no refresh is running — start one from this page",
                domains.len()
            ),
            _ => format!("scope saved: {} domains — {msg}", domains.len()),
        }
    } else {
        match live::action(action, &actor).await {
            Ok(m) => m,
            Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, e),
        }
    };
    let encoded = bez_panel_server::subscription_hysteria2::encoded(&message, false);
    (
        StatusCode::FOUND,
        [(header::LOCATION, format!("{back}?message={encoded}"))],
    )
        .into_response()
}
