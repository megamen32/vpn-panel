use super::*;
use axum::extract::FromRequest;
use serde_json::Value;
use std::process::Command;

const BAD: StatusCode = StatusCode::BAD_REQUEST;
const FAILED: StatusCode = StatusCode::BAD_GATEWAY;

#[derive(serde::Deserialize)]
struct Challenge {
    action: String,
    zone: Option<String>,
    subdomain: String,
    value: String,
}
fn arguments(c: Challenge, zone: &str) -> Result<[String; 3], StatusCode> {
    let verb = match c.action.as_str() {
        "auth" => "add",
        "cleanup" => "del",
        _ => return Err(BAD),
    };
    let name = c.subdomain.strip_prefix("_acme-challenge.").ok_or(BAD)?;
    if zone.is_empty()
        || c.zone.as_deref().unwrap_or(zone) != zone
        || name.split('.').any(|s| {
            s.is_empty()
                || s.starts_with('-')
                || s.ends_with('-')
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        || c.value.is_empty()
        || !c
            .value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(BAD);
    }
    Ok([verb.to_owned(), c.subdomain, c.value])
}
fn execute(args: [String; 3], zone: &str) -> Result<Json<Value>, StatusCode> {
    let script = std::env::var_os("VPN_PANEL_CERT_SCRIPT")
        .unwrap_or_else(|| "/usr/local/lib/vpn-panel/scripts/cert-hooks/sweb_api.py".into());
    let out = Command::new("/usr/bin/timeout")
        .args(["-k", "3", "120", "/usr/bin/python3"])
        .arg(script)
        .args(args)
        .env_clear()
        .env("SWEB_ZONE", zone)
        .envs(
            std::env::vars_os()
                .filter(|(key, _)| matches!(key.to_str(), Some("HOME" | "PATH" | "USER" | "LANG"))),
        )
        .output()
        .map_err(|_| FAILED)?;
    let value: Value = std::str::from_utf8(&out.stdout)
        .ok()
        .and_then(|s| s.lines().last())
        .and_then(|s| serde_json::from_str(s).ok())
        .ok_or(FAILED)?;
    if !out.status.success() || value["ok"] != true {
        return Err(FAILED);
    }
    Ok(Json(value))
}
pub(super) async fn handle(
    State(store): State<Store>,
    req: Request,
) -> Result<Json<Value>, StatusCode> {
    let key = std::env::var("VPN_PANEL_CERT_HOOK_API_KEY")
        .ok()
        .filter(|v| !v.is_empty());
    if !health::valid_key(req.headers(), key.as_deref()) {
        let principal = read_session(&store, sid(req.headers()))
            .await?
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if principal.role != Role::Admin {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    let Json(challenge) = Json::<Challenge>::from_request(req, &())
        .await
        .map_err(|_| BAD)?;
    let zone = store.site.certificate_zone.clone();
    let args = arguments(challenge, &zone)?;
    tokio::task::spawn_blocking(move || execute(args, &zone))
        .await
        .map_err(|_| FAILED)?
}
