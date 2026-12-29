use super::{
    accounts,
    engine_read::{self, Engine},
    vps_io::{self, ssh_exec, Target},
};
use axum::{
    extract::Request,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use serde_json::{json, Value};
use std::{collections::HashSet, sync::Arc};

type Upgrades = Arc<tokio::sync::Mutex<HashSet<(String, u16)>>>;

#[path = "engine_upgrade/releases.rs"]
mod releases;
use releases::{check, target};
#[cfg(test)]
#[path = "engine_upgrade/tests.rs"]
mod tests;

pub(super) fn routes() -> Router<super::Store> {
    Router::new()
        .route(
            "/api/admin/vps/xray/check-update",
            get(|locks, req| handle(Engine::Xray, locks, req)),
        )
        .route(
            "/api/admin/vps/xray/update",
            post(|locks, req| handle(Engine::Xray, locks, req)),
        )
        .route(
            "/api/admin/vps/sing-box/check-update",
            get(|locks, req| handle(Engine::SingBox, locks, req)),
        )
        .route(
            "/api/admin/vps/sing-box/update",
            post(|locks, req| handle(Engine::SingBox, locks, req)),
        )
        .layer(Extension(Upgrades::default()))
}

fn reply(status: StatusCode, body: Value) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        Json(body),
    )
        .into_response()
}

// Fastify's global error handler maps parser failures to a 500 error envelope.
async fn fields(req: Request) -> Result<Value, &'static str> {
    let kind = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if kind == "application/x-www-form-urlencoded" {
        return accounts::fields(req).await.map_err(|_| "Bad Request");
    }
    let bytes = axum::body::to_bytes(req.into_body(), 1024 * 1024)
        .await
        .map_err(|_| "Request body is too large")?;
    match kind.as_str() {
        "application/json" if bytes.is_empty() => {
            Err("Body cannot be empty when content-type is set to 'application/json'")
        }
        "application/json" => serde_json::from_slice(&bytes)
            .map_err(|_| "Body is not valid JSON but content-type is set to 'application/json'"),
        "text/plain" => Ok(Value::String(String::from_utf8_lossy(&bytes).into_owned())),
        "" if bytes.is_empty() => Err("Cannot read properties of undefined (reading 'version')"),
        _ => Err("Unsupported Media Type"),
    }
}

async fn handle(engine: Engine, Extension(locks): Extension<Upgrades>, req: Request) -> Response {
    let Ok(config) = vps_io::read_config(&vps_io::config_path()).await else {
        return super::UNAVAILABLE.into_response();
    };
    let id = url::form_urlencoded::parse(req.uri().query().unwrap_or_default().as_bytes())
        .find(|(k, _)| k == "vps")
        .map(|(_, v)| v.into_owned());
    let Some(vps) = vps_io::select(&config, id.as_deref()) else {
        return reply(
            StatusCode::BAD_REQUEST,
            json!({"error":"VPS not configured"}),
        );
    };
    let result = if req.method() == axum::http::Method::POST {
        let body = match fields(req).await {
            Ok(Value::Null) => {
                return reply(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({"error":"Cannot read properties of null (reading 'version')"}),
                )
            }
            Ok(body) => body,
            Err(error) => return reply(StatusCode::INTERNAL_SERVER_ERROR, json!({"error":error})),
        };
        let version = &body["version"];
        if version.is_null() || version == false || version == 0 || version == "" {
            return reply(
                StatusCode::BAD_REQUEST,
                json!({"error":"version field required"}),
            );
        }
        let Some(raw) = version.as_str() else {
            return reply(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error":"TypeError: targetVersion.trim is not a function"}),
            );
        };
        let Some(wanted) = target(raw) else {
            return reply(
                StatusCode::OK,
                json!({"ok":false,"error":"Invalid version format"}),
            );
        };
        // Finish the upgrade or rollback even if the browser disconnects.
        let wanted = wanted.to_owned();
        tokio::spawn(async move {
            let key = (vps.host.to_ascii_lowercase(), vps.port);
            if !locks.lock().await.insert(key.clone()) {
                return Ok(json!({"ok":false,"error":"Upgrade already in progress for this VPS"}));
            }
            let result = update(&vps, engine, &wanted).await;
            locks.lock().await.remove(&key);
            result
        })
        .await
        .unwrap_or_else(|e| Err(format!("Error: {e}")))
    } else {
        check(&vps, engine).await
    };
    match result {
        Ok(body) => reply(StatusCode::OK, body),
        Err(error) => reply(StatusCode::INTERNAL_SERVER_ERROR, json!({"error":error})),
    }
}

fn verified_version<'a>(banner: &'a str, unit: &str, wanted: &str) -> Result<&'a str, String> {
    let mut words = banner.lines().next().unwrap_or_default().split_whitespace();
    let name = words.next().unwrap_or_default();
    let value = match words.next() {
        Some("version") => words.next(),
        other => other,
    }
    .unwrap_or_default();
    let version = value.strip_prefix('v').unwrap_or(value);
    if name.eq_ignore_ascii_case(unit) && version == wanted {
        Ok(version)
    } else {
        Err(format!("Error: Expected {unit} version {wanted}"))
    }
}

async fn active(vps: &Target, unit: &str) -> Result<bool, String> {
    let state = ssh_exec(
        vps,
        &format!("systemctl show {unit} --property=ActiveState --value"),
        15000,
    )
    .await?;
    match state.trim() {
        "active" => Ok(true),
        "inactive" => Ok(false),
        other => Err(format!("Error: Unexpected {unit} state: {other}")),
    }
}

async fn verify_state(vps: &Target, unit: &str, expected: bool) -> Result<(), String> {
    if active(vps, unit).await? == expected {
        Ok(())
    } else {
        Err(format!(
            "Error: {unit} did not reach expected service state"
        ))
    }
}

async fn stop(vps: &Target, unit: &str) -> Result<(), String> {
    ssh_exec(vps, &format!("systemctl stop {unit}"), 15000).await?;
    verify_state(vps, unit, false).await
}

async fn resume(vps: &Target, unit: &str, was_active: bool) -> Result<(), String> {
    if was_active {
        ssh_exec(vps, &format!("systemctl start {unit} && sleep 2"), 30000).await?;
    }
    verify_state(vps, unit, was_active).await
}

async fn recover(
    vps: &Target,
    unit: &str,
    binary: &str,
    backup: &str,
    was_active: bool,
) -> Result<(), String> {
    // A failed start can still have launched the service. Never overwrite its executable.
    stop(vps, unit).await?;
    let restore = format!("{binary}.restore_{:032x}", rand::random::<u128>());
    ssh_exec(vps,&format!(r#"cp -a "{backup}" "{restore}" && mv -fT "{restore}" "{binary}" && cmp -s "{backup}" "{binary}""#),15000).await?;
    resume(vps, unit, was_active).await
}

async fn update(vps: &Target, engine: Engine, wanted: &str) -> Result<Value, String> {
    let (unit, config) = match engine {
        Engine::Xray => ("xray", "/usr/local/etc/xray/config.json"),
        Engine::SingBox => ("sing-box", "/etc/sing-box/config.json"),
    };
    let run = |cmd: String| async move { ssh_exec(vps, &cmd, 15000).await };
    let path = run(engine_read::binary_command(engine)).await?;
    let binary = path.trim();
    if binary != format!("/usr/local/bin/{unit}") && binary != format!("/usr/bin/{unit}") {
        return Err("Error: Unexpected engine binary path".into());
    }
    let nonce = rand::random::<u128>();
    let dir = format!("/tmp/vpn-panel-{unit}-update-{nonce:032x}");
    let backup = format!("{binary}.bak_update_{nonce:032x}");
    let candidate = format!("{dir}/{unit}");
    let prepare = async {
        let info = check(vps, engine).await?;
        let url = info["releases"]
            .as_array()
            .and_then(|list| list.iter().find(|r| r["version"] == wanted))
            .and_then(|r| r["download_url"].as_str())
            .ok_or_else(|| format!("Release asset not found for {unit} {wanted}"))?;
        run(format!("mkdir -m 700 {dir}")).await?;
        Ok::<_, String>((info["current_version"].clone(), url.replace('\'', "'\\''")))
    }
    .await;
    let (old, url) = match prepare {
        Ok(pair) => pair,
        Err(error) => return Ok(json!({"ok":false,"error":error})),
    };
    let attempt: Result<Value, String> = async {
        ssh_exec(
            vps,
            &format!("curl -fsSL --retry 3 -o {dir}/archive '{url}'"),
            120000,
        )
        .await?;
        let extract = match engine {
            Engine::Xray => format!("unzip -oq {dir}/archive xray -d {dir}"),
            Engine::SingBox => format!("tar -xzf {dir}/archive -C {dir} --strip-components=1"),
        };
        run(format!("{extract} && chmod 0755 {candidate}")).await?;
        let banner = run(format!("{candidate} version 2>&1")).await?;
        verified_version(&banner, unit, wanted)?;
        let exists = run(format!(r#"test -r "{config}" && printf yes || printf no"#))
            .await?
            .trim()
            == "yes";
        if matches!(engine, Engine::Xray) && !exists {
            return Err(format!("Error: Missing {config}"));
        }
        let was_active = active(vps, unit).await?;
        // A failed or short copy must never enter the recovery path.
        run(format!(
            r#"cp -a "{binary}" "{backup}" && cmp -s "{binary}" "{backup}""#
        ))
        .await?;
        let activation: Result<Value, String> = async {
            if was_active {
                stop(vps, unit).await?;
            }
            run(format!(r#"install -m 0755 {candidate} "{binary}""#)).await?;
            if exists {
                match engine {
                    Engine::Xray => {
                        let out =
                            run(format!(r#""{binary}" run -test -config "{config}" 2>&1"#)).await?;
                        if !out.contains("Configuration OK") {
                            return Err("Error: Xray configuration check failed".into());
                        }
                    }
                    Engine::SingBox => {
                        run(format!(r#""{binary}" check -c "{config}""#)).await?;
                    }
                }
            }
            let installed = run(format!(r#""{binary}" version 2>&1"#)).await?;
            let new = verified_version(&installed, unit, wanted)?;
            resume(vps, unit, was_active).await?;
            Ok(json!({"ok":true,"old_version":old,"new_version":new}))
        }
        .await;
        match activation {
            Ok(result) => Ok(result),
            Err(error) => match recover(vps, unit, binary, &backup, was_active).await {
                Ok(()) => Err(error),
                Err(reason) => Err(format!(
                    "{error}; recovery failed: {reason} (backup: {backup})"
                )),
            },
        }
    }
    .await;
    let cleanup = run(format!("rm -rf {dir}")).await;
    let mut result = attempt.unwrap_or_else(|error| json!({"ok":false,"error":error}));
    if let Err(error) = cleanup {
        result["warning"] = json!(format!("Staging cleanup failed: {error}"));
    }
    Ok(result)
}
