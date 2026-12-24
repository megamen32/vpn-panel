use super::*;
use axum::extract::Path;
use serde_json::{json, Value};
use std::{
    io::Write,
    process::{Command, Stdio},
};
use url::Url;
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const MISSING: StatusCode = StatusCode::NOT_FOUND;
const API: StatusCode = StatusCode::BAD_GATEWAY;
type Reply = Result<Response, StatusCode>;
pub(super) fn routes() -> Router<Store> {
    Router::new()
        .route("/api/admin/users/:id/happ/:action", post(action))
        .route(
            "/api/admin/users/:id/happ/hwid/:device/delete",
            post(delete),
        )
        .route("/api/admin/happ/sync-all-hwids", post(sync_all))
}
#[derive(serde::Deserialize)]
struct Config {
    provider_code: String,
    #[serde(default)]
    auth_key: String,
    #[serde(default)]
    base_url: String,
}
pub(super) async fn provider() -> Result<String, StatusCode> {
    Ok(config().await?.provider_code)
}
async fn config() -> Result<Config, StatusCode> {
    #[derive(serde::Deserialize)]
    struct File {
        happ: Config,
    }
    let file = std::env::var_os("VPN_PANEL_SECURE_CONFIG").ok_or(UNAVAILABLE)?;
    let bytes = tokio::fs::read(file).await.map_err(|_| UNAVAILABLE)?;
    serde_json::from_slice::<File>(&bytes)
        .map(|v| v.happ)
        .map_err(|_| UNAVAILABLE)
}
fn endpoint(c: &Config, path: &str, params: &[(&str, &str)]) -> Result<Url, StatusCode> {
    if c.auth_key.is_empty() {
        return Err(BAD);
    }
    let base = if c.base_url.is_empty() {
        "https://happ-proxy.com"
    } else {
        &c.base_url
    };
    let mut url = Url::parse(base)
        .and_then(|u| u.join(path))
        .map_err(|_| UNAVAILABLE)?;
    if url.scheme() != "https" && !(url.scheme() == "http" && url.host_str() == Some("127.0.0.1")) {
        return Err(UNAVAILABLE);
    }
    url.query_pairs_mut()
        .append_pair("provider_code", &c.provider_code)
        .append_pair("auth_key", &c.auth_key)
        .extend_pairs(params.iter().copied());
    Ok(url)
}
// Credentials and device IDs must stay out of process arguments and logs.
fn send(url: Url, body: Option<Value>) -> Result<Value, StatusCode> {
    let data = body
        .map(|b| {
            format!(
                "header = \"Content-Type: application/json\"\ndata = {}\n",
                json!(b.to_string())
            )
        })
        .unwrap_or_default();
    let request = format!("url = {}\n{data}", json!(url.as_str()));
    let mut child = Command::new("/usr/bin/curl")
        .args([
            "-q",
            "-gfs",
            "--max-time",
            "12",
            "--max-filesize",
            "4194304",
            "-H",
            "Accept: application/json",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| API)?;
    let written = child.stdin.take().ok_or(API)?.write_all(request.as_bytes());
    let out = child.wait_with_output().map_err(|_| API)?;
    if written.is_err() || !out.status.success() {
        return Err(API);
    }
    serde_json::from_slice(&out.stdout).map_err(|_| API)
}
async fn call(
    c: &Config,
    path: &str,
    params: &[(&str, &str)],
    body: Option<Value>,
) -> Result<Value, StatusCode> {
    let url = endpoint(c, path, params)?;
    let response = tokio::task::spawn_blocking(move || send(url, body))
        .await
        .map_err(|_| API)??;
    if response["rc"] == 1 || (path == "/api/add-install" && response["rc"] == 2) {
        Ok(response)
    } else {
        Err(API)
    }
}
fn db(_: sqlx::Error) -> StatusCode {
    UNAVAILABLE
}
async fn sync(s: &Store, c: &Config, id: i64, code: &str) -> Result<usize, StatusCode> {
    let response = call(c, "/api/list-hwid", &[("install_code", code)], None).await?;
    let rows = response["data"].as_array().ok_or(API)?;
    let mut tx = s.db.begin().await.map_err(db)?;
    for row in rows {
        let device = row["hwid"].as_str().filter(|v| !v.is_empty()).ok_or(API)?;
        sqlx::query("INSERT INTO happ_hwids(account_id,install_code,hwid,device_name) SELECT account_id,install_code,$3,$4 FROM happ_installs WHERE account_id=$1 AND install_code=$2 ON CONFLICT(install_code,hwid) DO UPDATE SET device_name=coalesce(excluded.device_name,happ_hwids.device_name),last_seen_at=now() WHERE happ_hwids.account_id=excluded.account_id").bind(id).bind(code).bind(device).bind(row["device_name"].as_str()).execute(&mut *tx).await.map_err(db)?;
    }
    tx.commit().await.map_err(db)?;
    Ok(rows.len())
}
async fn sync_all(State(s): State<Store>) -> Reply {
    let c = config().await?;
    if c.auth_key.is_empty() {
        return Err(BAD);
    }
    let installs = sqlx::query_as::<_, (i64, String, i32)>(
        "SELECT account_id,install_code,status FROM happ_installs",
    )
    .fetch_all(&s.db)
    .await
    .map_err(db)?;
    let mut synced = 0;
    let mut errors = 0;
    for (id, code, status) in &installs {
        if *status == 10 {
            match sync(&s, &c, *id, code).await {
                Ok(n) => synced += n,
                Err(_) => errors += 1,
            }
        }
    }
    Ok(
        Json(json!({"ok":true,"synced":synced,"errors":errors,"total_installs":installs.len()}))
            .into_response(),
    )
}
async fn delete(State(s): State<Store>, Path((id, device)): Path<(i64, i64)>) -> Reply {
    let (code,hwid)=sqlx::query_as::<_,(Option<String>,String)>("SELECT i.install_code,h.hwid FROM happ_hwids h LEFT JOIN happ_installs i ON i.account_id=h.account_id WHERE h.account_id=$1 AND h.id=$2").bind(id).bind(device).fetch_optional(&s.db).await.map_err(db)?.ok_or(MISSING)?;
    let c = config().await?;
    if let Some(code) = code.filter(|_| !c.auth_key.is_empty()) {
        call(
            &c,
            "/api/delete-hwid",
            &[("install_code", &code), ("hwid", &hwid)],
            None,
        )
        .await?;
    }
    sqlx::query("DELETE FROM happ_hwids WHERE account_id=$1 AND id=$2")
        .bind(id)
        .bind(device)
        .execute(&s.db)
        .await
        .map_err(db)?;
    Ok(Json(json!({"ok":true})).into_response())
}
async fn create(s: &Store, c: &Config, id: i64) -> Reply {
    if c.auth_key.is_empty() {
        return Err(BAD);
    }
    let mut tx = s.db.begin().await.map_err(db)?;
    let note=sqlx::query_scalar::<_,String>("SELECT display_name||' ('||login||')' FROM accounts WHERE id=$1 AND role='user' FOR UPDATE").bind(id).fetch_optional(&mut *tx).await.map_err(db)?.ok_or(MISSING)?;
    if let Some(code) = sqlx::query_scalar::<_, String>(
        "SELECT install_code FROM happ_installs WHERE account_id=$1",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?
    {
        return Ok((
            StatusCode::CONFLICT,
            Json(json!({"error":"install already exists","install_code":code})),
        )
            .into_response());
    }
    let proposed = s.new_session_token(6)?.replace(['-', '_'], "X");
    let result = call(
        c,
        "/api/add-install",
        &[
            ("install_limit", "10"),
            ("install_code", &proposed),
            ("note", &note),
        ],
        None,
    )
    .await?;
    let code = result["install_code"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or(&proposed);
    sqlx::query(
        "INSERT INTO happ_installs(account_id,install_code,install_id,note) VALUES($1,$2,$3,$4)",
    )
    .bind(id)
    .bind(code)
    .bind(result["id"].as_i64())
    .bind(note)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(Json(json!({"ok":true,"install_code":code,"deeplink":format!("happ://install/{}/{code}",c.provider_code)})).into_response())
}
fn settings(data: &Value) -> Result<Value, StatusCode> {
    Ok(data
        .as_object()
        .ok_or(BAD)?
        .iter()
        .filter_map(|(k, v)| {
            Some((
                k.strip_prefix("happ_")?.to_owned(),
                match v.as_str() {
                    Some("true") => json!(true),
                    Some("false") => json!(false),
                    _ => v.clone(),
                },
            ))
        })
        .collect())
}
async fn action(
    State(s): State<Store>,
    Path((id, action)): Path<(i64, String)>,
    req: Request,
) -> Reply {
    let c = config().await?;
    if action == "create-install" {
        return create(&s, &c, id).await;
    }
    let (code, external, saved) = sqlx::query_as::<_, (String, Option<i32>, String)>(
        "SELECT install_code,install_id,happ_settings::text FROM happ_installs WHERE account_id=$1",
    )
    .bind(id)
    .fetch_optional(&s.db)
    .await
    .map_err(db)?
    .ok_or(MISSING)?;
    let result = match action.as_str() {
        "sync-hwids" => json!({"ok":true,"hwid_count":sync(&s,&c,id,&code).await?}),
        "settings" => {
            let patch = settings(&accounts::fields(req).await?)?;
            sqlx::query("UPDATE happ_installs SET happ_settings=happ_settings||$2::text::jsonb,updated_at=now() WHERE account_id=$1").bind(id).bind(patch.to_string()).execute(&s.db).await.map_err(db)?;
            return Ok((
                StatusCode::FOUND,
                [(header::LOCATION, format!("/admin/users/{id}"))],
            )
                .into_response());
        }
        "push-settings" | "push-subscription" => {
            let ids=sqlx::query_scalar::<_,String>("SELECT hwid FROM happ_hwids WHERE account_id=$1 ORDER BY last_seen_at DESC LIMIT 5").bind(id).fetch_all(&s.db).await.map_err(db)?;
            if ids.is_empty() {
                return Err(BAD);
            }
            let body = if action == "push-settings" {
                json!({"action_type":"set-settings","specific_device_toggle":true,"hwid":ids.join(","),"settings":serde_json::from_str::<Value>(&saved).map_err(|_|UNAVAILABLE)?})
            } else {
                json!({"action_type":"update-subscription","specific_device_toggle":true,"hwid":ids.join(",")})
            };
            let sent = call(&c, "/remote/command", &[], Some(body)).await?;
            json!({"ok":true,"command_id":sent["id"]})
        }
        "toggle-status" => {
            let status=sqlx::query_scalar::<_,i32>("UPDATE happ_installs SET status=CASE WHEN status=10 THEN 5 ELSE 10 END,updated_at=now() WHERE account_id=$1 RETURNING status").bind(id).fetch_one(&s.db).await.map_err(db)?;
            if external.is_some() && !c.auth_key.is_empty() {
                let _=call(&c,"/remote/command",&[],Some(json!({"action_type":"set-settings","settings":{},"specific_device_toggle":true,"hwid":""}))).await;
            }
            json!({"ok":true,"new_status":status})
        }
        "update-limit" => {
            let limit = accounts::fields(req).await?["installLimit"]
                .as_i64()
                .filter(|n| (1..=100).contains(n))
                .ok_or(BAD)?;
            sqlx::query(
                "UPDATE happ_installs SET install_limit=$2,updated_at=now() WHERE account_id=$1",
            )
            .bind(id)
            .bind(limit)
            .execute(&s.db)
            .await
            .map_err(db)?;
            if let Some(remote) = external.filter(|_| !c.auth_key.is_empty()) {
                let _ = call(
                    &c,
                    "/api/update-install",
                    &[
                        ("id", &remote.to_string()),
                        ("install_limit", &limit.to_string()),
                    ],
                    None,
                )
                .await;
            }
            json!({"ok":true,"install_limit":limit})
        }
        _ => return Err(MISSING),
    };
    Ok(Json(result).into_response())
}
