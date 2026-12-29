use super::*;
use serde_json::{json, Value};
use std::collections::HashMap;

fn nonempty(v: &Value) -> Option<&str> {
    v.as_str().filter(|s| !s.is_empty())
}

fn clients(rows: Vec<Value>, secure: &Value, reality: bool) -> Value {
    let relay = &secure["server_configs"]["de"]["relay_client"];
    let extra = nonempty(&relay["id"])
        .filter(|id| !rows.iter().any(|row| row["id"] == *id))
        .map(|id| json!({"id":id,"email":nonempty(&relay["email"]).unwrap_or("ru-relay"),"flow":relay["flow"]}));
    Value::Array(rows.into_iter().chain(extra).map(|row| {
        let id = &row["id"];
        let mut client = json!({"id":id,"email":nonempty(&row["email"]).unwrap_or_else(|| id.as_str().unwrap_or_default())});
        if reality {
            if let Some(flow) = nonempty(&row["flow"]).or_else(|| nonempty(&secure["defaults"]["flow"])) {
                client["flow"] = json!(flow);
            }
        }
        client
    }).collect())
}

fn patched(mut config: Value, map: &HashMap<&str, Value>) -> Value {
    if let Some(inbounds) = config.get_mut("inbounds").and_then(Value::as_array_mut) {
        for inbound in inbounds {
            if let Some(list) = inbound["tag"].as_str().and_then(|tag| map.get(tag)) {
                if let Some(settings) = inbound.get_mut("settings").and_then(Value::as_object_mut) {
                    settings.insert("clients".into(), list.clone());
                }
            }
        }
    }
    config
}

pub(super) async fn clients_for_endpoint(
    db: &PgPool,
    endpoint: &str,
) -> Result<Vec<Value>, String> {
    sqlx::query_scalar(
        "SELECT json_build_object('id',vc.xray_uuid::text,'email',a.login)
       FROM client_profiles cp JOIN vpn_clients vc ON vc.id=cp.client_id
       JOIN accounts a ON a.id=vc.account_id
       WHERE cp.endpoint_id=$1 AND vc.enabled AND a.enabled ORDER BY a.login",
    )
    .bind(endpoint)
    .fetch_all(db)
    .await
    .map_err(|e| format!("error: {e}"))
}
use super::vps_io::{self, Target};

const TIMEOUT_MS: u64 = 15_000;
const START: &str = "systemctl start xray 2>&1 && sleep 2 && systemctl is-active xray 2>&1";
const STOP: &str =
    "systemctl stop xray 2>&1 && sleep 1 && systemctl is-active xray 2>&1 || echo inactive";
const RESTART: &str = "systemctl restart xray 2>&1 && sleep 2 && systemctl is-active xray 2>&1";
const RESET: &str = "/usr/local/bin/xray api stats --server=127.0.0.1:10085 --reset 2>/dev/null";

async fn exec(target: &Target, command: &str) -> Result<String, String> {
    vps_io::ssh_exec(target, command, TIMEOUT_MS).await
}

pub(super) async fn restart_xray(target: &Target) -> Result<(), String> {
    match exec(target, RESTART).await?.trim() {
        "active" => Ok(()),
        status => Err(status.into()),
    }
}

pub(super) async fn update_xray_config(target: &Target, config: &str) -> Result<(), String> {
    // Each SSH command opens a new connection. Keep the same private staging
    // path from upload through promotion even when another request interleaves.
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let pending = format!(
        "/usr/local/etc/xray/config.pending.{}.json",
        hex::encode(nonce)
    );
    let result = stage_and_promote(target, config, &pending).await;
    if result.is_err() {
        // A cleanup failure must not mask the original validation or SSH error.
        let _ = exec(target, &format!("rm -f {pending}")).await;
    }
    result
}

async fn stage_and_promote(target: &Target, config: &str, pending: &str) -> Result<(), String> {
    let upload = format!("cat > {pending} && wc -c < {pending}");
    let size = vps_io::ssh_exec_stdin(target, &upload, TIMEOUT_MS, config.as_bytes()).await?;
    if size.trim().parse::<usize>().unwrap_or_default() < 100 {
        return Err(format!("Config file too small ({} bytes)", size.trim()));
    }
    let output = exec(
        target,
        &format!("/usr/local/bin/xray run -test -config {pending} 2>&1"),
    )
    .await?;
    if !output.contains("Configuration OK") {
        return Err(output.trim().into());
    }
    exec(
        target,
        "cp /usr/local/etc/xray/config.json /usr/local/etc/xray/config.json.bak",
    )
    .await?;
    exec(
        target,
        &format!("mv {pending} /usr/local/etc/xray/config.json"),
    )
    .await?;
    Ok(())
}

async fn sync_clients(db: &PgPool, target: &Target, secure: &Value) -> Result<(), String> {
    let mut map = HashMap::new();
    for tag in [
        "de-reality",
        "de-xhttp",
        "de-xhttp-h2",
        "de-cdn",
        "de-cdn2",
        "de-cdn-xhttp",
        "de-grpc",
        "de-httpupgrade",
        "de-direct-ws",
    ] {
        let reality = tag == "de-reality";
        let rows = clients_for_endpoint(db, if reality { "de-direct" } else { tag }).await?;
        map.insert(tag, clients(rows, secure, reality));
    }
    let raw = exec(target, "cat /usr/local/etc/xray/config.json").await?;
    let config =
        serde_json::from_str(&raw).map_err(|_| "Failed to parse existing config on VPS")?;
    let updated =
        serde_json::to_string_pretty(&patched(config, &map)).map_err(|e| e.to_string())?;
    update_xray_config(target, &updated).await?;
    restart_xray(target).await
}

#[derive(Clone, Copy)]
enum Action {
    Config,
    Start,
    Stop,
    Restart,
    Reset,
    Sync,
}

pub(super) fn routes() -> Router<Store> {
    use Action::*;
    [
        ("config", Config),
        ("start", Start),
        ("stop", Stop),
        ("restart", Restart),
        ("reset-stats", Reset),
        ("sync-clients", Sync),
    ]
    .into_iter()
    .fold(Router::new(), |router, (name, action)| {
        router.route(
            &format!("/api/admin/vps/xray/{name}"),
            post(move |State(store): State<Store>, req: Request| handle(store, req, action)),
        )
    })
}

fn failure(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"error":message}))).into_response()
}

async fn handle(store: Store, req: Request, action: Action) -> Response {
    use Action::*;
    let Ok(secure) = vps_io::read_config(&vps_io::config_path()).await else {
        return UNAVAILABLE.into_response();
    };
    let query = url::form_urlencoded::parse(req.uri().query().unwrap_or_default().as_bytes())
        .find(|(k, _)| k == "vps")
        .map(|(_, v)| v);
    let Some(target) = vps_io::select(&secure, query.as_deref()) else {
        return failure(StatusCode::BAD_REQUEST, "VPS not configured");
    };
    let result = match action {
        Start | Stop => {
            let stop = matches!(action, Stop);
            return Json(match exec(&target, if stop { STOP } else { START }).await {
                Ok(out) => json!({"ok":stop||out.trim()=="active","status":out.trim()}),
                Err(error) => json!({"ok":false,"error":error}),
            })
            .into_response();
        }
        Reset => return Json(json!({"ok":exec(&target,RESET).await.is_ok()})).into_response(),
        Config => {
            let Ok(Json(body)) = Json::<Value>::from_request(req, &store).await else {
                return failure(StatusCode::BAD_REQUEST, "config field required");
            };
            let Some(config) = nonempty(&body["config"]) else {
                return failure(StatusCode::BAD_REQUEST, "config field required");
            };
            update_xray_config(&target, config).await
        }
        Restart => restart_xray(&target).await,
        Sync => sync_clients(&store.db, &target, &secure).await,
    };
    match result {
        Ok(()) if matches!(action, Sync) => {
            Json(json!({"ok":true,"message":"Xray config synced and restarted"})).into_response()
        }
        Ok(()) => Json(json!({"ok":true})).into_response(),
        Err(error)
            if matches!(action, Config)
                && error.starts_with("Error: ")
                && !vps_io::is_command_error(&error) =>
        {
            failure(
                StatusCode::INTERNAL_SERVER_ERROR,
                error.trim_start_matches("Error: "),
            )
        }
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok":false,"error":error})),
        )
            .into_response(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_known_inbound_settings_change() {
        let secure = json!({"defaults":{"flow":"vision"},"server_configs":{"de":{"relay_client":{"id":"relay"}}}});
        let rows = vec![json!({"id":"relay","email":"assigned"})];
        let map = [
            ("de-reality", clients(rows, &secure, true)),
            ("de-grpc", clients(vec![], &secure, false)),
        ]
        .into_iter()
        .collect();
        let config = json!({"inbounds":[{"tag":"de-reality","settings":{"keep":true}},{"tag":"de-grpc","settings":{"clients":[1]}},{"tag":"other","settings":{"clients":[2]}},{"tag":"de-grpc"}]});
        let got = patched(config.clone(), &map);
        assert_eq!(
            got["inbounds"][0]["settings"],
            json!({"keep":true,"clients":[{"id":"relay","email":"assigned","flow":"vision"}]})
        );
        assert_eq!(
            got["inbounds"][1]["settings"]["clients"],
            json!([{"id":"relay","email":"ru-relay"}])
        );
        for i in [2, 3] {
            assert_eq!(got["inbounds"][i], config["inbounds"][i]);
        }
    }
}
