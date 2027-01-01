use super::*;
use serde_json::{json, Value};
fn nonempty(v: &Value) -> Option<&str> {
    v.as_str().filter(|s| !s.is_empty())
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
    // The target-local sync worker holds this same lock from read through
    // promotion. One SSH command keeps the backup and rename under the lock.
    exec(
        target,
        &format!("flock -x -w 10 /usr/local/etc/xray/config.json.lock sh -c 'cp /usr/local/etc/xray/config.json /usr/local/etc/xray/config.json.bak && mv {pending} /usr/local/etc/xray/config.json'"),
    )
    .await?;
    Ok(())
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
    if matches!(action, Sync) {
        return sync(&store, req.uri()).await;
    }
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
        Reset if super::traffic_collect::protects(&store.traffic, &target.id) => {
            return failure(
                StatusCode::CONFLICT,
                "Counter reset would discard uncollected user traffic",
            );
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
        Sync => unreachable!("handled before selecting an engine target"),
    };
    match result {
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
#[cfg(unix)]
async fn sync(store: &Store, uri: &axum::http::Uri) -> Response {
    use bez_panel_server::xray_sync;
    if !xray_sync::configured() {
        return failure(UNAVAILABLE, "Xray sync inventory not configured");
    }
    let only = url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
        .find(|(k, _)| k == "vps")
        .map(|(_, v)| v.into_owned());
    let db = store.db.clone();
    // Keep the fleet lock until the worker finishes, even if the browser disconnects.
    let result =
        tokio::spawn(async move { xray_sync::reconcile(&db, only.as_deref(), true).await })
            .await
            .unwrap_or(Err("Xray membership sync failed"));
    match result {
        Ok(()) => Json(json!({"ok":true,"message":"Xray membership synchronized"})).into_response(),
        Err(error) => {
            let status = match error {
                "Xray sync target not configured" => StatusCode::BAD_REQUEST,
                "Xray sync already running" => StatusCode::CONFLICT,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            failure(status, error)
        }
    }
}

#[cfg(not(unix))]
async fn sync(_: &Store, _: &axum::http::Uri) -> Response {
    failure(UNAVAILABLE, "Xray membership sync unavailable")
}
