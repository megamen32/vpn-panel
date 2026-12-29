use super::*;
use bez_panel_server::operator;
use serde_json::{json, Value};
use std::{collections::BTreeMap, process::Stdio};
use tokio::{process::Command, sync::Mutex};
const BAD: StatusCode = StatusCode::BAD_REQUEST;
type Job = Arc<Mutex<(bool, Option<&'static str>)>>;
pub(super) type Jobs = [Job; 2];
#[derive(serde::Deserialize, Default)]
struct Selection {
    checks: Option<Vec<String>>,
    targets: Option<Vec<String>>,
    endpoints: Option<Vec<String>>,
}
fn valid(ids: &Option<Vec<String>>, min: usize, max: usize) -> bool {
    ids.as_ref().is_none_or(|v| {
        (min..=max).contains(&v.len())
            && v.iter().all(|s| {
                !s.is_empty()
                    && s.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')
                    })
            })
    })
}
fn selection_ok(p: &Selection, plan: &Value) -> bool {
    valid(&p.checks, 0, 50)
        && valid(&p.targets, 1, 20)
        && valid(&p.endpoints, 1, 100)
        && p.targets.as_ref().is_none_or(|targets| {
            targets.iter().all(|id| {
                plan["testTargets"].as_array().is_some_and(|rows| {
                    rows.iter().any(|r| r["id"] == *id && r["enabled"] != false)
                })
            })
        })
}
fn quick(line: &str) -> Option<Value> {
    let fields = line.strip_prefix("EP:")?;
    let endpoint = fields.split_whitespace().next()?;
    let map = fields
        .split_whitespace()
        .skip(1)
        .filter_map(|f| f.split_once(':'))
        .collect::<BTreeMap<_, _>>();
    let code = map.get("TG").copied().unwrap_or("000");
    let ok = matches!(code, "200" | "301" | "302" | "307" | "308");
    let ms = map
        .get("MS")
        .and_then(|v| v.parse::<i32>().ok())
        .unwrap_or(0);
    let speed = map
        .get("SPEED")
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|n| ok && *n > 0.0);
    let ip = map.get("EXIT").copied().filter(|x| ok && *x != "?");
    Some(
        json!({"endpoint":endpoint,"latency_ms":ok.then_some(ms),"speed_mbps":speed,"exit_ip":ip,"pass":i32::from(ok),"fail":i32::from(!ok),"sites":[{"label":"Telegram","code":code,"ok":ok,"ms":ms}]}),
    )
}
fn env(
    p: &Selection,
    bench: bool,
    token: Option<String>,
    s: &Store,
) -> BTreeMap<&'static str, String> {
    [
        ("VPN_TOKEN", token),
        ("PANEL_URL", Some(s.base.to_string())),
        ("HEALTH_API_KEY", s.health_key.as_deref().map(str::to_owned)),
        ("CHECKS", p.checks.as_ref().map(|v| v.join(","))),
        ("ENDPOINTS", p.endpoints.as_ref().map(|v| v.join(","))),
        ("TARGETS", p.targets.as_ref().map(|v| v.join(" "))),
        (
            "PROFILE",
            p.targets
                .as_ref()
                .map(|_| if bench { "benchmark" } else { "quick" }.to_owned()),
        ),
        (
            "DIAGNOSTIC_SUBSCRIPTION",
            p.targets.as_ref().map(|_| "1".to_owned()),
        ),
    ]
    .into_iter()
    .filter_map(|(k, v)| Some((k, v?)))
    .collect()
}
fn script(matrix: bool, bench: bool) -> (&'static str, &'static str) {
    match (matrix, bench) {
        (true, _) => ("VPN_PANEL_MATRIX_SCRIPT", "run-bench-everywhere.sh"),
        (false, true) => ("VPN_PANEL_HEALTH_SCRIPT", "auto-endpoint-check.sh"),
        (false, false) => ("VPN_PANEL_QUICK_SCRIPT", "quick-health-check.sh"),
    }
}
async fn execute(
    s: Store,
    bench: bool,
    vars: BTreeMap<&'static str, String>,
) -> Result<(), StatusCode> {
    let matrix = vars.contains_key("TARGETS");
    let (key, file) = script(matrix, bench);
    let path = std::env::var_os(key).unwrap_or_else(|| format!("scripts/{file}").into());
    let mut cmd = Command::new("/usr/bin/timeout");
    cmd.args(["-k", "5", if bench { "600" } else { "120" }])
        .kill_on_drop(true)
        .env_clear()
        .envs(std::env::vars_os().filter(|(k, _)| {
            matches!(
                k.to_str(),
                Some("HOME" | "PATH" | "USER" | "LANG" | "SSH_AUTH_SOCK")
            )
        }));
    let output = cmd
        .arg("/bin/bash")
        .arg(path)
        .envs(vars)
        .env("HEALTH_APPLY_PROFILES", "0")
        .env("RENDER_TEST_PLAN", "0")
        .env(
            "LOCAL_TELEMETRY_URL",
            "http://127.0.0.1:30139/api/telemetry/vpn-tests/events",
        )
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .await
        .map_err(|_| UNAVAILABLE)?;
    if !output.status.success() {
        return Err(UNAVAILABLE);
    }
    if !bench && !matrix {
        let rows: Vec<_> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(quick)
            .collect();
        if rows.is_empty() {
            return Err(UNAVAILABLE);
        }
        health::save_quick(&s.db, rows).await?;
    }
    Ok(())
}
pub(super) async fn status(State(s): State<Store>, uri: axum::http::Uri) -> Json<Value> {
    let (running, error) = *s.checks[usize::from(uri.path().ends_with("/benchmark/status"))]
        .lock()
        .await;
    Json(json!({"running":running,"error":error}))
}
pub(super) async fn start(State(s): State<Store>, req: Request) -> Result<Response, StatusCode> {
    let bench = req.uri().path().ends_with("/benchmark");
    let body = axum::body::to_bytes(req.into_body(), 2097152)
        .await
        .map_err(|_| BAD)?;
    let p: Selection = if body.is_empty() {
        Selection::default()
    } else {
        serde_json::from_slice(&body).map_err(|_| BAD)?
    };
    let plan = if p.targets.is_some() {
        serde_json::from_slice(
            &tokio::fs::read(test_plan::path().await?)
                .await
                .map_err(|_| UNAVAILABLE)?,
        )
        .map_err(|_| UNAVAILABLE)?
    } else {
        Value::Null
    };
    if !selection_ok(&p, &plan) {
        return Ok((
            BAD,
            Json(json!({"error":"Invalid checks, endpoints or disabled/unknown test targets"})),
        )
            .into_response());
    }
    let job = s.checks[usize::from(bench)].clone();
    let mut state = job.lock().await;
    if state.0 {
        return Ok((
            StatusCode::CONFLICT,
            Json(json!({"error":"Check already running"})),
        )
            .into_response());
    }
    let token = Some(sqlx::query_scalar::<_,String>("SELECT st.token FROM subscription_tokens st JOIN vpn_clients vc ON vc.id=st.client_id JOIN accounts a ON a.id=vc.account_id WHERE a.login=ANY($1) AND st.enabled AND vc.enabled AND a.enabled ORDER BY array_position($1,a.login::text),st.id LIMIT 1").bind(operator::full_access_logins()).fetch_optional(&s.db).await.map_err(|_|UNAVAILABLE)?.ok_or(BAD)?);
    let vars = env(&p, bench, token, &s);
    *state = (true, None);
    drop(state);
    tokio::spawn(async move {
        let failed = execute(s, bench, vars).await.is_err();
        *job.lock().await = (
            false,
            failed.then_some(if bench {
                "Health check failed"
            } else {
                "Quick check failed"
            }),
        );
    });
    Ok(Json(json!({"ok":true,"message":if bench{"Full health-check started"}else{"Quick check started"}})).into_response())
}
